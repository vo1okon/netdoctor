"""Deterministic classifier translating probe results into verdict classes and recommended actions."""

from __future__ import annotations

import ipaddress

from netdoctor.core.services import get_geo_sensitive_domains, get_shared_cloud_hosts
from netdoctor.models import (
    DiagnosticReport,
    NetworkFingerprint,
    ProbesSummary,
    RecommendedAction,
    VerdictClass,
)

SUSPICIOUS_LOCAL_TCP_RTT_MS = 5.0

AI_GEOBLOCK_DOMAINS: tuple[str, ...] = get_geo_sensitive_domains()


def is_geoblock_or_ai_domain(domain: str) -> bool:
    """Return True if domain typically requires community geo-proxy / AI bypass SmartDNS."""
    low = (domain or "").lower().strip(".")
    return bool(low and any(low == d or low.endswith("." + d) for d in get_geo_sensitive_domains()))


def is_bare_cdn_apex(domain: str) -> bool:
    """Return True only for bare multi-tenant cloud apex suffixes (never drops service domains like discordapp.net)."""
    clean = (domain or "").strip().lower().strip(".")
    return bool(clean and clean in get_shared_cloud_hosts())


def _is_ru_domain(domain: str) -> bool:
    low = (domain or "").lower().strip(".")
    return low == "ru" or low.endswith(".ru")


def _is_suspicious_local_tcp_rtt(probes: ProbesSummary) -> bool:
    if probes.tcp.result != "ok" or probes.tcp.rtt_ms is None:
        return False
    if float(probes.tcp.rtt_ms) >= SUSPICIOUS_LOCAL_TCP_RTT_MS:
        return False
    tip = (probes.tcp.target_ip or "").strip()
    if tip:
        try:
            addr = ipaddress.ip_address(tip)
            if addr.is_loopback or addr.is_private or addr.is_link_local:
                return False
        except ValueError:
            pass
    return True


def classify_probes(
    domain: str,
    probes: ProbesSummary,
    network: NetworkFingerprint | None = None,
    bypass_active: bool = False,
    ttl_sec: int = 21600,
) -> DiagnosticReport:
    """Classify probe results into one or more VerdictClass values and recommendations."""
    net = network or NetworkFingerprint(asn=0)
    verdicts: list[VerdictClass] = []
    recommended: list[RecommendedAction] = []

    tcp_unreliable = bool(getattr(probes.tcp, "unreliable", False)) or _is_suspicious_local_tcp_rtt(probes)
    if tcp_unreliable and hasattr(probes.tcp, "unreliable"):
        probes.tcp.unreliable = True

    # 1. DNS check
    if probes.dns.system in ("stub_ip", "nxdomain", "timeout") and probes.dns.doh == "ok":
        verdicts.append(VerdictClass.DNS_POISON)
        recommended.append(RecommendedAction(layer="dns", action="doh"))
    elif probes.dns.system != "ok" and probes.dns.doh != "ok":
        # Both DNS resolvers failed
        return DiagnosticReport(
            domain=domain,
            network={"asn": net.asn, "kind": net.kind.value},
            bypass_active=bypass_active,
            probes=probes,
            verdicts=[VerdictClass.UNKNOWN],
            confidence=0.4,
            recommended=[],
            ttl_sec=3600,
        )

    # 2. TCP check (on clean/DoH IP)
    if probes.tcp.result in ("timeout", "reset", "refused"):
        verdicts.append(VerdictClass.IP_BLOCK)
        recommended.append(RecommendedAction(layer="vpn", action="vpn_outbound"))
        confidence = 0.45 if bypass_active else 0.90
        return DiagnosticReport(
            domain=domain,
            network={"asn": net.asn, "kind": net.kind.value},
            bypass_active=bypass_active,
            probes=probes,
            verdicts=verdicts,
            confidence=confidence,
            recommended=recommended,
            ttl_sec=ttl_sec,
        )

    # 3. TLS SNI DPI check (covers both full probes with neutral_sni and 1-step triage with neutral_sni="skipped")
    # Invariant A4: When tcp == "ok", NEVER classify as IP_BLOCK (always route to DPI / SNI_DPI layer).
    if probes.tls.real_sni in ("reset", "timeout"):
        verdicts.append(VerdictClass.SNI_DPI)
        recommended.append(
            RecommendedAction(layer="dpi", action="strategy_family", value="multisplit")
        )

    # 4. Post-handshake stall / throttling check
    if probes.stall.result in ("stall", "reset", "timeout"):
        verdicts.append(VerdictClass.THROTTLE)
        if not any(r.layer == "dpi" for r in recommended):
            recommended.append(
                RecommendedAction(layer="dpi", action="strategy_family", value="fakedsplit")
            )

    # 5. QUIC (UDP/443) check
    if probes.quic.result in ("timeout", "reset"):
        verdicts.append(VerdictClass.QUIC_BLOCK)
        if not any(r.layer == "dpi" for r in recommended):
            recommended.append(
                RecommendedAction(layer="dpi", action="strategy_family", value="quic_fake")
            )

    # 5b. Tunnel protocol block check (Stage 2/6)
    if probes.protocol_tunnel.result == "protocol_block":
        verdicts.append(VerdictClass.PROTOCOL_BLOCK)
        recommended.append(
            RecommendedAction(layer="vpn", action="change_obfuscation", value="vless-reality")
        )

    # 5c. Honest Geo-block check:
    # - NEVER classify .ru domains as geo_block
    # - Do NOT tag arbitrary 403 as geo_block unless HTTP 451, explicit geo-block markers,
    #   or an AI/geo-restricted catalog domain returns 403/451 or 301/302 redirect on /
    http_status = getattr(probes.stall, "http_status", None)
    geo_marked = bool(getattr(probes.stall, "geo_block_detected", False))
    is_ai_geo = is_geoblock_or_ai_domain(domain)
    has_geo_evidence = (
        not _is_ru_domain(domain)
        and (
            http_status == 451
            or geo_marked
            or (is_ai_geo and http_status in (403, 451, 301, 302))
        )
    )
    if (
        probes.tls.real_sni == "ok"
        and probes.stall.result == "ok"
        and has_geo_evidence
        and VerdictClass.IP_BLOCK not in verdicts
        and VerdictClass.SNI_DPI not in verdicts
        and VerdictClass.THROTTLE not in verdicts
    ):
        verdicts.append(VerdictClass.GEO_BLOCK)
        recommended.append(RecommendedAction(layer="dns", action="smartdns", value="ai_bypass"))

    # 6. Everything clean
    if not verdicts:
        verdicts.append(VerdictClass.OK)
        recommended.append(RecommendedAction(layer="direct", action="none"))

    confidence = 0.50 if bypass_active else 0.85
    if tcp_unreliable:
        confidence = min(confidence, 0.35)
    return DiagnosticReport(
        domain=domain,
        network={"asn": net.asn, "kind": net.kind.value},
        bypass_active=bypass_active,
        probes=probes,
        verdicts=verdicts,
        confidence=confidence,
        recommended=recommended,
        ttl_sec=ttl_sec,
    )


def build_empirical_verdict_report(
    domain: str,
    probes: ProbesSummary,
    verdicts: list[VerdictClass],
    *,
    recommended_layer: str = "direct",
    recommended_action: str = "none",
    recommended_value: str | None = None,
    network: NetworkFingerprint | None = None,
    bypass_active: bool = False,
    ttl_sec: int = 21600,
) -> DiagnosticReport:
    """Build a storage-compatible DiagnosticReport reflecting the empirical bypass outcome."""
    net = network or NetworkFingerprint(asn=0)
    return DiagnosticReport(
        domain=domain,
        network={"asn": net.asn, "kind": net.kind.value},
        bypass_active=bypass_active,
        probes=probes,
        verdicts=list(verdicts) if verdicts else [VerdictClass.OK],
        confidence=0.95,
        recommended=[RecommendedAction(layer=recommended_layer, action=recommended_action, value=recommended_value)],
        ttl_sec=ttl_sec,
    )
