"""Per-layer orchestrators (DNS, DPI, VPN), real-time connection analyzer, and master orchestrator."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from collections import Counter, deque
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping

import dns.asyncresolver
import dns.message
import dns.rdatatype
import httpx
import psutil

from netdoctor.clash_api import ClashApiClient, classify_clash_connection
from netdoctor.classifier import (
    build_empirical_verdict_report,
    classify_probes,
    is_geoblock_or_ai_domain,
)
from netdoctor.config_gen import build_dpi_palette, is_game_process, parse_process_list, update_dpi_routes_atomic
from netdoctor.core.domain_utils import is_ip_address, lookup_dpi_slot, normalize_host
from netdoctor.core.services import (
    OffloadTarget,
    get_domain_aliases,
    get_geo_sensitive_domains,
    get_multi_tenant_cdn_suffixes,
    get_service_presets,
    load_service_catalog,
    resolve_offload_target,
)
from netdoctor.self_exclusion import (
    DEFAULT_BYPASS_PROCESSES,
    NON_AUTO_VPN_PROCESSES as _NON_AUTO_VPN_PROCESSES,
    PROTECTED_UNLOCKER_PROCESSES,
    extract_vpn_node_targets,
    is_probe_port,
    is_self_excluded_host,
    is_self_excluded_process,
)
from netdoctor.dynamics import parse_circular_rotations, promote_fallback_on_failure, resolve_winws2_log_path
from netdoctor.paths import get_windows_hosts_path, resolve_workspace_root
from netdoctor.models import (
    Decision,
    DiagnosticReport,
    ProbesSummary,
    Protocol,
    RecommendedAction,
    Strategy,
    TcpProbeResult,
    VerdictClass,
    ensure_utc,
    parse_iso_utc,
)
from netdoctor.probes import (
    _apply_windows_unicast_if,
    _single_tls_handshake,
    check_tls_certificate_and_dns_stub,
    detect_bypass_active,
    detect_network_fingerprint,
    detect_physical_egress_iface,
    ips_overlap_or_same_subnet24,
    is_stub_ip,
    probe_dns,
    probe_dpi_payload,
    probe_dpi_two_phase,
    probe_domain_connectivity,
    probe_stall,
    probe_tcp,
    run_domain_probes,
    run_fast_triage_probes,
    select_probe_host_for_target,
    select_two_phase_probe_hosts,
)

logger = logging.getLogger(__name__)

_ORIG_RUN_DOMAIN_PROBES = run_domain_probes
_ORIG_PROBE_DNS = probe_dns
_ORIG_UDP_RESOLVE = dns.asyncresolver.Resolver.resolve
from netdoctor.selector import (
    _ordered_pool,
    evaluate_domain_parallel_waves,
    live_winws2_strategy_evaluator,
    load_targets_from_yaml,
    run_strategy_pipeline,
    select_best_strategy,
)

_ORIG_LIVE_WINWS2_EVAL = live_winws2_strategy_evaluator
_ORIG_EVAL_PARALLEL_WAVES = evaluate_domain_parallel_waves
from netdoctor.storage import Storage, normalize_domain_etld1, resolve_probe_host
from netdoctor.supervisor import _is_admin
from netdoctor.vpn import (
    CLEAN_EGRESS_PROBE_VERSION,
    infer_node_region,
    is_ai_ru_tainted,
    is_auto_select_node,
    is_egress_ru_tainted,
    is_geo_ru_tainted,
    is_obvious_ru_node,
    is_placeholder_node,
    probe_clean_egress_detailed_via_proxy,
    probe_clean_egress_via_proxy,
    probe_e2e_http_via_proxy,
    probe_egress_country_via_proxy,
    probe_google_geo_via_proxy,
    probe_https_trace_via_proxy,
)

_ORIG_PROBE_CLEAN_EGRESS = probe_clean_egress_via_proxy


def is_clean_egress_verified(rec: dict[str, Any] | None) -> bool:
    """Return True iff `rec` has a non-RU-tainted, confirmed `clean_egress=True` from a v2 probe or explicit `gemini_ok(XX)`."""
    if not isinstance(rec, dict) or is_ai_ru_tainted(rec):
        return False
    tcaps = rec.get("target_caps") if isinstance(rec.get("target_caps"), dict) else {}
    if tcaps.get("clean_egress") is not True:
        return False
    try:
        probe_v = int(tcaps.get("clean_egress_probe_v") or 0)
    except (TypeError, ValueError):
        probe_v = 0
    reason = str(tcaps.get("clean_egress_reason") or "").strip()
    return probe_v >= CLEAN_EGRESS_PROBE_VERSION or reason.startswith("gemini_ok(")


def select_best_ai_node(
    nodes: list[dict[str, Any]],
    health_map: dict[str, dict[str, Any]] | None = None,
    *,
    preferred_ai_node: str | None = None,
    quarantined: set[str] | None = None,
    fallback_tag: str | None = None,
) -> tuple[str | None, str]:
    """Return `(node_tag, mode)` for `vpn-ai` preferring live foreign nodes with confirmed `clean_egress=True`."""
    hmap = health_map or {}
    quar_set = {str(t).strip() for t in (quarantined or ()) if str(t).strip()}
    active: list[tuple[int, dict[str, Any], str, dict[str, Any]]] = []
    for idx, n in enumerate(nodes):
        if not isinstance(n, dict) or not n.get("enabled", True) or is_placeholder_node(n):
            continue
        tag = str(n.get("tag") or "").strip()
        if not tag or tag in quar_set:
            continue
        rec = hmap.get(tag) or {}
        if str(rec.get("cb_state") or "closed") == "open":
            continue
        active.append((idx, n, tag, rec))

    pref = str(preferred_ai_node or "").strip()
    if pref and any(tag == pref for _, _, tag, _ in active):
        return pref, "manual"

    foreign: list[tuple[int, dict[str, Any], str, dict[str, Any]]] = []
    for entry in active:
        _, n, tag, rec = entry
        reg = str(n.get("region") or infer_node_region(tag)).strip().lower()
        eff_geo = str(rec.get("effective_geo") or rec.get("egress_country") or "").strip().upper()
        if reg == "ru" or eff_geo == "RU" or is_ai_ru_tainted(rec):
            continue
        foreign.append(entry)

    def _sort_key(entry: tuple[int, dict[str, Any], str, dict[str, Any]]) -> tuple[float, int, int]:
        idx, n, _tag, rec = entry
        rtt = rec.get("ewma_rtt_ms") if rec.get("ewma_rtt_ms") is not None else n.get("ping_ms")
        rtt_val = float(rtt) if isinstance(rtt, (int, float)) else 99999.0
        try:
            prio = int(n.get("priority") if n.get("priority") is not None else 100)
        except (TypeError, ValueError):
            prio = 100
        return (rtt_val, prio, idx)

    tier1 = [
        e for e in foreign
        if str(e[3].get("cb_state") or "closed") == "closed"
        and is_clean_egress_verified(e[3])
    ]
    if tier1:
        tier1.sort(key=_sort_key)
        return tier1[0][2], "auto"

    tier2 = [
        e for e in foreign
        if (e[3].get("target_caps") if isinstance(e[3].get("target_caps"), dict) else {}).get("clean_egress") is not False
    ]
    if tier2:
        tier2.sort(key=lambda e: (0 if ("ai" in e[2].lower() or "🤖" in e[2]) else 1, *_sort_key(e)))
        return tier2[0][2], "auto"

    return (fallback_tag or (foreign[0][2] if foreign else (active[0][2] if active else None))), "auto"

_log = logging.getLogger(__name__)

_LOCAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_INTERNAL_PROXY_PROCESSES = {
    "winws",
    "winws.exe",
    "winws2",
    "winws2.exe",
    "ciadpi",
    "ciadpi.exe",
    "sing-box",
    "sing-box.exe",
    "xray",
    "xray.exe",
    "tg-ws-proxy",
    "tg-ws-proxy.exe",
    "tgwsproxy_windows.exe",
    "netdoctor",
    "netdoctor.exe",
    "netdoctor-gui",
    "netdoctor-gui.exe",
}


def parse_custom_exclusions(raw_text: str) -> dict[str, list[str]]:
    """Split user exclusions (comma/newline/semicolon separated) into processes, IPs/CIDRs, and domains."""
    processes: list[str] = []
    ips: list[str] = []
    domains: list[str] = []
    for raw_line in (raw_text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for token in re.split(r"[,;]+", line):
            item = token.strip()
            if not item:
                continue
            if item.lower().endswith(".exe"):
                processes.append(item)
                continue
            try:
                ipaddress.ip_network(item, strict=False)
                ips.append(item)
                continue
            except ValueError:
                pass
            clean_dom = item.lower().strip(".")
            if "." in clean_dom and " " not in clean_dom:
                domains.append(clean_dom)
            else:
                processes.append(item)
    return {
        "processes": list(dict.fromkeys(processes)),
        "ips": list(dict.fromkeys(ips)),
        "domains": list(dict.fromkeys(domains)),
    }


_TELEGRAM_NETWORKS = (
    ipaddress.ip_network("91.108.4.0/22"),
    ipaddress.ip_network("91.108.8.0/22"),
    ipaddress.ip_network("91.108.12.0/22"),
    ipaddress.ip_network("91.108.16.0/22"),
    ipaddress.ip_network("91.108.20.0/22"),
    ipaddress.ip_network("91.108.56.0/22"),
    ipaddress.ip_network("91.105.192.0/23"),
    ipaddress.ip_network("149.154.160.0/20"),
    ipaddress.ip_network("185.76.151.0/24"),
)


def _is_telegram_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in _TELEGRAM_NETWORKS)


_HOSTS_FILE_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}


def parse_windows_hosts_file(
    hosts_path: str | Path | None = None,
    core_targets: set[str] | None = None,
) -> dict[str, Any]:
    """Parse active entries in Windows hosts file to protect Antigravity Unlocker and similar hosts-based tools."""
    path = Path(hosts_path) if hosts_path is not None else get_windows_hosts_path()
    targets_file = Path("configs/targets.yaml")
    if not targets_file.is_file():
        ws_targets = resolve_workspace_root() / "configs" / "targets.yaml"
        if ws_targets.is_file():
            targets_file = ws_targets
    use_cache = core_targets is None
    cache_key: tuple[Any, ...] | None = None
    if use_cache:
        try:
            hst = path.stat()
            hosts_sig: tuple[int, int] | None = (hst.st_mtime_ns, hst.st_size)
        except OSError:
            hosts_sig = None
        try:
            tst = targets_file.stat()
            targets_sig: tuple[int, int] | None = (tst.st_mtime_ns, tst.st_size)
        except OSError:
            targets_sig = None
        cache_key = (str(path), hosts_sig, targets_sig)
        cached = _HOSTS_FILE_CACHE.get(cache_key)
        if cached is not None:
            return {
                "domains": list(cached["domains"]),
                "proxy_ips": list(cached["proxy_ips"]),
                "domain_to_ips": {k: list(v) for k, v in cached["domain_to_ips"].items()},
                "path": cached["path"],
            }

    if core_targets is None:
        core_targets = {e["domain"].lower() for e in load_targets_from_yaml(targets_file) if e.get("domain")}
        # Always include canonical + alias domains (especially Telegram t.me / telegram.me / telesco.pe)
        # so ZapretGUI/Telegram hosts entries never exclude Telegram DC IPs from winws2!
        for aliases, canonical in get_domain_aliases(exclude_geo=True):
            core_targets.add(canonical)
            core_targets.update(aliases)
        core_targets.update({"telegram.dog", "telegram.space", "tg.dev", "telegram-cdn.org", "telegramusercontent.com"})

    domains: set[str] = set()
    domain_to_ips: dict[str, list[str]] = {}
    proxy_ips: set[str] = set()

    if not path.is_file():
        result = {"domains": [], "proxy_ips": [], "domain_to_ips": {}, "path": str(path)}
        if cache_key is not None:
            if len(_HOSTS_FILE_CACHE) > 8:
                _HOSTS_FILE_CACHE.clear()
            _HOSTS_FILE_CACHE[cache_key] = result
        return {"domains": [], "proxy_ips": [], "domain_to_ips": {}, "path": str(path)}

    try:
        raw = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    except OSError:
        return {"domains": [], "proxy_ips": [], "domain_to_ips": {}, "path": str(path)}

    def _matches_core(host: str) -> bool:
        return any(host == t or host.endswith("." + t) for t in core_targets)

    _sinkhole_literals = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})
    for line in raw.splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        parts = body.split()
        if len(parts) < 2:
            continue
        ip_tok = parts[0].strip()
        if ip_tok in _sinkhole_literals:
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_tok)
        except ValueError:
            continue
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if (
            ip_obj.is_unspecified
            or ip_obj.is_loopback
            or (mapped is not None and (mapped.is_unspecified or mapped.is_loopback))
        ):
            continue

        ext_ip = _is_external_ip(ip_tok) and not _is_telegram_ip(ip_tok)
        for host_tok in parts[1:]:
            host = host_tok.strip().lower().rstrip(".")
            if not host or host in ("localhost", "local") or "." not in host:
                continue
            domain_to_ips.setdefault(host, []).append(ip_tok)
            if not _matches_core(host):
                domains.add(host)
                if ext_ip:
                    proxy_ips.add(ip_tok)

    result = {
        "domains": sorted(domains),
        "proxy_ips": sorted(proxy_ips),
        "domain_to_ips": domain_to_ips,
        "path": str(path),
    }
    if cache_key is not None:
        if len(_HOSTS_FILE_CACHE) > 8:
            _HOSTS_FILE_CACHE.clear()
        _HOSTS_FILE_CACHE[cache_key] = {
            "domains": list(result["domains"]),
            "proxy_ips": list(result["proxy_ips"]),
            "domain_to_ips": {k: list(v) for k, v in result["domain_to_ips"].items()},
            "path": result["path"],
        }
    return result


def build_unlocker_protection_context(
    storage: Storage | None = None,
    hosts_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compute effective unlocker guard exclusions (protected processes, domains, and proxy IPs)."""
    enabled = storage.get_setting("unlocker_guard", "1") == "1" if storage is not None else True
    custom_raw = storage.get_setting("unlocker_exclusions", "") if storage is not None else ""
    if not enabled:
        return {
            "enabled": False,
            "processes": [],
            "domains": [],
            "hosts_domains": [],
            "proxy_ips": [],
            "hosts_domains_count": 0,
            "hosts_proxy_ips_count": 0,
            "protected_processes": list(PROTECTED_UNLOCKER_PROCESSES),
            "custom_exclusions": custom_raw,
        }

    hosts_info = parse_windows_hosts_file(hosts_path=hosts_path)
    custom = parse_custom_exclusions(custom_raw)
    # IDE/Unlocker protection is scoped by process_name; only explicit hosts-file & custom domains enter global bypass_domains.
    all_domains = sorted(set(hosts_info["domains"]).union(custom["domains"]))
    all_ips = sorted(set(hosts_info["proxy_ips"]).union(custom["ips"]))
    all_procs = list(dict.fromkeys([*PROTECTED_UNLOCKER_PROCESSES, *custom["processes"]]))
    return {
        "enabled": True,
        "processes": all_procs,
        "domains": all_domains,
        "hosts_domains": list(hosts_info["domains"]),
        "proxy_ips": all_ips,
        "hosts_domains_count": len(hosts_info["domains"]),
        "hosts_proxy_ips_count": len(hosts_info["proxy_ips"]),
        "protected_processes": all_procs,
        "custom_exclusions": custom_raw,
        "hosts_path": hosts_info["path"],
    }


_DOMAIN_ALIASES: tuple[tuple[tuple[str, ...], str], ...] = get_domain_aliases()

_LOG_DOMAIN_IP_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,})(?::\d{1,5})?(?:\s*(?:->|=>|ip=|:)\s*|\s+)(\d{1,3}(?:\.\d{1,3}){3})\b",
    re.IGNORECASE,
)
_WINWS2_IP_HOST_RE = re.compile(
    r"\bip=(\d{1,3}(?:\.\d{1,3}){3})\b[^\r\n]*?\bhostname='([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,})'",
    re.IGNORECASE,
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SINGBOX_CONN_ERR_RE = re.compile(
    r"open connection to (?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})|[a-z0-9.-]+):(\d{1,5})\b[^\r\n]*?(?:i/o timeout|connection reset|EOF|refused|forcibly closed|context deadline exceeded)",
    re.IGNORECASE,
)
_SINGBOX_DIAL_IP_RE = re.compile(
    r"\bdial (?:tcp|udp)[46]?\s+(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})\b",
    re.IGNORECASE,
)
_SINGBOX_ARROW_IP_RE = re.compile(
    r"->(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})\b",
)


_TELEMETRY_NOISE_SUFFIXES: tuple[str, ...] = (
    "aka.ms",
    "nel.cloudflare.com",
    "nelreports.net",
    "windowsupdate.com",
    "update.microsoft.com",
    "events.data.microsoft.com",
    "telemetry.microsoft.com",
    "dsp.mp.microsoft.com",
    "msedge.net",
    "trafficmanager.net",
    "msftconnecttest.com",
    "msftncsi.com",
    "cloudmessaging.edge.microsoft.com",
    "update.googleapis.com",
    "api.met.no",
    "glasswire.com",
    "digicert.com",
    "sectigo.com",
    "pki.goog",
    "lencr.org",
)

_PTR_ONLY_SUFFIXES: tuple[str, ...] = (
    "deploy.static.akamaitechnologies.com",
    "bc.googleusercontent.com",
    "compute.amazonaws.com",
    "compute-1.amazonaws.com",
    "in-addr.arpa",
    "ip6.arpa",
)
_RDNS_PTR_CDN_KEYS: frozenset[str] = frozenset(
    {"1e100.net", "akamaitechnologies.com", "akamaiedge.net", "edgekey.net", "fastly.net"}
)
_RDNS_PTR_SUFFIXES: tuple[str, ...] = tuple(
    dict.fromkeys([*sorted(get_multi_tenant_cdn_suffixes() & _RDNS_PTR_CDN_KEYS), *_PTR_ONLY_SUFFIXES])
)
_WEB_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})
_STOREFRONT_LAUNCHER_PROCESSES_LOW: frozenset[str] = frozenset(
    {
        "epicgameslauncher.exe",
        "epicwebhelper.exe",
        "steam.exe",
        "steamwebhelper.exe",
        "steamservice.exe",
        "eadesktop.exe",
        "galaxyclient.exe",
        "battle.net.exe",
        "minecraftlauncher.exe",
        "riotclientservices.exe",
        "riotclientux.exe",
    }
)
_RDNS_PTR_PREFIX_RE = re.compile(
    r"^(?:a\d+-\d+-\d+-\d+|ec2-\d+-\d+-\d+-\d+|server-\d+-\d+-\d+-\d+|(?:\d{1,3}-){3}\d{1,3})\.",
    re.IGNORECASE,
)


def _is_rdns_ptr_hostname(domain: str | None) -> bool:
    """Return True for reverse-DNS PTR infrastructure names whose SNI differs from real app SNI."""
    low = (domain or "").strip().lower().rstrip(".")
    if not low or low == "—":
        return False
    if _RDNS_PTR_PREFIX_RE.match(low):
        return True
    if low.startswith("server-") and low.endswith(".r.cloudfront.net"):
        return True
    return any(low == s or low.endswith("." + s) for s in _RDNS_PTR_SUFFIXES)


_TG_WS_FRONTING_RE = re.compile(r"^kws\d+(?:-\d+)?\.", re.IGNORECASE)


def _is_tg_ws_fronting_domain(domain: str | None) -> bool:
    """Return True for internal tg-ws-proxy Cloudflare fronting subdomains (kws1.*, kws2.web.telegram.org)."""
    low = (domain or "").strip().lower().rstrip(".")
    return bool(low and _TG_WS_FRONTING_RE.match(low))


def _is_ru_auto_heal_excluded(domain: str | None) -> bool:
    """Return True for Russian ccTLDs (.ru, .su, .рф, .xn--p1ai) that auto_heal must never churn."""
    low = (domain or "").strip().lower().strip(".")
    if not low or low == "—":
        return False
    return low in ("ru", "su", "рф", "xn--p1ai") or low.endswith((".ru", ".su", ".рф", ".xn--p1ai"))


def _is_telemetry_noise_domain(domain: str | None) -> bool:
    """Return True for OS telemetry / CRL / OCSP / NCSI / rDNS PTR / DNS-infra domains."""
    low = (domain or "").strip().lower().rstrip(".")
    if not low or low == "—":
        return False
    if _is_rdns_ptr_hostname(low):
        return True
    if is_dns_infra_domain(low) or _is_tg_ws_fronting_domain(low):
        return True
    if low.startswith(("ocsp.", "crl.")):
        return True
    return any(low == s or low.endswith("." + s) for s in _TELEMETRY_NOISE_SUFFIXES)


_is_ip_literal = is_ip_address


_SINGBOX_IP_PORT_RE = re.compile(
    r"(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})\b"
)


def _parse_singbox_failed_endpoints(sb_tail: str) -> tuple[set[str], set[tuple[str, int]]]:
    """Extract failed external IPs and `(ip, port)` endpoints from sing-box error log lines."""
    ip_only: set[str] = set()
    endpoints: set[tuple[str, int]] = set()
    if not sb_tail:
        return ip_only, endpoints
    clean_tail = _ANSI_RE.sub("", sb_tail)
    for m in _SINGBOX_CONN_ERR_RE.finditer(clean_tail):
        line_text = m.group(0)
        port = 0
        ip_cand = m.group(1) or m.group(2)
        if not ip_cand:
            dial_m = _SINGBOX_DIAL_IP_RE.search(line_text)
            if dial_m:
                ip_cand = dial_m.group(1) or dial_m.group(2)
        if not ip_cand:
            arrow_m = _SINGBOX_ARROW_IP_RE.search(line_text)
            if arrow_m:
                ip_cand = arrow_m.group(1) or arrow_m.group(2)
        if ip_cand and _is_external_ip(ip_cand):
            for pm in _SINGBOX_IP_PORT_RE.finditer(line_text):
                p_ip = pm.group(1) or pm.group(2)
                if p_ip == ip_cand:
                    try:
                        port = int(pm.group(3) or 0)
                    except (TypeError, ValueError):
                        port = 0
                    break
            if port > 0:
                endpoints.add((ip_cand, port))
            else:
                ip_only.add(ip_cand)
    return ip_only, endpoints


def _parse_singbox_failed_ips(sb_tail: str) -> set[str]:
    ip_only, endpoints = _parse_singbox_failed_endpoints(sb_tail)
    return ip_only | {ip for ip, _port in endpoints}


_SINGBOX_DNS_CNAME_RE = re.compile(
    r"\[(\d+)\s+[^\]]+\]\s+dns:\s+(?:exchanged|cached)\s+CNAME\s+([a-z0-9._-]+\.[a-z]{2,})\.?\s+\d+\s+IN\s+CNAME\s+([a-z0-9._-]+\.[a-z]{2,})\.?",
    re.IGNORECASE,
)
_SINGBOX_DNS_A_RE = re.compile(
    r"(?:\[(\d+)\s+[^\]]+\]\s+)?dns:\s+(?:exchanged|cached)\s+A\s+([a-z0-9._-]+\.[a-z]{2,})\.?\s+\d+\s+IN\s+A\s+(\d{1,3}(?:\.\d{1,3}){3})\b",
    re.IGNORECASE,
)
_SINGBOX_CLOSED_ERR_RE = re.compile(
    r"connection (?:download|upload) closed:[^\r\n]*->(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5}):[^\r\n]*?(?:connection reset|forcibly closed|i/o timeout|\bEOF\b)",
    re.IGNORECASE,
)
_SINGBOX_OPEN_HOST_RE = re.compile(
    r"open connection to ([a-z0-9.-]+\.[a-z]{2,}):(\d{1,5})\b",
    re.IGNORECASE,
)


def _parse_singbox_dns_ip_map(sb_tail: str) -> dict[str, str]:
    """Parse sing-box `dns: exchanged/cached CNAME/A` lines into IP -> original queried domain."""
    if not sb_tail:
        return {}
    clean_tail = _ANSI_RE.sub("", sb_tail)
    cname_root: dict[str, str] = {}
    alias_to_root: dict[str, str] = {}
    dns_map: dict[str, str] = {}
    for line in clean_tail.splitlines():
        cm = _SINGBOX_DNS_CNAME_RE.search(line)
        if cm:
            cid = cm.group(1)
            src = cm.group(2).lower().rstrip(".")
            dst = cm.group(3).lower().rstrip(".")
            root = cname_root.setdefault(cid, alias_to_root.get(src, src))
            alias_to_root[dst] = root
            continue
        am = _SINGBOX_DNS_A_RE.search(line)
        if am:
            cid = am.group(1) or ""
            host_low = am.group(2).lower().rstrip(".")
            ip_val = am.group(3)
            dom = (cname_root.get(cid) if cid else None) or alias_to_root.get(host_low) or host_low
            if dom and not _is_ip_literal(dom) and _is_external_ip(ip_val):
                dns_map[ip_val] = dom
    return dns_map


def _parse_singbox_failed_targets(sb_tail: str) -> list[str]:
    """Extract recently failed external IPs or hostnames from the tail of sing-box.log."""
    if not sb_tail:
        return []
    clean_tail = _ANSI_RE.sub("", sb_tail)
    recent_lines = clean_tail.splitlines()[-160:]
    targets: list[str] = []
    seen: set[str] = set()
    for line in reversed(recent_lines):
        cand: str | None = None
        m = _SINGBOX_CONN_ERR_RE.search(line)
        if m:
            line_text = m.group(0)
            ip_cand = m.group(1) or m.group(2)
            if not ip_cand:
                dial_m = _SINGBOX_DIAL_IP_RE.search(line_text)
                if dial_m:
                    ip_cand = dial_m.group(1) or dial_m.group(2)
            if not ip_cand:
                arrow_m = _SINGBOX_ARROW_IP_RE.search(line_text)
                if arrow_m:
                    ip_cand = arrow_m.group(1) or arrow_m.group(2)
            port_val = 0
            if ip_cand:
                for pm in _SINGBOX_IP_PORT_RE.finditer(line_text):
                    if (pm.group(1) or pm.group(2)) == ip_cand:
                        try:
                            port_val = int(pm.group(3) or 0)
                        except (TypeError, ValueError):
                            port_val = 0
                        break
            if ip_cand and _is_external_ip(ip_cand) and (port_val == 0 or port_val in _WEB_PORTS):
                cand = ip_cand
            elif not (ip_cand and port_val > 0 and port_val not in _WEB_PORTS):
                host_m = _SINGBOX_OPEN_HOST_RE.search(line_text)
                if host_m:
                    host_val = host_m.group(1).lower().rstrip(".")
                    try:
                        host_port = int(host_m.group(2) or 0)
                    except (TypeError, ValueError):
                        host_port = 0
                    if host_val and not _is_ip_literal(host_val) and (host_port == 0 or host_port in _WEB_PORTS):
                        cand = host_val
        if cand is None:
            cm = _SINGBOX_CLOSED_ERR_RE.search(line)
            if cm:
                ip_cand = cm.group(1) or cm.group(2)
                try:
                    cport = int(cm.group(3) or 0)
                except (TypeError, ValueError):
                    cport = 0
                if ip_cand and _is_external_ip(ip_cand) and (cport == 0 or cport in _WEB_PORTS):
                    cand = ip_cand
        if cand and cand not in seen:
            seen.add(cand)
            targets.append(cand)
    return targets


def _parse_clash_conn_age_sec(start_raw: Any, now_dt: datetime | None = None) -> float | None:
    """Parse Clash API RFC3339/ISO-8601 connection start timestamp and return age in seconds."""
    if not start_raw or not isinstance(start_raw, str):
        return None
    parsed = parse_iso_utc(start_raw)
    if parsed is None:
        return None
    cur = ensure_utc(now_dt) if now_dt is not None else datetime.now(timezone.utc)
    return max(0.0, (cur - parsed).total_seconds())


def _node_has_healthy_connections(clash_conns: list[dict[str, Any]], node_tag: str) -> bool:
    """Return True if any live Clash connection through `node_tag` has bidirectional traffic."""
    clean_tag = (node_tag or "").strip()
    if not clean_tag or not clash_conns:
        return False
    for c in clash_conns:
        if not isinstance(c, dict):
            continue
        if clean_tag not in (c.get("chains") or []):
            continue
        try:
            up = int(c.get("upload") or 0)
            dn = int(c.get("download") or 0)
        except (TypeError, ValueError):
            continue
        if up > 0 and dn > 0:
            return True
    return False


def _node_rx_bytes_snapshot(clash_conns: list[dict[str, Any]], node_tag: str) -> dict[str, int]:
    """Map active Clash connection IDs on `node_tag` to their cumulative download bytes."""
    clean_tag = (node_tag or "").strip()
    snap: dict[str, int] = {}
    if not clean_tag or not clash_conns:
        return snap
    for idx, c in enumerate(clash_conns):
        if not isinstance(c, dict):
            continue
        if clean_tag not in (c.get("chains") or []):
            continue
        try:
            dn = int(c.get("download") or 0)
        except (TypeError, ValueError):
            continue
        cid = str(c.get("id") or f"idx-{idx}")
        snap[cid] = dn
    return snap


def _node_has_growing_rx(before: dict[str, int], after: dict[str, int]) -> bool:
    """Return True if any connection on the node received more bytes since `before`."""
    if not after:
        return False
    for cid, dn_after in after.items():
        if dn_after > before.get(cid, 0):
            return True
    return False


def _is_external_ip(ip_str: str) -> bool:
    """Return True if ip_str is a routable/external address (keeps RFC 5737 test IPs for unit tests)."""
    clean = ip_str.split("%", 1)[0].strip()
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return not any(addr in net for net in _LOCAL_NETWORKS)


_SHARED_CDN_ANYCAST_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # Cloudflare
        "104.16.0.0/12",
        "172.64.0.0/13",
        "188.114.96.0/22",
        "162.158.0.0/15",
        "198.41.128.0/17",
        "108.162.192.0/18",
        "141.101.64.0/18",
        "190.93.240.0/20",
        "197.234.240.0/22",
        # AWS CloudFront
        "13.32.0.0/15",
        "13.35.0.0/16",
        "13.224.0.0/14",
        "18.64.0.0/14",
        "52.84.0.0/15",
        "54.182.0.0/16",
        "54.192.0.0/16",
        "99.84.0.0/16",
        "108.156.0.0/14",
        "143.204.0.0/16",
        # Fastly
        "151.101.0.0/16",
        "199.232.0.0/16",
        # Akamai
        "23.32.0.0/11",
        "23.192.0.0/11",
        "104.64.0.0/10",
        # Google / GGC shared frontends
        "142.250.0.0/15",
        "172.217.0.0/16",
        "216.58.192.0/19",
    )
)


def _is_shared_cdn_anycast_ip(ip_str: str) -> bool:
    """Return True for multi-tenant shared CDN anycast IPs (Cloudflare/CloudFront/Akamai/Fastly/Google) unsafe to attribute from history."""
    clean = ip_str.split("%", 1)[0].strip()
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return any(addr in net for net in _SHARED_CDN_ANYCAST_NETS)


def _tail_text(path: Path, max_bytes: int = 32768) -> str:
    if not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            return f.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _match_decision_domain(host: str | None, decisions_map: dict[tuple[str, str], Decision]) -> tuple[str | None, Decision | None]:
    """Match an observed domain/hostname against exact or parent-suffix decisions via shared matcher."""
    from netdoctor.core.domain_utils import lookup_domain_suffix_value

    if not host:
        return None, None
    low = host.lower().strip(".")
    for proto in ("tls", "quic", "http"):
        proto_map = {d: dec for (d, p), dec in decisions_map.items() if p == proto}
        matched = lookup_domain_suffix_value(low, proto_map)
        if matched is not None:
            return matched[0], matched[1]
    return low, None


DNS_CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("popular", "Популярные", "Базовые мировые и российские DNS"),
    ("security", "Безопасные", "Защита от вирусов, рекламы или 18+"),
    ("uncommon", "Малоизвестные", "реже попадают под блокировки"),
    ("ai_bypass", "Для ИИ", "серверы сообщества — ChatGPT, Claude, Grok, Spotify"),
    ("custom", "Мои DNS", "добавленные пользователем вручную"),
)


def _dns(
    dns_id: str,
    name: str,
    ip: str,
    description: str,
    category: str,
    badges: list[str],
    doh_url: str = "",
    *,
    doh_broken: bool = False,
    role: str | None = None,
    filtered: bool | None = None,
) -> dict[str, Any]:
    eff_role = role if role is not None else ("smartdns" if category == "ai_bypass" else "standard")
    eff_filtered = bool(filtered) if filtered is not None else (category == "security")
    return {
        "id": dns_id,
        "name": name,
        "ip": ip,
        "description": description,
        "category": category,
        "badges": badges,
        "doh_url": doh_url,
        "builtin": True,
        "doh_broken": doh_broken,
        "role": eff_role,
        "filtered": eff_filtered,
    }


def is_smartdns_server(srv: dict[str, Any] | None) -> bool:
    """Return True if DNS catalog entry has role 'smartdns' (or legacy category 'ai_bypass')."""
    if not isinstance(srv, dict):
        return False
    role = str(srv.get("role") or "").strip().lower()
    if role:
        return role == "smartdns"
    return str(srv.get("category") or "").strip().lower() == "ai_bypass"


def is_filtered_dns_server(srv: dict[str, Any] | None) -> bool:
    """Return True if DNS catalog entry applies content/malware/ad filtering."""
    if not isinstance(srv, dict):
        return False
    if "filtered" in srv:
        return bool(srv["filtered"])
    return str(srv.get("category") or "").strip().lower() == "security"


def _get_disabled_smartdns_ids(storage: Storage | None) -> set[str]:
    """Return SmartDNS provider IDs explicitly excluded from the pool by the user."""
    if storage is None:
        return set()
    raw = storage.get_setting("smartdns_disabled_ids", "[]")
    try:
        items = json.loads(raw) if raw else []
    except Exception:
        items = []
    return {str(x).strip() for x in items if str(x).strip()} if isinstance(items, list) else set()


def _doh_rank_penalty(srv: dict[str, Any]) -> float:
    """Prefer non-blocked DoH resolvers over ISP-blocked ones (1.1.1.1 / 8.8.8.8)."""
    badges_low = [str(b).lower() for b in (srv.get("badges") or [])]
    if "блокируется" in badges_low:
        return 35.0
    if "под угрозой" in badges_low:
        return 10.0
    return 0.0


BUILTIN_DNS_CATALOG: list[dict[str, Any]] = [
    # Стандартные DoH (6)
    _dns("cloudflare", "Cloudflare", "1.1.1.1", "Быстрый и приватный", "popular", ["блокируется", "DNSSEC", "IPv6", "DoH"], "https://1.1.1.1/dns-query", role="standard", filtered=False),
    _dns("quad9", "Quad9", "9.9.9.9", "Антивирус, без цензуры", "security", ["DNSSEC", "IPv6", "DoH"], "https://dns.quad9.net/dns-query", role="standard", filtered=False),
    _dns("google", "Google DNS", "8.8.8.8", "Надёжный", "popular", ["блокируется", "DNSSEC", "IPv6", "DoH"], "https://8.8.8.8/dns-query", role="standard", filtered=False),
    _dns("adguard", "AdGuard", "94.140.14.14", "Без рекламы", "security", ["под угрозой", "DNSSEC", "IPv6", "DoH"], "https://dns.adguard-dns.com/dns-query", role="standard", filtered=True),
    _dns("controld_free", "Control D", "76.76.2.0", "Без фильтров и записи", "uncommon", ["IPv6", "DoH"], "https://freedns.controld.com/p0", role="standard", filtered=False),
    _dns("controld_adblock", "Control D Без рекламы", "76.76.2.2", "Без рекламы и слежки", "security", ["IPv6", "DoH"], "https://freedns.controld.com/p2", role="standard", filtered=True),
    # SmartDNS (3) — SNI-прокси для режима dpi_only
    _dns("comss_dns", "Comss DNS", "91.107.124.176", "Нейросети и сайты, без рекламы", "ai_bypass", ["DoH"], "https://dns.comss.one/dns-query", role="smartdns", filtered=False),
    _dns("malw_link_2", "Malw.link", "164.5.224.81", "SmartDNS прокси для ИИ и сайтов", "ai_bypass", ["DNSSEC", "DoH"], "https://dns.malw.link/dns-query", role="smartdns", filtered=False),
    _dns("xbox_dns", "Xbox DNS", "111.88.96.54", "SmartDNS прокси для ИИ и игр", "ai_bypass", ["DoH", "SmartDNS"], "https://xbox-dns.ru/dns-query", role="smartdns", filtered=False),
]

_LEGACY_SMARTDNS_IDS: frozenset[str] = frozenset(
    {
        "comss_dns",
        "comss_east",
        "comss_west",
        "zapret_dns",
        "astracat",
        "geohide",
        "geohide_eu",
        "geohide_us",
        "malw_link",
        "malw_link_2",
        "bezmezhau",
        "dns_ai",
        "xbox_dns",
    }
)



_DNS_INFRA_EXPLICIT: tuple[str, ...] = (
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "quad9.net",
    "adguard-dns.com",
    "dns.adguard.com",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.comss.one",
    "dns.malw.link",
    "xbox-dns.ru",
    "doh.libredns.gr",
    "dnsforge.de",
    "dnsdoh.art",
    "wikimedia-dns.org",
    "rethinkdns.com",
    "joindns4.eu",
    "cleanbrowsing.org",
    "controld.com",
    "doh.dns.sb",
    "dns.gcorelabs.com",
    "odvr.nic.cz",
    "canadianshield.cira.ca",
    "doh.ffmuc.net",
    "dns.alidns.com",
    "doh.pub",
)


def _build_dns_infra_domains() -> frozenset[str]:
    hosts: set[str] = set(_DNS_INFRA_EXPLICIT)
    for item in BUILTIN_DNS_CATALOG:
        doh_url = str(item.get("doh_url") or "").strip()
        if not doh_url:
            continue
        parsed_host = (urllib.parse.urlparse(doh_url).hostname or "").strip().lower().rstrip(".")
        if parsed_host and not _is_ip_literal(parsed_host):
            hosts.add(parsed_host)
    return frozenset(hosts)


_DNS_INFRA_DOMAINS: frozenset[str] = _build_dns_infra_domains()


def is_dns_infra_domain(domain: str | None) -> bool:
    """Return True for DoH/DNS resolver endpoints that must never be bypassed through themselves."""
    low = (domain or "").strip().lower().rstrip(".")
    if not low or low == "—":
        return False
    return any(low == h or low.endswith("." + h) for h in _DNS_INFRA_DOMAINS)


SERVICE_PRESETS: dict[str, dict[str, Any]] = get_service_presets()

_AI_SERVICE_DOMAINS = frozenset(get_geo_sensitive_domains())


async def _query_doh_pinned_ip(
    domain: str,
    ip: str,
    sni: str,
    path: str = "/dns-query",
    port: int = 443,
    timeout: float = 1.8,
) -> list[str]:
    """Query an RFC 8484 DoH server directly at `ip:port` using TLS SNI=`sni` (with HTTP/2 fallback)."""
    wire = dns.message.make_query(domain, "A").to_wire()
    need_h2 = False
    try:
        ctx = ssl.create_default_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni),
            timeout=timeout,
        )
        try:
            req = (
                f"POST {path or '/dns-query'} HTTP/1.1\r\n"
                f"Host: {sni}\r\n"
                "Content-Type: application/dns-message\r\n"
                "Accept: application/dns-message\r\n"
                f"Content-Length: {len(wire)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + wire
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            raw = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        finally:
            writer.close()
        if b"\r\n\r\n" in raw:
            head, body = raw.split(b"\r\n\r\n", 1)
            status_line = head.splitlines()[0]
            if b"200" in status_line:
                ans = dns.message.from_wire(body)
                return [
                    item.address
                    for rrset in ans.answer
                    if rrset.rdtype == dns.rdatatype.A
                    for item in rrset
                    if not is_stub_ip(item.address)
                ]
            if b"505" in status_line:
                need_h2 = True
    except Exception:
        need_h2 = True

    if need_h2 and sni:
        try:
            port_part = f":{port}" if port != 443 else ""
            url = f"https://{sni}{port_part}{path or '/dns-query'}"
            async with httpx.AsyncClient(http2=True, verify=ssl.create_default_context(), timeout=timeout, trust_env=False) as client:
                resp = await client.post(
                    url,
                    content=wire,
                    headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
                )
                if resp.status_code == 200:
                    ans = dns.message.from_wire(resp.content)
                    return [
                        item.address
                        for rrset in ans.answer
                        if rrset.rdtype == dns.rdatatype.A
                        for item in rrset
                        if not is_stub_ip(item.address)
                    ]
        except Exception:
            pass
    return []


async def _query_udp_dns_physical(domain: str, dns_ip: str, timeout: float = 1.8) -> list[str]:
    """Resolve `domain` A records via UDP/53 bound to the physical egress NIC (bypassing TUN)."""
    wire = dns.message.make_query(domain, "A").to_wire()
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        iface = detect_physical_egress_iface()
        if iface is not None:
            _apply_windows_unicast_if(sock, iface)
        sock.sendto(wire, (dns_ip, 53))
        data = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=timeout)
        ans = dns.message.from_wire(data)
        return [
            item.address
            for rrset in ans.answer
            if rrset.rdtype == dns.rdatatype.A
            for item in rrset
            if not is_stub_ip(item.address)
        ]
    except Exception:
        return []
    finally:
        try:
            sock.close()
        except OSError:
            pass


class DnsLayerOrchestrator:
    """Layer 1 orchestrator: 36+ bypass & custom DNS catalog, DoH/DNS RTT probing, and DNS poison handling."""

    DOH_SERVERS: tuple[tuple[str, str], ...] = (
        ("1.1.1.1", "Cloudflare"),
        ("8.8.8.8", "Google"),
        ("9.9.9.9", "Quad9"),
    )

    def get_all_dns_servers(self, storage: Storage | None = None) -> list[dict[str, Any]]:
        """Return built-in 35 DNS servers plus user-defined custom DNS entries with role/filtered metadata."""
        servers = [dict(item) for item in BUILTIN_DNS_CATALOG]
        if storage is not None:
            for item in storage.get_custom_dns_list():
                entry = dict(item)
                cat = str(entry.get("category") or "").strip().lower()
                entry.setdefault("role", "smartdns" if cat == "ai_bypass" else "standard")
                entry.setdefault("filtered", cat == "security")
                servers.append(entry)
        return servers

    def get_active_dns(self, storage: Storage | None = None) -> dict[str, Any]:
        """Return currently selected DNS server dict (defaults to Quad9 9.9.9.9)."""
        servers = self.get_all_dns_servers(storage)
        active_id = storage.get_setting("active_dns_id", "quad9") if storage is not None else "quad9"
        for s in servers:
            if s["id"] == active_id:
                return s
        return servers[0]

    def get_base_dns(self, storage: Storage | None = None, net_key: str | None = None) -> dict[str, Any] | None:
        """Return configured non-SmartDNS base resolver for this network (or global), if set and valid."""
        if storage is None:
            return None
        servers = self.get_all_dns_servers(storage)
        base_id = ""
        if net_key:
            base_id = storage.get_setting(f"base_dns_id:{net_key}", "").strip()
        if not base_id:
            base_id = storage.get_setting("base_dns_id", "").strip()
        if not base_id:
            return None
        for s in servers:
            if s["id"] == base_id and not is_smartdns_server(s):
                return s
        return None

    @staticmethod
    def _extract_doh_a_ips(content: bytes) -> list[str]:
        msg = dns.message.from_wire(content)
        ips: list[str] = []
        for rrset in msg.answer:
            if rrset.rdtype == dns.rdatatype.A:
                for item in rrset:
                    addr = getattr(item, "address", "")
                    if addr and not is_stub_ip(addr):
                        ips.append(addr)
        return ips

    @classmethod
    async def _probe_doh_realtime(
        cls,
        client: httpx.AsyncClient,
        wire_query: bytes,
        doh_url: str,
        timeout: float = 1.8,
    ) -> tuple[bool, float | None]:
        """Measure real DoH resolution RTT over a shared HTTP/2 client (preferring warm 2nd-query RTT)."""
        headers = {
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
        }
        try:
            t0 = time.perf_counter()
            resp = await client.post(doh_url, content=wire_query, headers=headers, timeout=timeout)
            cold_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code != 200 or not cls._extract_doh_a_ips(resp.content):
                return False, None
        except Exception:
            return False, None

        rtt_ms = cold_ms
        try:
            t1 = time.perf_counter()
            resp2 = await client.post(
                doh_url,
                content=wire_query,
                headers=headers,
                timeout=min(timeout, 1.2),
            )
            warm_ms = (time.perf_counter() - t1) * 1000.0
            if resp2.status_code == 200 and cls._extract_doh_a_ips(resp2.content):
                rtt_ms = warm_ms
        except Exception:
            pass
        return True, round(rtt_ms, 1)

    @staticmethod
    async def _probe_udp_dns(dns_ip: str, timeout: float = 1.2) -> tuple[bool, float | None]:
        """Measure real UDP/53 DNS A-record resolution RTT for non-DoH servers."""
        if not dns_ip:
            return False, None
        t0 = time.perf_counter()
        try:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = [dns_ip]
            resolver.port = 53
            resolver.lifetime = min(timeout, 1.2)
            ans = await resolver.resolve("example.com", "A")
            resolved_ips = [r.address for r in ans if not is_stub_ip(r.address)]
            if resolved_ips:
                return True, round((time.perf_counter() - t0) * 1000.0, 1)
        except Exception:
            pass
        return False, None

    async def select_live_doh_server(
        self,
        preferred: dict[str, Any] | None = None,
        *,
        base_dns: dict[str, Any] | None = None,
        storage: Storage | None = None,
        timeout: float = 2.5,
        allow_filtered_preferred: bool = False,
    ) -> dict[str, Any]:
        """Validate DoH upstream with a real HTTPS DNS query and auto-failover to a clean unfiltered standard DoH server."""
        all_servers = self.get_all_dns_servers(storage)

        def _is_eligible_doh(srv: dict[str, Any] | None, *, allow_filtered: bool = False) -> bool:
            if not isinstance(srv, dict):
                return False
            doh_url = str(srv.get("doh_url") or "").strip()
            return (
                not is_smartdns_server(srv)
                and (allow_filtered or not is_filtered_dns_server(srv))
                and not srv.get("doh_broken")
                and doh_url.startswith("https://")
            )

        ordered: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        if _is_eligible_doh(preferred, allow_filtered=allow_filtered_preferred):
            assert preferred is not None
            pid = str(preferred.get("id") or preferred.get("ip") or "")
            seen_ids.add(pid)
            ordered.append(dict(preferred))
        if _is_eligible_doh(base_dns, allow_filtered=allow_filtered_preferred):
            assert base_dns is not None
            bid = str(base_dns.get("id") or base_dns.get("ip") or "")
            if bid not in seen_ids:
                seen_ids.add(bid)
                ordered.append(dict(base_dns))
        unfiltered_cands = [
            cand
            for cand in all_servers
            if _is_eligible_doh(cand, allow_filtered=False)
        ]
        unfiltered_cands.sort(key=lambda s: (_doh_rank_penalty(s), str(s.get("id") or "")))
        for cand in unfiltered_cands:
            cid = str(cand.get("id") or cand.get("ip") or "")
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            ordered.append(dict(cand))

        fallback_default = dict(ordered[0]) if ordered else {}
        if not ordered:
            res = dict(fallback_default)
            res["alive"] = False
            res["ping_ms"] = None
            return res

        ssl_ctx = ssl.create_default_context()
        wire_query = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()
        limits = httpx.Limits(max_connections=16, max_keepalive_connections=16)
        async with httpx.AsyncClient(http2=True, verify=ssl_ctx, timeout=timeout, limits=limits, trust_env=False) as client:
            probed_ids: set[str] = set()
            for first_cand in (preferred, base_dns):
                if not _is_eligible_doh(first_cand, allow_filtered=allow_filtered_preferred):
                    continue
                assert first_cand is not None
                fc_id = str(first_cand.get("id") or first_cand.get("ip") or "")
                if fc_id in probed_ids:
                    continue
                probed_ids.add(fc_id)
                picked = dict(first_cand)
                ok_f, rtt_f = await self._probe_doh_realtime(client, wire_query, str(picked["doh_url"]).strip(), timeout=timeout)
                if ok_f:
                    picked["alive"] = True
                    picked["ping_ms"] = rtt_f
                    return picked

            rest = [
                s
                for s in ordered
                if str(s.get("id") or s.get("ip") or "") not in probed_ids
            ]
            sem = asyncio.Semaphore(6)

            async def _chk(srv: dict[str, Any]) -> tuple[dict[str, Any], bool, float | None]:
                async with sem:
                    ok, rtt = await self._probe_doh_realtime(client, wire_query, str(srv["doh_url"]).strip(), timeout=timeout)
                    return srv, ok, rtt

            checked = await asyncio.gather(*(_chk(s) for s in rest)) if rest else []
            alive_items = [(srv, rtt) for srv, ok, rtt in checked if ok]
            if alive_items:
                alive_items.sort(
                    key=lambda item: (
                        (float(item[1]) if item[1] is not None else 9999.0) + _doh_rank_penalty(item[0]),
                        str(item[0].get("id") or ""),
                    )
                )
                win_srv, win_rtt = alive_items[0]
                out = dict(win_srv)
                out["alive"] = True
                out["ping_ms"] = win_rtt
                return out

        offline_pick = (
            dict(preferred)
            if _is_eligible_doh(preferred, allow_filtered=allow_filtered_preferred)
            else dict(fallback_default)
        )
        offline_pick["alive"] = False
        offline_pick["ping_ms"] = None
        return offline_pick

    async def roll_base_dns(
        self,
        storage: Storage | None = None,
        probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        timeout: float = 2.5,
        category: str | None = None,
    ) -> dict[str, Any]:
        """Concurrently test unfiltered base resolvers via DoH (and warm all remaining catalog profiles on live run)."""
        all_servers = self.get_all_dns_servers(storage)
        allowed_cats = ("popular", "security", "uncommon", "custom")
        if category and category in allowed_cats:
            pool = [s for s in all_servers if s.get("category") == category and not s.get("doh_broken")]
            if not pool:
                pool = [
                    s
                    for s in all_servers
                    if not is_smartdns_server(s)
                    and not is_filtered_dns_server(s)
                    and not s.get("doh_broken")
                ]
        else:
            pool = [
                s
                for s in all_servers
                if s.get("category") in allowed_cats
                and not is_smartdns_server(s)
                and not is_filtered_dns_server(s)
                and not s.get("doh_broken")
            ]
        if not pool:
            raise RuntimeError("Нет доступных кандидатов обычного DNS для проверки")

        pool_ids = {str(s.get("id") or "") for s in pool}
        extra_warmup = (
            [s for s in all_servers if str(s.get("id") or "") not in pool_ids and not s.get("doh_broken")]
            if probe_fn is None
            else []
        )

        sem = asyncio.Semaphore(9)
        eff_timeout = max(float(timeout), 2.5) if probe_fn is None else float(timeout)

        async def _probe_with_client(
            srv: dict[str, Any],
            client: httpx.AsyncClient | None,
            wire_query: bytes | None,
        ) -> dict[str, Any]:
            async with sem:
                if probe_fn is not None:
                    res = dict(await probe_fn(srv))
                    res.setdefault("dns_id", srv["id"])
                    res.setdefault("server", srv)
                    return res
                doh_url = str(srv.get("doh_url") or "").strip()
                dns_ip = str(srv.get("ip") or "").strip()
                if doh_url.startswith("https://") and client is not None and wire_query is not None:
                    ok, rtt_ms = await self._probe_doh_realtime(client, wire_query, doh_url, timeout=eff_timeout)
                    return {
                        "dns_id": srv["id"],
                        "server": srv,
                        "ok": ok,
                        "doh_ok": ok,
                        "rtt_ms": rtt_ms,
                    }

                ok, rtt_ms = await self._probe_udp_dns(dns_ip, timeout=eff_timeout)
                return {
                    "dns_id": srv["id"],
                    "server": srv,
                    "ok": ok,
                    "doh_ok": False,
                    "rtt_ms": rtt_ms,
                }

        if probe_fn is not None:
            results = await asyncio.gather(*(_probe_with_client(s, None, None) for s in pool))
            all_results = list(results)
        else:
            ssl_ctx = ssl.create_default_context()
            wire_query = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()
            limits = httpx.Limits(max_connections=24, max_keepalive_connections=24)
            async with httpx.AsyncClient(http2=True, verify=ssl_ctx, timeout=eff_timeout, limits=limits, trust_env=False) as client:
                combined = await asyncio.gather(*(_probe_with_client(s, client, wire_query) for s in (*pool, *extra_warmup)))
            results = list(combined[: len(pool)])
            all_results = list(combined)

        working = [r for r in results if r.get("ok")]

        def _rank_key(r: dict[str, Any]) -> tuple[int, float, str]:
            srv = r["server"]
            badges_low = [str(b).lower() for b in (srv.get("badges") or [])]
            rtt = float(r.get("rtt_ms") if r.get("rtt_ms") is not None else 99999.0)
            bias = 35.0 if "блокируется" in badges_low else (10.0 if "под угрозой" in badges_low else 0.0)
            return (
                0 if r.get("doh_ok") else 1,
                rtt + bias,
                str(r.get("dns_id") or ""),
            )

        working.sort(key=_rank_key)
        selected: dict[str, Any] | None = None
        if working:
            win = working[0]
            selected = dict(win["server"])
            selected["ping_ms"] = win.get("rtt_ms")
            selected["alive"] = True
            selected["doh_ok"] = bool(win.get("doh_ok"))

        return {
            "selected": selected,
            "tested": len(pool),
            "alive": len(working),
            "results": working,
            "all_results": all_results,
        }

    async def probe_dns_catalog(
        self,
        servers: list[dict[str, Any]],
        timeout: float = 2.5,
    ) -> list[dict[str, Any]]:
        """Concurrently probe all DNS servers directly via DoH (no rigid 1.0s TCP pre-check)."""
        if not servers:
            return []

        sem = asyncio.Semaphore(9)
        doh_timeout = max(float(timeout), 2.5)
        needs_doh = any(
            str(s.get("doh_url") or "").strip().startswith("https://") and not s.get("doh_broken")
            for s in servers
        )

        async def _probe_one(
            srv: dict[str, Any],
            client: httpx.AsyncClient | None,
            wire_query: bytes | None,
        ) -> dict[str, Any]:
            async with sem:
                ip = str(srv.get("ip") or "").strip()
                doh_url = str(srv.get("doh_url") or "").strip()
                has_https_doh = doh_url.startswith("https://")
                primary_port = 443 if has_https_doh else 53
                enriched = dict(srv)

                # Direct DoH probe without rigid 1.0s TCP pre-check (handles CDN/mobile latency cleanly)
                if (
                    has_https_doh
                    and not srv.get("doh_broken")
                    and client is not None
                    and wire_query is not None
                ):
                    doh_ok, doh_ms = await self._probe_doh_realtime(client, wire_query, doh_url, timeout=doh_timeout)
                    enriched["alive"] = doh_ok
                    enriched["ping_ms"] = doh_ms if doh_ok else None
                    enriched["probe_port"] = 443
                    return enriched

                if not ip:
                    enriched["alive"] = False
                    enriched["ping_ms"] = None
                    enriched["probe_port"] = primary_port
                    return enriched

                res = await probe_tcp(ip, port=primary_port, timeout=min(doh_timeout, 2.0))
                if res.result == "ok" and not has_https_doh and not srv.get("doh_broken"):
                    udp_ok, udp_ms = await self._probe_udp_dns(ip, timeout=min(doh_timeout, 2.0))
                    enriched["alive"] = udp_ok
                    enriched["ping_ms"] = udp_ms if udp_ok else None
                    enriched["probe_port"] = 53
                    return enriched

                enriched["alive"] = res.result == "ok"
                enriched["ping_ms"] = round(res.rtt_ms, 1) if res.rtt_ms is not None else None
                enriched["probe_port"] = primary_port
                return enriched

        if not needs_doh:
            return await asyncio.gather(*(_probe_one(s, None, None) for s in servers))

        ssl_ctx = ssl.create_default_context()
        wire_query = dns.message.make_query("example.com", dns.rdatatype.A).to_wire()
        limits = httpx.Limits(max_connections=24, max_keepalive_connections=24)
        async with httpx.AsyncClient(http2=True, verify=ssl_ctx, timeout=doh_timeout, limits=limits, trust_env=False) as client:
            return await asyncio.gather(*(_probe_one(s, client, wire_query) for s in servers))

    async def probe_dns_server_for_domain(
        self,
        domain: str,
        srv: dict[str, Any],
        baseline_ips: set[str] | None = None,
        timeout: float = 1.8,
        require_proxy_validation: bool = False,
        min_https_bytes: int = 0,
    ) -> dict[str, Any]:
        """Resolve `domain` via a specific DNS server and verify TCP/443 reachability + SmartDNS proxy validity."""
        t0 = time.perf_counter()
        resolved_ips: list[str] = []
        dns_ip = str(srv.get("ip") or "").strip()
        doh_url = str(srv.get("doh_url") or "").strip()
        has_https_doh = doh_url.startswith("https://")
        parsed_doh = urllib.parse.urlparse(doh_url) if has_https_doh else None
        doh_host = (parsed_doh.hostname or "") if parsed_doh is not None else ""
        doh_path = (parsed_doh.path or "/dns-query") if parsed_doh is not None else "/dns-query"
        doh_port = int(parsed_doh.port or 443) if parsed_doh is not None else 443
        doh_has_domain_sni = bool(doh_host and not self._is_ip_literal(doh_host))
        doh_ok = not has_https_doh

        if has_https_doh and doh_has_domain_sni:
            if probe_dns is _ORIG_PROBE_DNS and self._is_ip_literal(dns_ip):
                resolved_ips = await _query_doh_pinned_ip(
                    domain, dns_ip, doh_host, path=doh_path, port=doh_port, timeout=timeout
                )
                doh_ok = bool(resolved_ips)
            else:
                doh_res = await probe_dns(domain, doh_url=doh_url, timeout=timeout)
                if doh_res.doh == "ok":
                    resolved_ips = [ip for ip in doh_res.doh_ips if not is_stub_ip(ip)]
                    doh_ok = bool(resolved_ips)

        if not resolved_ips and dns_ip:
            if os.name == "nt" and dns.asyncresolver.Resolver.resolve is _ORIG_UDP_RESOLVE:
                resolved_ips = await _query_udp_dns_physical(domain, dns_ip, timeout=timeout)
            else:
                try:
                    resolver = dns.asyncresolver.Resolver(configure=False)
                    resolver.nameservers = [dns_ip]
                    resolver.port = 53
                    resolver.lifetime = timeout
                    ans = await resolver.resolve(domain, "A")
                    resolved_ips = [r.address for r in ans if not is_stub_ip(r.address)]
                except Exception:
                    resolved_ips = []

        if not resolved_ips and has_https_doh and not doh_has_domain_sni:
            doh_res = await probe_dns(domain, doh_url=doh_url, timeout=timeout)
            if doh_res.doh == "ok":
                resolved_ips = [ip for ip in doh_res.doh_ips if not is_stub_ip(ip)]
                doh_ok = bool(resolved_ips)

        if not resolved_ips:
            return {
                "dns_id": srv["id"],
                "name": srv["name"],
                "ip": dns_ip,
                "category": srv.get("category"),
                "ok": False,
                "doh_ok": False if has_https_doh else True,
                "resolved_ips": [],
                "rtt_ms": None,
                "is_proxy_ip": False,
                "proxy_valid": False,
            }

        base_ips_set = {str(ip).strip() for ip in (baseline_ips or ()) if str(ip).strip()}
        is_proxy_ip = bool(base_ips_set) and not ips_overlap_or_same_subnet24(resolved_ips, base_ips_set)

        clean_dom = domain.strip().lower().strip(".")
        is_ai_service = any(clean_dom == d or clean_dom.endswith("." + d) for d in _AI_SERVICE_DOMAINS)
        needs_proxy_check = require_proxy_validation or is_ai_service
        needs_https_probe = needs_proxy_check or min_https_bytes > 0

        # Differential filter: if SmartDNS returned same IP or same /24 as real DoH, it does not proxy this domain.
        if needs_proxy_check and base_ips_set and not is_proxy_ip:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {
                "dns_id": srv["id"],
                "name": srv["name"],
                "ip": dns_ip,
                "category": srv.get("category"),
                "ok": False,
                "doh_ok": doh_ok,
                "resolved_ips": resolved_ips,
                "rtt_ms": elapsed_ms,
                "is_proxy_ip": False,
                "proxy_valid": False,
            }

        if has_https_doh and not doh_has_domain_sni and not doh_ok:
            tcp_res, doh_check = await asyncio.gather(
                probe_tcp(resolved_ips[0], port=443, timeout=timeout),
                probe_dns(domain, doh_url=doh_url, timeout=min(timeout, 1.2)),
            )
            doh_ok = doh_check.doh == "ok" and any(not is_stub_ip(ip) for ip in doh_check.doh_ips)
        else:
            tcp_res = await probe_tcp(resolved_ips[0], port=443, timeout=timeout)

        tls_ok = False
        if tcp_res.result == "ok":
            tls_status, _ = await _single_tls_handshake(
                resolved_ips[0], 443, domain, verify=False, timeout=timeout
            )
            tls_ok = tls_status == "ok"

        proxy_valid = False
        if tls_ok and needs_https_probe:
            try:
                req_bytes = max(1, int(min_https_bytes))
                stall_res = await probe_stall(
                    resolved_ips[0],
                    sni=domain,
                    expected_min_bytes=req_bytes,
                    timeout=min(timeout, 2.5 if min_https_bytes > 0 else 2.0),
                )
                loc_low = str(getattr(stall_res, "location", "") or "").lower()
                bytes_read = int(getattr(stall_res, "bytes_read", 0) or 0)
                status = stall_res.http_status
                cf_chal = bool(getattr(stall_res, "cf_challenge", False))
                geo_redirect = "/sorry" in loc_low or "/faq" in loc_low or "unsupported" in loc_low
                http_rejected = (
                    status in (429, 451)
                    or (status == 403 and not cf_chal)
                    or (status not in (200, 301, 302, 401, 403, 404))
                )
                if (
                    stall_res.result in ("reset", "timeout", "stall")
                    or (min_https_bytes > 0 and bytes_read < min_https_bytes)
                    or getattr(stall_res, "isp_block_detected", False)
                    or getattr(stall_res, "geo_block_detected", False)
                    or geo_redirect
                    or http_rejected
                ):
                    tls_ok = False
                elif needs_proxy_check:
                    proxy_valid = True
                else:
                    proxy_valid = bool(is_proxy_ip)
            except Exception:
                tls_ok = False
        elif tls_ok:
            proxy_valid = bool(is_proxy_ip)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "dns_id": srv["id"],
            "name": srv["name"],
            "ip": dns_ip,
            "category": srv.get("category"),
            "ok": tls_ok,
            "doh_ok": doh_ok,
            "resolved_ips": resolved_ips,
            "rtt_ms": elapsed_ms,
            "is_proxy_ip": is_proxy_ip,
            "proxy_valid": proxy_valid,
        }

    @staticmethod
    def _is_ip_literal(value: str) -> bool:
        return is_ip_address(value)

    def _pick_clean_doh_url(self, storage: Storage | None = None) -> str:
        """Pick an unfiltered standard DoH URL for empirical SmartDNS baseline resolution."""
        for cand in (self.get_base_dns(storage), *self.get_all_dns_servers(storage)):
            if (
                isinstance(cand, dict)
                and not is_smartdns_server(cand)
                and not is_filtered_dns_server(cand)
                and not cand.get("doh_broken")
            ):
                u = str(cand.get("doh_url") or "").strip()
                if u.startswith("https://"):
                    return u
        return "https://1.1.1.1/dns-query"

    async def probe_smartdns_pool_for_domain(
        self,
        domain: str,
        *,
        storage: Storage | None = None,
        baseline_ips: set[str] | None = None,
        doh_url: str | None = None,
        probe_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Run differential SmartDNS pool probe for `domain` and return winning provider or VPN escalation."""
        clean_dom = domain.strip().lower()
        all_servers = self.get_all_dns_servers(storage)
        disabled_ids = _get_disabled_smartdns_ids(storage)
        pool = [
            s
            for s in all_servers
            if is_smartdns_server(s) and not s.get("doh_broken") and str(s.get("id") or "") not in disabled_ids
        ]
        if baseline_ips is None and probe_fn is None:
            try:
                clean_doh = doh_url or self._pick_clean_doh_url(storage)
                base_res = await probe_dns(clean_dom, doh_url=clean_doh, timeout=min(timeout, 1.5))
                baseline_ips = set(base_res.doh_ips or base_res.system_ips or [])
            except Exception:
                baseline_ips = set()

        sem = asyncio.Semaphore(8)

        async def _eval(srv: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                if probe_fn is not None:
                    res = dict(await probe_fn(clean_dom, srv))
                else:
                    res = await self.probe_dns_server_for_domain(
                        clean_dom,
                        srv,
                        baseline_ips=baseline_ips,
                        timeout=timeout,
                        require_proxy_validation=True,
                    )
                res.setdefault("dns_id", srv["id"])
                res.setdefault("doh_broken", bool(srv.get("doh_broken", False)))
                return res

        results = await asyncio.gather(*(_eval(s) for s in pool)) if pool else []
        passing = [
            r for r in results
            if r.get("ok") and r.get("proxy_valid", True) and not r.get("doh_broken", False)
        ]
        if passing:
            passing.sort(
                key=lambda r: (
                    0 if r.get("doh_ok", True) else 1,
                    0 if r.get("is_proxy_ip") else 1,
                    r.get("rtt_ms") if r.get("rtt_ms") is not None else 9999.0,
                    str(r.get("dns_id") or ""),
                )
            )
            winner = passing[0]
            pid = str(winner["dns_id"])
            return {
                "ok": True,
                "provider_id": pid,
                "layer": "dns",
                "strategy_id": f"smartdns:{pid}",
                "fallback_strategies": [f"smartdns:{r['dns_id']}" for r in passing[1:3]],
                "rtt_ms": winner.get("rtt_ms"),
                "results": results,
            }
        return {
            "ok": False,
            "provider_id": None,
            "layer": "vpn",
            "strategy_id": "vpn-select",
            "fallback_strategies": [],
            "rtt_ms": None,
            "results": results,
        }

    async def roll_dns_for_domain(
        self,
        domain: str,
        network_key: str,
        storage: Storage | None = None,
        candidate_categories: tuple[str, ...] | None = None,
        probe_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        timeout: float = 1.8,
        min_https_bytes: int = 0,
    ) -> Decision | None:
        """Concurrently test candidate bypass DNS servers for `domain` and pick the fastest working one."""
        if storage is not None:
            stack_mode = str(storage.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
            if stack_mode not in ("dpi_only", "no_vpn") and storage.has_usable_vpn():
                return None
        clean_domain = domain.strip().lower()
        all_servers = self.get_all_dns_servers(storage)
        disabled_ids = _get_disabled_smartdns_ids(storage)
        is_ai = is_geoblock_or_ai_domain(clean_domain)

        if candidate_categories is not None:
            pool = [s for s in all_servers if s.get("category") in candidate_categories]
        elif is_ai:
            pool = [
                s
                for s in all_servers
                if (is_smartdns_server(s) and str(s.get("id") or "") not in disabled_ids)
                or s.get("category") == "custom"
            ]
        else:
            pool = [s for s in all_servers if not is_smartdns_server(s)]

        if not pool:
            pool = all_servers

        baseline_ips: set[str] = set()
        if probe_fn is None and is_ai:
            try:
                clean_doh = self._pick_clean_doh_url(storage)
                base_dns = await probe_dns(clean_domain, doh_url=clean_doh, timeout=min(timeout, 1.5))
                baseline_ips = set(base_dns.doh_ips or base_dns.system_ips or [])
            except Exception:
                baseline_ips = set()

        sem = asyncio.Semaphore(12)

        async def _eval(srv: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                if probe_fn is not None:
                    res = dict(await probe_fn(clean_domain, srv))
                else:
                    res = await self.probe_dns_server_for_domain(
                        clean_domain,
                        srv,
                        baseline_ips=baseline_ips,
                        timeout=timeout,
                        require_proxy_validation=is_ai,
                        min_https_bytes=min_https_bytes,
                    )
                res.setdefault("doh_broken", bool(srv.get("doh_broken", False)))
                return res

        results = await asyncio.gather(*(_eval(s) for s in pool))
        passing = [r for r in results if r.get("ok") and (not is_ai or r.get("proxy_valid", True))]

        if passing:
            if is_ai:
                passing.sort(
                    key=lambda r: (
                        0 if not r.get("doh_broken", False) else 1,
                        0 if r.get("doh_ok", True) else 1,
                        0 if r.get("category") in ("ai_bypass", "custom") else 1,
                        0 if r.get("proxy_valid", True) else 1,
                        0 if r.get("is_proxy_ip") else 1,
                        r.get("rtt_ms") if r.get("rtt_ms") is not None else 9999.0,
                        str(r.get("dns_id") or ""),
                    )
                )
                winner = passing[0]
                win_id = str(winner["dns_id"])
                if storage is not None:
                    storage.set_setting("active_smartdns_id", win_id)
                return Decision(
                    network_key=network_key,
                    domain=clean_domain,
                    protocol=Protocol.TLS,
                    layer="dns",
                    strategy_id=f"smartdns:{win_id}",
                    fallback_strategies=[f"smartdns:{r['dns_id']}" for r in passing[1:3]],
                    ttfb_ms=winner.get("rtt_ms"),
                )

            passing.sort(
                key=lambda r: (
                    0 if not r.get("doh_broken", False) else 1,
                    0 if r.get("doh_ok", True) else 1,
                    0 if r.get("category") in ("custom", "uncommon") else 1,
                    r.get("rtt_ms") if r.get("rtt_ms") is not None else 9999.0,
                    str(r.get("dns_id") or ""),
                )
            )
            winner = passing[0]
            fallbacks = [f"dns:{r['dns_id']}" for r in passing[1:3]]
            return Decision(
                network_key=network_key,
                domain=clean_domain,
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id=f"dns:{winner['dns_id']}",
                fallback_strategies=fallbacks,
                ttfb_ms=winner.get("rtt_ms"),
            )

        if is_ai:
            return Decision(
                network_key=network_key,
                domain=clean_domain,
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="smartdns",
                fallback_strategies=[],
                ttfb_ms=None,
            )

        if min_https_bytes > 0:
            return Decision(
                network_key=network_key,
                domain=clean_domain,
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="dns:quad9",
                fallback_strategies=["dns:controld_free", "dns:cloudflare"],
                ttfb_ms=None,
            )

        return Decision(
            network_key=network_key,
            domain=clean_domain,
            protocol=Protocol.TLS,
            layer="dns",
            strategy_id="dns:quad9",
            fallback_strategies=["dns:controld_free", "dns:cloudflare"],
        )

    async def validate_and_select_smartdns(
        self,
        storage: Storage | None = None,
        probe_domain: str | None = None,
        probe_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        timeout: float = 2.5,
        probe_domains: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Validate SmartDNS pool per geo_sensitive cluster/domain with empirical differential proxy checks."""
        all_servers = self.get_all_dns_servers(storage)
        disabled_ids = _get_disabled_smartdns_ids(storage)
        pool = [
            s
            for s in all_servers
            if is_smartdns_server(s) and not s.get("doh_broken") and str(s.get("id") or "") not in disabled_ids
        ]

        cluster_targets: list[tuple[str, tuple[str, ...]]] = []
        if probe_domains:
            for raw_d in probe_domains:
                clean_d = str(raw_d or "").strip().lower()
                if clean_d:
                    cluster_targets.append((clean_d, (clean_d,)))
        elif probe_domain:
            clean_d = probe_domain.strip().lower()
            if clean_d:
                cluster_targets.append((clean_d, (clean_d,)))
        else:
            for cl in (load_service_catalog().get("clusters") or ()):
                if not cl.get("geo_sensitive"):
                    continue
                doms = tuple(str(d).strip().lower() for d in (cl.get("domains") or ()) if str(d).strip())
                if doms:
                    cluster_targets.append((doms[0], doms))
            if not cluster_targets:
                fallback_doms = tuple(get_geo_sensitive_domains())
                if fallback_doms:
                    cluster_targets = [(fallback_doms[0], (fallback_doms[0],))]

        baseline_cache: dict[str, set[str]] = {}
        clean_doh_url = self._pick_clean_doh_url(storage)

        async def _get_baseline(dom: str) -> set[str]:
            if dom not in baseline_cache:
                try:
                    base_dns = await probe_dns(dom, doh_url=clean_doh_url, timeout=min(timeout, 1.5))
                    baseline_cache[dom] = set(base_dns.doh_ips or base_dns.system_ips or [])
                except Exception:
                    baseline_cache[dom] = set()
            return baseline_cache[dom]

        sem = asyncio.Semaphore(8)

        async def _eval_server(dom: str, srv: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                if probe_fn is not None:
                    res = dict(await probe_fn(dom, srv))
                else:
                    baseline_ips = await _get_baseline(dom)
                    res = await self.probe_dns_server_for_domain(
                        dom,
                        srv,
                        baseline_ips=baseline_ips,
                        timeout=timeout,
                        require_proxy_validation=True,
                    )
                res.setdefault("doh_broken", bool(srv.get("doh_broken", False)))
                res.setdefault("probe_domain", dom)
                return res

        def _is_passing(r: dict[str, Any]) -> bool:
            return bool(r.get("ok") and r.get("proxy_valid", True) and not r.get("doh_broken", False))

        results: list[dict[str, Any]] = []
        passed_domains: list[str] = []
        failed_domains: list[str] = []
        domain_providers: dict[str, str] = {}
        provider_rtts: dict[str, float | None] = {}
        provider_counts: dict[str, int] = {}

        if not pool or not cluster_targets:
            for _lead, doms in cluster_targets:
                failed_domains.extend(doms)
        else:
            batches = await asyncio.gather(
                *(
                    asyncio.gather(*(_eval_server(lead_dom, s) for s in pool))
                    for lead_dom, _doms in cluster_targets
                )
            )
            for (_lead_dom, doms), batch in zip(cluster_targets, batches):
                results.extend(batch)
                passing = [r for r in batch if _is_passing(r)]
                if passing:
                    passing.sort(
                        key=lambda r: (
                            0 if r.get("doh_ok", True) else 1,
                            0 if r.get("is_proxy_ip") else 1,
                            r.get("rtt_ms") if r.get("rtt_ms") is not None else 9999.0,
                            str(r.get("dns_id") or ""),
                        )
                    )
                    win = passing[0]
                    win_id = str(win.get("dns_id") or "").strip()
                    for d in doms:
                        domain_providers[d] = win_id
                    passed_domains.extend(doms)
                    provider_counts[win_id] = provider_counts.get(win_id, 0) + len(doms)
                    if win_id not in provider_rtts or (
                        win.get("rtt_ms") is not None
                        and (provider_rtts[win_id] is None or float(win["rtt_ms"]) < float(provider_rtts[win_id]))
                    ):
                        provider_rtts[win_id] = win.get("rtt_ms")
                else:
                    failed_domains.extend(doms)

        passed_unique = list(dict.fromkeys(passed_domains))
        failed_unique = list(dict.fromkeys(d for d in failed_domains if d not in set(passed_unique)))
        if passed_unique and provider_counts:
            active_id = max(
                provider_counts,
                key=lambda pid: (
                    provider_counts[pid],
                    -(float(provider_rtts[pid]) if provider_rtts.get(pid) is not None else 9999.0),
                ),
            )
            if storage is not None:
                storage.set_setting("active_smartdns_id", active_id)
            return {
                "ok": True,
                "active_id": active_id,
                "rtt_ms": provider_rtts.get(active_id),
                "fallback_to_vpn": False,
                "passed_domains": passed_unique,
                "failed_domains": failed_unique,
                "domain_providers": domain_providers,
                "provider_rtts": provider_rtts,
                "results": results,
            }

        if storage is not None:
            storage.set_setting("active_smartdns_id", "")
        return {
            "ok": False,
            "active_id": None,
            "rtt_ms": None,
            "fallback_to_vpn": True,
            "passed_domains": [],
            "failed_domains": failed_unique,
            "domain_providers": {},
            "provider_rtts": {},
            "results": results,
        }

    async def roll_dns_for_domains_batch(
        self,
        domains: list[str],
        network_key: str,
        storage: Storage,
        probe_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        timeout: float = 1.8,
    ) -> list[Decision]:
        """Concurrently roll best per-domain bypass DNS servers across multiple domains and save to DB."""
        clean_domains = list(dict.fromkeys(d.strip().lower() for d in domains if d and d.strip()))
        decisions = await asyncio.gather(
            *(
                self.roll_dns_for_domain(
                    d,
                    network_key=network_key,
                    storage=storage,
                    probe_fn=probe_fn,
                    timeout=timeout,
                )
                for d in clean_domains
            )
        )
        valid_decisions = [dec for dec in decisions if dec is not None]
        for dec in valid_decisions:
            storage.save_decision(dec)
        return valid_decisions

    async def check_health(self, timeout: float = 2.0) -> dict[str, Any]:
        """Concurrently measure TCP/443 RTT to all configured DoH resolvers and choose fastest."""
        results = await asyncio.gather(
            *(probe_tcp(ip, port=443, timeout=timeout) for ip, _name in self.DOH_SERVERS)
        )
        resolvers: list[dict[str, Any]] = []
        for (ip, name), res in zip(self.DOH_SERVERS, results):
            resolvers.append(
                {
                    "ip": ip,
                    "name": name,
                    "ok": res.result == "ok",
                    "rtt_ms": round(res.rtt_ms, 1) if res.rtt_ms is not None else None,
                    "result": res.result,
                }
            )
        healthy = [r for r in resolvers if r["ok"]]
        healthy.sort(key=lambda r: r["rtt_ms"] if r["rtt_ms"] is not None else 9999.0)
        best = healthy[0] if healthy else None
        return {
            "layer": "dns",
            "status": "ok" if healthy else "degraded",
            "best_server": best["ip"] if best else "1.1.1.1",
            "best_name": best["name"] if best else "Cloudflare",
            "best_rtt_ms": best["rtt_ms"] if best else None,
            "healthy_count": len(healthy),
            "total_count": len(resolvers),
            "resolvers": resolvers,
        }

    async def evaluate_domain(
        self,
        domain: str,
        report: DiagnosticReport,
        network_key: str,
    ) -> Decision | None:
        """Produce a Layer 1 DNS/DoH decision when DNS poisoning is the sole blocker (ignoring QUIC timeout)."""
        effective = [v for v in report.verdicts if v != VerdictClass.QUIC_BLOCK]
        if VerdictClass.DNS_POISON not in effective:
            return None
        if effective == [VerdictClass.DNS_POISON]:
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="doh",
                ttfb_ms=report.probes.tcp.rtt_ms,
            )
        return None

    def inspect_status(
        self,
        decisions: list[Decision],
        verdict_rows: list[dict[str, Any]] | None = None,
        active_dns: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a fast synchronous summary of Layer 1 DNS orchestrator state."""
        dns_domains = sorted({d.domain for d in decisions if d.layer == "dns"})
        doh_protected = sorted({d.domain for d in decisions if d.layer in ("dns", "dpi", "vpn")})
        poisoned_count = 0
        for row in verdict_rows or []:
            if VerdictClass.DNS_POISON.value in (row.get("verdicts") or []):
                poisoned_count += 1
        cur = active_dns or {"id": "cloudflare", "name": "Cloudflare", "ip": "1.1.1.1"}
        return {
            "layer": "dns",
            "status": "ok",
            "active_dns_id": cur.get("id", "cloudflare"),
            "best_server": cur.get("ip", "1.1.1.1"),
            "best_name": cur.get("name", "Cloudflare"),
            "best_rtt_ms": cur.get("ping_ms"),
            "dns_only_count": len(dns_domains),
            "doh_protected_count": len(doh_protected),
            "poisoned_count": poisoned_count,
        }


class DpiLayerOrchestrator:
    """Layers 2-3 orchestrator: manages winws2 desync strategies, fallbacks, and circular rotations."""

    async def evaluate_domain(
        self,
        domain: str,
        ip: str,
        verdicts: list[VerdictClass],
        network_key: str,
        protocol: Protocol = Protocol.TLS,
        candidates: list[Strategy] | None = None,
        live_eval: bool = True,
        bin_dir: str | Path = "bin",
        vpn_available: bool = True,
    ) -> Decision:
        """Select optimal DPI strategy (with live winws2 eval when elevated and no conflict active)."""
        bypass = detect_bypass_active()
        can_live = bool(live_eval and _is_admin() and not bypass)
        eval_fn = (
            (lambda d, target_ip, s: live_winws2_strategy_evaluator(d, target_ip, s, bin_dir=bin_dir))
            if can_live
            else None
        )
        return await select_best_strategy(
            network_key=network_key,
            domain=domain,
            ip=ip,
            verdicts=verdicts,
            candidates=candidates,
            protocol=protocol,
            evaluator=eval_fn,
            early_stop=True,
            vpn_available=vpn_available,
        )

    def inspect_status(
        self,
        decisions: list[Decision],
        winws2_log_path: Path,
        processes: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Summarize active DPI strategies, winws2 daemon state, and circular auto-rotations."""
        dpi_decisions = [d for d in decisions if d.layer == "dpi"]
        tls_count = sum(1 for d in dpi_decisions if d.protocol == Protocol.TLS)
        quic_count = sum(1 for d in dpi_decisions if d.protocol == Protocol.QUIC)
        strat_counts = Counter(d.strategy_id for d in dpi_decisions if d.strategy_id)
        top_strategy = strat_counts.most_common(1)[0][0] if strat_counts else None
        rotations = parse_circular_rotations(winws2_log_path)
        winws_running = bool(
            ((processes or {}).get("winws2-tcp") or {}).get("running")
            or ((processes or {}).get("winws2-udp") or {}).get("running")
            or ((processes or {}).get("winws2") or {}).get("running")
        )
        degraded_count = sum(1 for d in dpi_decisions if d.status != "active" or d.consecutive_fails > 0)
        return {
            "layer": "dpi",
            "status": "running" if winws_running else "idle",
            "running": winws_running,
            "domains_count": len({d.domain for d in dpi_decisions}),
            "tls_count": tls_count,
            "quic_count": quic_count,
            "top_strategy": top_strategy,
            "rotations_count": len(rotations),
            "degraded_count": degraded_count,
            "rotations": rotations[-10:],
        }


def _is_clash_controller_error(err_msg: str, controller_error: bool = False) -> bool:
    """Return True when an error reflects Clash controller unavailability rather than an upstream VPN failure."""
    if controller_error:
        return True
    low = str(err_msg or "").strip().lower()
    if not low:
        return False
    # `dial tcp 127.0.0.1:<port>: ...` inside Clash's JSON message means Xray/socks bridge is down, not Clash itself.
    if "dial tcp 127.0.0.1:" in low:
        return False
    if any(
        m in low
        for m in (
            "clash_unavailable",
            "all connection attempts failed",
            "remoteprotocolerror",
            "server disconnected",
            "connection reset by peer",
        )
    ):
        return True
    return ("10061" in low or "10054" in low or "actively refused" in low) and "dial tcp " not in low


_TLS_CERT_ERR_MARKERS: tuple[str, ...] = (
    "x509",
    "certificate is valid for",
    "certificate signed by",
    "certificate has expired",
    "failed to verify certificate",
    "hostname mismatch",
    "cert_verify_failed",
    "tls_x509",
)
_SINGBOX_X509_LOG_RE = re.compile(
    r"outbound/\w+\[([^\]]+)\]:.*?(?:x509:|failed to verify certificate)",
    re.IGNORECASE,
)


def _is_tls_cert_error(err_msg: str) -> bool:
    low = str(err_msg or "").lower()
    return any(m in low for m in _TLS_CERT_ERR_MARKERS)


def _format_tls_x509_error(err_msg: str) -> str:
    raw = str(err_msg or "").strip()
    if raw.lower().startswith("tls_x509:"):
        return raw[:110]
    m = re.search(r"(x509:\s*[^\r\n]+)", raw, re.IGNORECASE)
    detail = m.group(1) if m else raw
    detail = re.sub(r"\s+", " ", detail).strip()
    return f"tls_x509: {detail[:98]}"


def scan_singbox_log_for_x509(log_path: Path, last_offset: int = 0) -> tuple[set[str], int]:
    """Scan newly appended lines (or tail) of sing-box.log for outbounds failing x509 certificate verification."""
    if not log_path.is_file():
        return set(), 0
    try:
        size = log_path.stat().st_size
        start = last_offset if 0 <= last_offset <= size else max(0, size - 65536)
        if start == 0 and size > 65536:
            start = size - 65536
        with log_path.open("rb") as fh:
            fh.seek(start)
            chunk = fh.read(131072)
            new_offset = fh.tell()
    except OSError:
        return set(), last_offset
    text = chunk.decode("utf-8", errors="ignore")
    bad_tags: set[str] = set()
    for m in _SINGBOX_X509_LOG_RE.finditer(text):
        tag = m.group(1).strip()
        if tag:
            bad_tags.add(tag)
    return bad_tags, new_offset


def scan_singbox_log_for_bridge_timeouts(
    log_path: Path,
    last_offset: int = 0,
    xray_port: int | Iterable[int] = 18100,
) -> tuple[int, int]:
    """Count newly appended local Xray bridge dial/timeout/refused/EOF errors in sing-box.log."""
    if not log_path.is_file():
        return 0, 0
    try:
        size = log_path.stat().st_size
        start = last_offset if 0 <= last_offset <= size else max(0, size - 65536)
        if start == 0 and size > 65536:
            start = size - 65536
        with log_path.open("rb") as fh:
            fh.seek(start)
            chunk = fh.read(131072)
            new_offset = fh.tell()
    except OSError:
        return 0, last_offset
    text = chunk.decode("utf-8", errors="ignore").lower()
    if isinstance(xray_port, (int, str)):
        ports = [int(xray_port)]
    else:
        ports = [int(p) for p in xray_port if p]
    if not ports:
        ports = [18100]
    needles = tuple(f"127.0.0.1:{p}" for p in dict.fromkeys(ports))
    count = 0
    for line in text.splitlines():
        if any(n in line for n in needles) and any(k in line for k in ("i/o timeout", "connection refused", "connectex", "eof", "reset")):
            count += 1
    return count, new_offset


async def _probe_node_tls_handshake(
    server: str,
    port: int,
    *,
    sni: str,
    timeout: float,
) -> tuple[bool, float | None, str]:
    """Perform strict TLS handshake (cert + hostname verification) against a VPN server."""
    from netdoctor.probes import _open_physical_connection

    ctx = ssl.create_default_context()
    target_ip = server
    if not _is_ip_literal(server):
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, server, port, type=socket.SOCK_STREAM)
            if infos:
                target_ip = str(infos[0][4][0]).split("%", 1)[0]
        except OSError:
            pass
    t0 = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        _reader, writer = await _open_physical_connection(
            target_ip,
            port,
            timeout=timeout,
            ssl_ctx=ctx,
            server_hostname=sni or server,
        )
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        return True, rtt, "ok"
    except ssl.SSLCertVerificationError as exc:
        return False, None, _format_tls_x509_error(f"x509: {exc}")
    except ssl.SSLError as exc:
        msg = str(exc)
        if _is_tls_cert_error(msg):
            return False, None, _format_tls_x509_error(msg)
        return False, None, f"tls_error: {msg[:90]}"
    except asyncio.TimeoutError:
        return False, None, "timeout"
    except OSError as exc:
        return False, None, f"tcp_error: {exc}"
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


_is_ip_literal = is_ip_address


class VpnLayerOrchestrator:
    """Layer 4 orchestrator: probes VPN nodes (TCP + Clash API tunnel), tracks quarantine & sticky rotation."""

    QUARANTINE_BACKOFF_SEC: tuple[int, ...] = (60, 180, 600, 1800)
    GEO_CHECK_TTL_SEC: float = 21600.0

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._active_node_tags: dict[str, str | None] = {}
        self._last_switch_ts_by_selector: dict[str, float] = {}
        self._last_failover_ts_by_selector: dict[str, float] = {}
        self._probe_locks: dict[int, asyncio.Lock] = {}
        self._pending_optimal_node: str | None = None
        self._pending_from_active_session: bool = False

    def _get_probe_lock(self) -> asyncio.Lock:
        loop_id = id(asyncio.get_running_loop())
        with self._lock:
            lock = self._probe_locks.get(loop_id)
            if lock is None:
                if len(self._probe_locks) > 16:
                    self._probe_locks.clear()
                lock = asyncio.Lock()
                self._probe_locks[loop_id] = lock
            return lock

    @property
    def _active_node_tag(self) -> str | None:
        with self._lock:
            return self._active_node_tags.get("vpn-select")

    @_active_node_tag.setter
    def _active_node_tag(self, value: str | None) -> None:
        with self._lock:
            self._active_node_tags["vpn-select"] = value

    @property
    def _last_switch_ts(self) -> float:
        with self._lock:
            return float(self._last_switch_ts_by_selector.get("vpn-select", 0.0))

    @_last_switch_ts.setter
    def _last_switch_ts(self, value: float) -> None:
        with self._lock:
            self._last_switch_ts_by_selector["vpn-select"] = float(value)

    @property
    def _last_failover_ts(self) -> float:
        with self._lock:
            return float(self._last_failover_ts_by_selector.get("vpn-select", 0.0))

    @_last_failover_ts.setter
    def _last_failover_ts(self, value: float) -> None:
        with self._lock:
            self._last_failover_ts_by_selector["vpn-select"] = float(value)

    @classmethod
    def _is_geo_check_needed(
        cls,
        health_rec: dict[str, Any] | None,
        *,
        force: bool = False,
        ttl_sec: float | None = None,
    ) -> bool:
        if force or not isinstance(health_rec, dict):
            return True
        eff_geo = str(health_rec.get("effective_geo") or health_rec.get("egress_country") or "").strip().upper()
        checked_at = str(health_rec.get("geo_checked_at") or "").strip()
        tcaps = health_rec.get("target_caps") if isinstance(health_rec.get("target_caps"), dict) else {}
        try:
            probe_v = int(tcaps.get("clean_egress_probe_v") or 0)
        except (TypeError, ValueError):
            probe_v = 0
        if not eff_geo or not checked_at or "clean_egress" not in tcaps or probe_v < CLEAN_EGRESS_PROBE_VERSION:
            return True
        dt = parse_iso_utc(checked_at)
        if dt is None:
            return True
        ttl = cls.GEO_CHECK_TTL_SEC if ttl_sec is None else float(ttl_sec)
        age_sec = (datetime.now(timezone.utc) - ensure_utc(dt)).total_seconds()
        return age_sec > ttl

    @staticmethod
    def _is_quarantine_expired(quarantined_until: str, now_dt: datetime | None = None) -> bool:
        if not quarantined_until:
            return True
        until_dt = parse_iso_utc(quarantined_until)
        if until_dt is None:
            return True
        cur = ensure_utc(now_dt) if now_dt is not None else datetime.now(timezone.utc)
        return cur >= until_dt

    def record_node_result(
        self,
        storage: Storage,
        node: dict[str, Any],
        *,
        ok: bool,
        rtt_ms: float | None = None,
        protocol_ok: bool = True,
        error: str = "",
        transient: bool = False,
        live_peers_exist: bool = True,
        effective_geo: str | None = None,
        geo_ru_tainted: bool | None = None,
        geo_checked_at: str | None = None,
        target_caps: dict[str, Any] | None = None,
        https_verified: bool | None = None,
        verified_country: str | None = None,
        http_ttfb_ms: int | None = None,
        ru_egress: bool | None = None,
        existing_health: dict[str, Any] | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Update Circuit Breaker state (`closed` / `open` / `half_open`) and EWMA RTT in Storage.

        A5 policy:
        - `transient=True` (channel outage / >50% quorum fail): record `transient_timeout` without incrementing fails or quarantining.
        - 1–2 non-transient failures: soft penalty only (`cb_state='closed'`, no quarantine, `protocol_ok` kept).
        - `protocol_block` / quarantine (`cb_state='open'`) only after 3 consecutive failures (or half_open retry) when live peers exist.
        """
        tag = str(node.get("tag") or "")
        sub_id = str(node.get("subscription_id") or "default")
        now_dt = datetime.now(timezone.utc).astimezone()
        now_iso = now_dt.isoformat(timespec="seconds")

        existing = (
            existing_health
            if existing_health is not None
            else (storage.get_vpn_node_health_map().get(tag) or {})
        )
        prev_ewma = existing.get("ewma_rtt_ms")
        prev_fails = int(existing.get("consecutive_fails") or 0)
        prev_state = str(existing.get("cb_state") or "closed")
        prev_quar = str(existing.get("quarantined_until") or "")
        prev_proto_ok = bool(existing.get("protocol_ok", 1))

        if ok:
            consecutive_fails = 0
            cb_state = "closed"
            quarantined_until = ""
            effective_proto_ok = True
            if rtt_ms is not None:
                ewma_rtt = round(
                    rtt_ms if prev_ewma is None else (0.4 * float(rtt_ms) + 0.6 * float(prev_ewma)),
                    1,
                )
            else:
                ewma_rtt = prev_ewma
            last_error = ""
        elif transient:
            consecutive_fails = prev_fails
            cb_state = prev_state
            quarantined_until = prev_quar
            ewma_rtt = prev_ewma
            effective_proto_ok = prev_proto_ok
            last_error = "transient_timeout"
        elif _is_tls_cert_error(error):
            # Deterministic TLS/x509 cert errors bypass 3-strike grace and quarantine immediately.
            consecutive_fails = max(prev_fails + 1, 3)
            ewma_rtt = prev_ewma
            cb_state = "open"
            quarantined_until = (now_dt + timedelta(seconds=self.QUARANTINE_BACKOFF_SEC[-1])).isoformat(timespec="seconds")
            effective_proto_ok = False
            last_error = _format_tls_x509_error(error)
        else:
            consecutive_fails = prev_fails + 1
            ewma_rtt = prev_ewma
            if consecutive_fails >= 3 or prev_state == "half_open":
                cb_state = "open"
                idx = min(max(consecutive_fails - 3, 0), len(self.QUARANTINE_BACKOFF_SEC) - 1)
                backoff = self.QUARANTINE_BACKOFF_SEC[idx]
                quarantined_until = (now_dt + timedelta(seconds=backoff)).isoformat(timespec="seconds")
                effective_proto_ok = bool(protocol_ok)
                last_error = error or ("protocol_block" if not effective_proto_ok else "probe_failed")
            else:
                # 1–2 failures (or half_open with no live peers): soft penalty only
                cb_state = "closed"
                quarantined_until = ""
                effective_proto_ok = True
                if error == "protocol_block":
                    last_error = "soft_fail"
                else:
                    last_error = error or "probe_failed"

        new_verified_cc = (verified_country or "").strip().upper()
        if len(new_verified_cc) != 2 or not new_verified_cc.isalpha():
            new_verified_cc = ""
        persisted_verified_cc = new_verified_cc or str(existing.get("verified_country") or "").strip().upper()
        persisted_https_verified = (
            bool(https_verified) if https_verified is not None else bool(existing.get("https_verified"))
        )
        persisted_http_ttfb = (
            int(round(http_ttfb_ms))
            if isinstance(http_ttfb_ms, (int, float)) and not isinstance(http_ttfb_ms, bool) and http_ttfb_ms >= 0
            else existing.get("http_ttfb_ms")
        )
        if ru_egress is not None:
            persisted_ru_egress = bool(ru_egress)
        elif new_verified_cc:
            persisted_ru_egress = (new_verified_cc == "RU")
        else:
            persisted_ru_egress = bool(existing.get("ru_egress"))
        if new_verified_cc == "RU":
            persisted_ru_egress = True
        new_geo = (effective_geo or new_verified_cc or "").strip().upper()
        persisted_geo = new_geo or str(existing.get("effective_geo") or existing.get("egress_country") or "").strip().upper()
        if geo_ru_tainted is not None:
            persisted_tainted = bool(geo_ru_tainted) or persisted_ru_egress
        elif new_geo:
            persisted_tainted = (new_geo == "RU") or persisted_ru_egress
        else:
            persisted_tainted = is_egress_ru_tainted(existing) or persisted_ru_egress
        persisted_geo_at = (
            str(geo_checked_at or now_iso)
            if (new_geo or geo_ru_tainted is not None or new_verified_cc or https_verified is not None)
            else str(existing.get("geo_checked_at") or "")
        )
        merged_target_caps = dict(existing.get("target_caps") or {})
        if isinstance(target_caps, dict):
            merged_target_caps.update(target_caps)
        record = {
            "node_tag": tag,
            "subscription_id": sub_id,
            "cb_state": cb_state,
            "consecutive_fails": consecutive_fails,
            "quarantined_until": quarantined_until,
            "ewma_rtt_ms": ewma_rtt,
            "protocol_ok": 1 if effective_proto_ok else 0,
            "egress_ip": str(existing.get("egress_ip") or ""),
            "egress_country": persisted_geo,
            "effective_geo": persisted_geo,
            "geo_ru_tainted": 1 if persisted_tainted else 0,
            "geo_checked_at": persisted_geo_at,
            "https_verified": 1 if persisted_https_verified else 0,
            "verified_country": persisted_verified_cc,
            "http_ttfb_ms": persisted_http_ttfb,
            "ru_egress": 1 if persisted_ru_egress else 0,
            "target_caps": merged_target_caps,
            "last_error": last_error,
            "last_checked_at": now_iso,
        }
        if persist:
            storage.upsert_vpn_node_health(record)
        return record

    def should_switch_active_node(
        self,
        active_node: dict[str, Any] | None,
        candidate_node: dict[str, Any] | None,
        *,
        last_switch_ts: float | None = None,
        now_ts: float | None = None,
        selector_tag: str = "vpn-select",
    ) -> bool:
        """Sticky hysteresis check preventing jitter IP-flapping within a VPN pool."""
        if candidate_node is None or not candidate_node.get("alive"):
            return False
        if str(candidate_node.get("cb_state") or "closed") == "open":
            return False
        if active_node is None:
            return True
        if str(active_node.get("cb_state") or "closed") == "open" or not active_node.get("alive", True):
            return True

        cur_now = now_ts if now_ts is not None else time.monotonic()
        if last_switch_ts is None:
            with self._lock:
                sw_ts = float(self._last_switch_ts_by_selector.get(selector_tag, 0.0))
        else:
            sw_ts = last_switch_ts
        if sw_ts > 0 and (cur_now - sw_ts) < 120.0:
            return False

        active_ewma = active_node.get("ewma_rtt_ms")
        cand_ewma = candidate_node.get("ewma_rtt_ms")
        active_rtt = active_ewma if active_ewma is not None else active_node.get("ping_ms")
        cand_rtt = cand_ewma if cand_ewma is not None else candidate_node.get("ping_ms")
        if active_rtt is None or cand_rtt is None:
            return False
        return float(cand_rtt) < (float(active_rtt) * 0.65) and (float(active_rtt) - float(cand_rtt)) > 120.0

    @staticmethod
    def _node_region(node: dict[str, Any]) -> str:
        raw = str(node.get("region") or "").strip().lower()
        if raw and raw != "other":
            return raw
        tag = str(node.get("tag") or "").strip()
        return infer_node_region(str(node.get("display_name") or tag), str(node.get("server") or ""))

    def rank_candidates(
        self,
        nodes: list[dict[str, Any]],
        health_map: dict[str, dict[str, Any]] | None = None,
        *,
        mode: str = "auto",
        preferred_tag: str | None = None,
        exclude_tag: str | None = None,
        prev_transport: str = "",
        had_proto_block: bool = False,
        allow_quarantined: bool = False,
        probed_map: dict[str, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Rank real, enabled VPN candidates by health, policy mode (`auto` vs `priority`), transport diversity, and RTT."""
        hmap = health_map or {}
        pmap = probed_map or {}
        clean_mode = "priority" if str(mode or "auto").strip().lower() == "priority" else "auto"
        pref = (preferred_tag or "").strip()
        excl = (exclude_tag or "").strip()

        scored: list[tuple[tuple[Any, ...], dict[str, Any], bool]] = []
        for idx, n in enumerate(nodes):
            if not isinstance(n, dict) or not n.get("enabled", True) or is_placeholder_node(n):
                continue
            tag = str(n.get("tag") or "").strip()
            if not tag or (excl and tag == excl):
                continue

            h = hmap.get(tag) or {}
            p = pmap.get(tag) or {}
            raw_cb = str(p.get("cb_state") or h.get("cb_state") or "closed")
            quar_until = str(h.get("quarantined_until") or "")
            is_quarantined = raw_cb == "open" and not self._is_quarantine_expired(quar_until)
            if is_quarantined and not allow_quarantined:
                continue
            effective_cb = "half_open" if (raw_cb == "open" and not is_quarantined) else raw_cb

            alive_val = p["alive"] if "alive" in p else n.get("alive")
            fails = int(p.get("consecutive_fails") if "consecutive_fails" in p else (h.get("consecutive_fails") or 0))
            proto_ok = bool(p.get("protocol_ok") if "protocol_ok" in p else h.get("protocol_ok", 1))

            if is_quarantined:
                unhealthy_tier = 3
            elif alive_val is False or fails > 0 or not proto_ok:
                unhealthy_tier = 2
            elif effective_cb == "half_open":
                unhealthy_tier = 1
            else:
                unhealthy_tier = 0

            transport = str(n.get("transport") or n.get("protocol") or "")
            diff_transport_penalty = 0 if (not had_proto_block or transport != prev_transport) else 1

            region = self._node_region(n)
            try:
                priority = int(n.get("priority") if n.get("priority") is not None else 100)
            except (TypeError, ValueError):
                priority = 100
            explicit_ru_allowed = clean_mode == "priority" and ((bool(pref) and tag == pref) or priority < 100)
            if (region == "ru" or is_obvious_ru_node(n)) and not explicit_ru_allowed:
                continue
            ru_egress_flag = bool(p.get("ru_egress") or h.get("ru_egress") or n.get("ru_egress"))
            geo_tainted = ru_egress_flag or is_egress_ru_tainted(p) or is_egress_ru_tainted(h) or is_egress_ru_tainted(n)
            https_ver = bool(p.get("https_verified") if "https_verified" in p else (n.get("https_verified") if "https_verified" in n else h.get("https_verified")))
            verified_rank = 0 if (https_ver and not geo_tainted) else 1
            tcaps = p.get("target_caps") if isinstance(p.get("target_caps"), dict) else (
                h.get("target_caps") if isinstance(h.get("target_caps"), dict) else {}
            )
            clean_egress = p.get("clean_egress")
            if clean_egress is None:
                clean_egress = tcaps.get("clean_egress")
            clean_rank = 0 if clean_egress is True else (1 if clean_egress is None else 2)

            raw_rtt = (
                p.get("ping_ms")
                if p.get("ping_ms") is not None
                else (n.get("ping_ms") if n.get("ping_ms") is not None else h.get("ewma_rtt_ms"))
            )
            soft_penalty = (250.0 * fails) if (not is_quarantined and fails > 0) else 0.0
            rtt = (float(raw_rtt) if raw_rtt is not None else 5000.0) + soft_penalty

            if clean_mode == "priority":
                key: tuple[Any, ...] = (
                    unhealthy_tier,
                    diff_transport_penalty,
                    0 if (pref and tag == pref) else 1,
                    priority,
                    verified_rank,
                    clean_rank,
                    rtt,
                    idx,
                    tag,
                )
            else:
                key = (
                    unhealthy_tier,
                    diff_transport_penalty,
                    verified_rank,
                    clean_rank,
                    rtt,
                    priority,
                    idx,
                    tag,
                )
            scored.append((key, n, bool(geo_tainted and not explicit_ru_allowed)))

        if clean_mode == "auto":
            clean_scored = [item for item in scored if not item[2]]
            if clean_scored:
                scored = clean_scored
            elif scored:
                _log.warning("All non-RU VPN candidates are Google-GeoIP tainted as RU; falling back to all non-RU-by-tag nodes.")

        scored.sort(key=lambda item: item[0])
        return [item[1] for item in scored]

    @staticmethod
    async def _check_direct_control_host(timeout: float = 1.5) -> bool:
        """Verify direct physical internet uplink before blaming VPN nodes for a mass timeout."""
        for ip in ("1.1.1.1", "8.8.8.8"):
            try:
                res = await probe_tcp(ip, port=443, timeout=timeout)
                if res.result == "ok":
                    return True
            except Exception:
                continue
        return False

    async def _measure_clash_node_delay(
        self,
        clash_client: ClashApiClient,
        clash_tag: str,
        timeout: float,
    ) -> tuple[bool, float | None, str]:
        timeout_ms = int(max(0.8, min(float(timeout), 5.0)) * 1000)
        delay_res = await clash_client.measure_node_delay(
            clash_tag,
            url="https://www.gstatic.com/generate_204",
            timeout_ms=timeout_ms,
        )
        if not delay_res.get("ok"):
            err_str = str(delay_res.get("error") or "")
            if _is_clash_controller_error(err_str, bool(delay_res.get("controller_error"))):
                return False, None, "clash_unavailable"
            if _is_tls_cert_error(err_str):
                return False, None, _format_tls_x509_error(err_str)
            err_low = err_str.lower()
            is_missing_tag = "not found" in err_low
            is_local_bridge_down = "127.0.0.1" in err_low and ("refused" in err_low or "10061" in err_low)
            if not is_missing_tag and not is_local_bridge_down:
                delay_res = await clash_client.measure_node_delay(
                    clash_tag,
                    url="https://cp.cloudflare.com/generate_204",
                    timeout_ms=timeout_ms,
                )
        if delay_res.get("ok") and delay_res.get("delay_ms") is not None:
            return True, round(float(delay_res["delay_ms"]), 1), "ok"
        err_str = str(delay_res.get("error") or "timeout")
        if _is_clash_controller_error(err_str, bool(delay_res.get("controller_error"))):
            return False, None, "clash_unavailable"
        if _is_tls_cert_error(err_str):
            return False, None, _format_tls_x509_error(err_str)
        return False, None, err_str

    async def _measure_clash_with_retry(
        self,
        clash_client: ClashApiClient,
        clash_tag: str,
        timeout: float,
    ) -> tuple[bool, float | None, str]:
        ok, rtt, err = await self._measure_clash_node_delay(clash_client, clash_tag, timeout)
        if ok:
            return True, rtt, err
        err_low = str(err or "").lower()
        if (
            err == "clash_unavailable"
            or _is_tls_cert_error(err)
            or "not found" in err_low
            or ("127.0.0.1" in err_low and ("refused" in err_low or "10061" in err_low))
        ):
            return False, None, err
        await asyncio.sleep(0.2)
        return await self._measure_clash_node_delay(clash_client, clash_tag, timeout)

    async def _classify_tunnel_failure(
        self,
        err_msg: str,
        *,
        server: str,
        port: int,
        is_udp: bool,
        prev_proto_ok: bool,
        timeout: float,
        bridge_port: int | None = None,
    ) -> tuple[str, bool, bool]:
        """Classify a Clash delay failure into `(probe_err, protocol_ok, skip_cb_record)`."""
        if _is_clash_controller_error(err_msg):
            return "clash_unavailable", prev_proto_ok, True
        if _is_tls_cert_error(err_msg):
            return _format_tls_x509_error(err_msg), False, False
        err_low = str(err_msg or "").lower()
        if "127.0.0.1" in err_low and ("refused" in err_low or "reset" in err_low or "10061" in err_low or "i/o timeout" in err_low):
            return "bridge_unavailable", prev_proto_ok, True
        if isinstance(bridge_port, int) and bridge_port > 0:
            local_res = await probe_tcp("127.0.0.1", port=bridge_port, timeout=min(timeout, 0.4))
            if local_res.result != "ok":
                return "xray_bridge_down", prev_proto_ok, True
        if is_udp or not server:
            return err_msg, prev_proto_ok, False
        if any(k in err_low for k in ("eof", "reset", "tls", "x509", "handshake", "protocol", "unexpected")):
            return "protocol_block", False, False
        tcp_res = await probe_tcp(server, port=port, timeout=min(timeout, 1.0))
        # Ignore <3ms TUN SYN-ACK replies (sing-box stack=mixed accepts local TCP SYN before remote dial).
        if tcp_res.result == "ok" and tcp_res.rtt_ms is not None and tcp_res.rtt_ms >= 3.0:
            return "protocol_block", False, False
        return err_msg, prev_proto_ok, False

    async def probe_vpn_nodes(
        self,
        nodes: list[dict[str, Any]],
        timeout: float = 4.5,
        clash_client: ClashApiClient | None = None,
        storage: Storage | None = None,
        control_host_check_fn: Any | None = None,
        *,
        vpn_probe_proxy_url: str | None = None,
        geo_probe_fn: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
        force_geo: bool = False,
        e2e_top_n: int = 64,
        phase1_concurrency: int = 8,
        tcp_probe_fn: Callable[[dict[str, Any]], Awaitable[tuple[bool, float | None, str]]] | None = None,
        e2e_probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]] | None = None,
        trace_probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        xray_bridge_ports: dict[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        """Two-phase VPN health check: bounded TCP/TLS screening -> Top-N E2E HTTPS + egress country -> CB."""
        if not nodes:
            return []

        probe_t0 = time.perf_counter()
        health_map = storage.get_vpn_node_health_map() if storage is not None else {}
        policy = (
            storage.get_vpn_selection_policy()
            if storage is not None
            else {
                "mode": (
                    "priority"
                    if any(int(n.get("priority") if n.get("priority") is not None else 100) != 100 for n in nodes)
                    else "auto"
                ),
                "priority_node": "",
            }
        )
        proxies: dict[str, Any] = {}
        clash_available = False
        if clash_client is not None:
            proxies = await clash_client.get_proxies()
            clash_available = bool(proxies)

        real_count = sum(1 for n in nodes if not is_placeholder_node(n) and bool(n.get("enabled", True)))
        top_n = max(1, int(e2e_top_n or 64))
        tcp_prefilter_sem = asyncio.Semaphore(48)
        phase2_sem = asyncio.Semaphore(24)
        tcp_timeout = 1.2
        per_node_timeout = min(max(float(timeout), 1.5), 3.0)
        clash_delay_timeout_ms = min(int(per_node_timeout * 1000), 2500)
        bridge_map = xray_bridge_ports or {}
        tcp_elapsed = 0.0
        http_elapsed = 0.0
        ai_elapsed = 0.0

        async def _tcp_prefilter(server: str, port: int) -> tuple[bool, float | None, str]:
            t_s = time.perf_counter()
            writer: asyncio.StreamWriter | None = None
            try:
                from netdoctor.probes import _open_physical_connection

                target = server
                if not _is_ip_literal(server):
                    infos = await asyncio.to_thread(socket.getaddrinfo, server, port, type=socket.SOCK_STREAM)
                    target = str(infos[0][4][0]).split("%", 1)[0]
                async with tcp_prefilter_sem:
                    # Bind to the physical NIC: through tako-tun a dead node would otherwise "connect" to the local TUN stack.
                    _, writer = await _open_physical_connection(target, port, timeout=tcp_timeout)
                rtt = round((time.perf_counter() - t_s) * 1000.0, 1)
                return True, rtt, "ok"
            except (OSError, asyncio.TimeoutError):
                return False, None, "tcp_timeout"
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:  # noqa: BLE001
                        pass

        async def _measure_clash_once(clash_tag: str) -> tuple[bool, float | None, str]:
            delay_res = await clash_client.measure_node_delay(  # type: ignore[union-attr]
                clash_tag,
                url="https://www.gstatic.com/generate_204",
                timeout_ms=clash_delay_timeout_ms,
            )
            if delay_res.get("ok") and delay_res.get("delay_ms") is not None:
                return True, round(float(delay_res["delay_ms"]), 1), "ok"
            err_str = str(delay_res.get("error") or "timeout")
            if _is_clash_controller_error(err_str, bool(delay_res.get("controller_error"))):
                return False, None, "clash_unavailable"
            if _is_tls_cert_error(err_str):
                return False, None, _format_tls_x509_error(err_str)
            return False, None, err_str

        def _prepare_base_entry(node: dict[str, Any]) -> dict[str, Any]:
            raw_tag = str(node.get("tag") or "")
            clean_tag = raw_tag.strip()
            server = str(node.get("server") or "").strip()
            try:
                port = int(node.get("server_port") or 443)
            except (TypeError, ValueError):
                port = 0
            proto = str(node.get("protocol") or "").lower()
            is_udp_proto = proto in ("wireguard", "amneziawg", "hysteria", "hysteria2", "tuic")
            try:
                prio = int(node.get("priority") if node.get("priority") is not None else 100)
            except (TypeError, ValueError):
                prio = 100
            enabled = bool(node.get("enabled", True))
            builtin_auto = is_auto_select_node(node)

            enriched = dict(node)
            enriched["priority"] = prio
            enriched["enabled"] = enabled
            enriched["is_builtin_auto"] = builtin_auto

            if is_placeholder_node(node):
                enriched.update(
                    alive=False,
                    ping_ms=None,
                    probe_result="placeholder",
                    cb_state="closed",
                    protocol_ok=True,
                    tunnel_verified=False,
                    is_placeholder=True,
                    _skip_cb_record=True,
                )
                return enriched

            enriched["is_placeholder"] = False
            if not enabled:
                enriched.update(
                    alive=False,
                    ping_ms=None,
                    probe_result="disabled",
                    cb_state="closed",
                    protocol_ok=True,
                    tunnel_verified=False,
                    _skip_cb_record=True,
                )
                return enriched

            prev_health = health_map.get(raw_tag) or health_map.get(clean_tag) or {}
            prev_cb = str(prev_health.get("cb_state") or "closed")
            if prev_cb == "open" and self._is_quarantine_expired(str(prev_health.get("quarantined_until") or "")):
                prev_cb = "half_open"

            if not server:
                enriched.update(
                    alive=False,
                    ping_ms=None,
                    probe_result="invalid",
                    cb_state=prev_cb,
                    protocol_ok=False,
                    tunnel_verified=False,
                    _skip_cb_record=True,
                )
                return enriched

            clash_tag = raw_tag if raw_tag in proxies else (clean_tag if clean_tag in proxies else None)
            enriched["_clash_tag"] = clash_tag
            enriched["_skip_cb_record"] = False
            enriched["_prev_cb"] = prev_cb
            enriched["_prev_health"] = prev_health
            enriched["_is_udp_proto"] = is_udp_proto
            enriched["_server"] = server
            enriched["_port"] = port
            enriched["_needs_p1"] = True
            return enriched

        probed = [_prepare_base_entry(n) for n in nodes]
        p1_targets = [e for e in probed if e.pop("_needs_p1", False)]

        # Phase 1: fast bounded TCP prefilter (Semaphore(48), timeout=1.2s)
        t_tcp0 = time.perf_counter()

        async def _run_p1(e: dict[str, Any]) -> None:
            server = str(e.get("_server") or "")
            port = int(e.get("_port") or 443)
            is_udp_proto = bool(e.get("_is_udp_proto"))
            prev_health = e.get("_prev_health") or {}
            if tcp_probe_fn is not None:
                try:
                    async with tcp_prefilter_sem:
                        ok, rtt, err = await asyncio.wait_for(tcp_probe_fn(e), timeout=tcp_timeout)
                except (OSError, asyncio.TimeoutError):
                    ok, rtt, err = False, None, "tcp_timeout"
                except Exception as exc:  # noqa: BLE001
                    ok, rtt, err = False, None, str(exc)[:80] or "tcp_failed"
                clean_rtt = round(float(rtt), 1) if ok and rtt is not None else None
                e["alive"] = bool(ok)
                e["tcp_ping_ms"] = clean_rtt
                e["ping_ms"] = clean_rtt
                e["probe_result"] = str(err or ("ok" if ok else "tcp_failed"))
                e["protocol_ok"] = True if ok else bool(prev_health.get("protocol_ok", 1))
                e["tunnel_verified"] = False
                return

            if is_udp_proto:
                clash_tag = e.get("_clash_tag")
                if clash_available and clash_tag:
                    # Pure UDP protocols skip TCP prefilter and go straight to Phase 2 Clash delay.
                    e["alive"] = True
                    e["tcp_ping_ms"] = None
                    e["ping_ms"] = None
                    e["probe_result"] = "pending_udp"
                    e["protocol_ok"] = bool(prev_health.get("protocol_ok", 1))
                    e["tunnel_verified"] = False
                    e["_p1_udp_pass"] = True
                else:
                    e["alive"] = False
                    e["ping_ms"] = None
                    e["probe_result"] = "udp_unverifiable"
                    e["protocol_ok"] = bool(prev_health.get("protocol_ok", 1))
                    e["tunnel_verified"] = False
                    e["_skip_cb_record"] = True
                return

            pf_ok, pf_rtt, pf_err = await _tcp_prefilter(server, port)
            e["alive"] = pf_ok
            e["tcp_ping_ms"] = pf_rtt
            e["ping_ms"] = pf_rtt
            e["probe_result"] = pf_err
            e["protocol_ok"] = True if pf_ok else bool(prev_health.get("protocol_ok", 1))
            e["tunnel_verified"] = False

        if p1_targets:
            await asyncio.gather(*(_run_p1(e) for e in p1_targets))
        tcp_elapsed = time.perf_counter() - t_tcp0

        p1_alive = [
            e for e in p1_targets
            if e.get("alive") and not e.get("_skip_cb_record")
        ]
        tcp_alive_count = len(p1_alive)

        geo_results: dict[str, str] = {}
        clean_egress_results: dict[str, bool | None] = {}
        clean_reason_results: dict[str, str] = {}
        clean_probed_tags: set[str] = set()
        pref_node_early = str(policy.get("priority_node") or "").strip()
        ai_pref_early = str(policy.get("ai_node") or "").strip()

        def _is_ai_tag(tag: str) -> bool:
            low = tag.lower()
            return "ai" in low or "🤖" in tag

        p1_alive.sort(
            key=lambda e: (
                0 if self._node_region(e) != "ru" else 1,
                0 if (str(e.get("tag") or "").strip() in {pref_node_early, ai_pref_early} - {""}) else 1,
                0 if _is_ai_tag(str(e.get("tag") or "")) else 1,
                int(e.get("priority") if e.get("priority") is not None else 100),
                float(
                    e.get("tcp_ping_ms")
                    if e.get("tcp_ping_ms") is not None
                    else (e.get("ping_ms") if e.get("ping_ms") is not None else 99999.0)
                ),
            )
        )
        e2e_candidates = p1_alive[:top_n]
        tested_count = 0

        def _apply_e2e_result(
            e: dict[str, Any],
            ok: bool,
            lat_ms: float | None,
            err_msg: str,
            country: str | None = None,
            clean_flag: bool | None = None,
        ) -> None:
            t = str(e.get("tag") or "").strip()
            e["tunnel_verified"] = True
            if ok:
                eff_lat = round(float(lat_ms), 1) if lat_ms is not None else (
                    e.get("tcp_ping_ms") if e.get("tcp_ping_ms") is not None else e.get("ping_ms")
                )
                e["alive"] = True
                e["e2e_ping_ms"] = eff_lat
                e["ping_ms"] = eff_lat
                e["probe_result"] = "ok"
                e["protocol_ok"] = True
                clean_c = str(country or "").strip().upper()
                if len(clean_c) == 2 and clean_c.isalpha():
                    geo_results[t] = clean_c
                    e["egress_country"] = clean_c
                if clean_flag is not None:
                    clean_egress_results[t] = bool(clean_flag)
                    clean_probed_tags.add(t)
            else:
                e["alive"] = False
                e["e2e_ping_ms"] = None
                e["ping_ms"] = None
                e["probe_result"] = str(err_msg or "e2e_failed")[:120]
                e["protocol_ok"] = False

        # Phase 2: HTTP/TLS (+ optional strict TLS when Clash is absent) in a single Semaphore(24) pool, <= 3.0s per node.
        t_http0 = time.perf_counter()
        if e2e_candidates:
            if e2e_probe_fn is not None:
                tested_count = len(e2e_candidates)

                async def _run_custom_e2e(e: dict[str, Any]) -> None:
                    async with phase2_sem:
                        try:
                            res = await asyncio.wait_for(e2e_probe_fn(e), timeout=per_node_timeout)
                        except Exception as exc:
                            _apply_e2e_result(e, False, None, str(exc) or type(exc).__name__)
                            return
                        if not isinstance(res, dict):
                            _apply_e2e_result(e, False, None, "e2e_empty")
                            return
                        _apply_e2e_result(
                            e,
                            bool(res.get("ok")),
                            res.get("latency_ms"),
                            str(res.get("error") or ("ok" if res.get("ok") else "e2e_failed")),
                            res.get("country") or res.get("egress_country") or res.get("effective_geo"),
                            res.get("clean_egress"),
                        )

                await asyncio.gather(*(_run_custom_e2e(c) for c in e2e_candidates))
            elif clash_available:
                clash_targets = [c for c in e2e_candidates if c.get("_clash_tag")]
                tested_count = len(clash_targets)

                async def _run_clash_e2e(e: dict[str, Any]) -> None:
                    c_tag = str(e.get("_clash_tag") or "")
                    if not c_tag:
                        return
                    async with phase2_sem:
                        try:
                            ok_c, c_rtt, c_err = await asyncio.wait_for(
                                _measure_clash_once(c_tag),
                                timeout=per_node_timeout,
                            )
                        except (OSError, asyncio.TimeoutError):
                            ok_c, c_rtt, c_err = False, None, "timeout"
                        if ok_c:
                            _apply_e2e_result(e, True, c_rtt, "ok")
                        else:
                            probe_err, proto_ok, skip_cb = await self._classify_tunnel_failure(
                                c_err,
                                server=str(e.get("_server") or "").strip(),
                                port=int(e.get("_port") or 443),
                                is_udp=bool(e.get("_is_udp_proto")),
                                prev_proto_ok=bool((e.get("_prev_health") or {}).get("protocol_ok", 1)),
                                timeout=min(per_node_timeout, 1.0),
                                bridge_port=bridge_map.get(str(e.get("tag") or "").strip()),
                            )
                            _apply_e2e_result(e, False, None, probe_err)
                            e["protocol_ok"] = proto_ok
                            e["_skip_cb_record"] = skip_cb

                if clash_targets:
                    await asyncio.gather(*(_run_clash_e2e(c) for c in clash_targets))
            elif tcp_probe_fn is None:
                # Strict TLS check only when Clash is unavailable and node uses standard TLS (not Reality/WS).
                async def _run_strict_tls(e: dict[str, Any]) -> None:
                    if e.get("_is_udp_proto"):
                        return
                    raw_ob = e.get("raw_outbound") if isinstance(e.get("raw_outbound"), dict) else {}
                    tls_cfg = raw_ob.get("tls") if isinstance(raw_ob.get("tls"), dict) else {}
                    reality_cfg = tls_cfg.get("reality") if isinstance(tls_cfg.get("reality"), dict) else {}
                    sec = str(e.get("security") or raw_ob.get("security") or "").strip().lower()
                    tr = raw_ob.get("transport") if isinstance(raw_ob.get("transport"), dict) else {}
                    tr_type = str(tr.get("type") or e.get("transport") or "").strip().lower()
                    is_reality = sec == "reality" or bool(reality_cfg.get("enabled")) or bool(reality_cfg.get("public_key"))
                    tls_enabled = bool(tls_cfg.get("enabled")) and e.get("tls_enabled") is not False and sec not in ("none", "reality")
                    use_strict_tls = (
                        tls_enabled
                        and not bool(tls_cfg.get("insecure"))
                        and not is_reality
                        and tr_type != "ws"
                    )
                    if not use_strict_tls:
                        return
                    server = str(e.get("_server") or "")
                    port = int(e.get("_port") or 443)
                    sni = str(tls_cfg.get("server_name") or server).strip() or server
                    prev_health = e.get("_prev_health") or {}
                    async with phase2_sem:
                        tls_ok, tls_rtt, tls_err = await _probe_node_tls_handshake(
                            server,
                            port,
                            sni=sni,
                            timeout=per_node_timeout,
                        )
                    e["alive"] = tls_ok
                    if tls_ok:
                        e["ping_ms"] = tls_rtt
                    else:
                        e["ping_ms"] = None
                    e["probe_result"] = tls_err
                    e["protocol_ok"] = (
                        False if _is_tls_cert_error(tls_err) else (True if tls_ok else bool(prev_health.get("protocol_ok", 1)))
                    )

                await asyncio.gather(*(_run_strict_tls(c) for c in e2e_candidates))
                tested_count = len(e2e_candidates)
        http_elapsed = time.perf_counter() - t_http0

        # Only classify channel_outage when ALL probed nodes failed AND direct control host (1.1.1.1/8.8.8.8) is down.
        quorum_pool = [
            n
            for n in probed
            if not n.get("_skip_cb_record") and n.get("probe_result") not in ("clash_unavailable", "bridge_unavailable", "xray_bridge_down")
        ]
        alive_count = sum(1 for n in quorum_pool if n.get("alive"))
        channel_outage = False
        if quorum_pool and alive_count == 0:
            ctrl_fn = control_host_check_fn or self._check_direct_control_host
            ctrl_ok = await ctrl_fn(timeout=min(per_node_timeout, 1.5))
            if not ctrl_ok:
                channel_outage = True
            elif len(quorum_pool) >= 4:
                prev_healthy_cnt = sum(
                    1
                    for n in quorum_pool
                    if isinstance(n.get("_prev_health"), dict)
                    and str(n["_prev_health"].get("cb_state") or "") == "closed"
                    and int(n["_prev_health"].get("consecutive_fails") or 0) == 0
                    and n["_prev_health"].get("ewma_rtt_ms") is not None
                )
                uniform_local_errors = all(
                    str(n.get("probe_result") or "").strip().lower()
                    in ("reset", "timeout", "soft_fail", "protocol_block", "an error occurred in the delay test")
                    for n in quorum_pool
                )
                if prev_healthy_cnt >= 2 or uniform_local_errors:
                    channel_outage = True

        live_peers_exist = alive_count > 0 and not channel_outage

        # AI / GeoIP check: concurrent for injected geo_probe_fn; tightly capped top-4 + shared AsyncClient for live vpn-probe.
        t_ai0 = time.perf_counter()
        _, active_leaf_geo, _ = ClashApiClient.resolve_active_proxy(proxies, "vpn-select") if clash_available else (None, None, None)
        _, active_ai_leaf, _ = ClashApiClient.resolve_active_proxy(proxies, "vpn-ai") if clash_available else (None, None, None)
        priority_geo_tags = {t for t in (active_leaf_geo, active_ai_leaf, ai_pref_early) if t}
        geo_targets_all = [
            e
            for e in probed
            if e.get("alive")
            and not e.get("_skip_cb_record")
            and str(e.get("tag") or "").strip() not in geo_results
            and self._node_region(e) != "ru"
            and self._is_geo_check_needed(e.get("_prev_health"), force=force_geo)
        ]
        geo_targets_all.sort(
            key=lambda e: (
                0 if str(e.get("tag") or "").strip() in priority_geo_tags else 1,
                0 if _is_ai_tag(str(e.get("tag") or "")) else 1,
                0 if e.get("tunnel_verified") else 1,
                float(e.get("ping_ms") if e.get("ping_ms") is not None else 99999.0),
            )
        )
        if geo_targets_all and geo_probe_fn is not None:
            geo_targets = geo_targets_all[:min(top_n, 24)]

            async def _run_custom_geo(e: dict[str, Any]) -> tuple[str, str | None]:
                t = str(e.get("tag") or "").strip()
                async with phase2_sem:
                    try:
                        code = await asyncio.wait_for(geo_probe_fn(e), timeout=per_node_timeout)
                    except Exception:
                        code = None
                clean_code = str(code or "").strip().upper()
                return t, clean_code if len(clean_code) == 2 and clean_code.isalpha() else None

            for g_tag, g_code in await asyncio.gather(*(_run_custom_geo(e) for e in geo_targets)):
                if g_tag and g_code:
                    geo_results[g_tag] = g_code
        elif geo_targets_all and clash_client is not None and vpn_probe_proxy_url and clash_available:
            # Live Clash vpn-probe is a single selector; serialize access and cap to top 4 candidates.
            async with self._get_probe_lock():
                geo_targets = geo_targets_all[:4]
                geo_timeout = min(per_node_timeout, 1.8)
                has_probe_selector = "vpn-probe" in proxies
                orig_probe_sel = (
                    ClashApiClient.resolve_active_proxy(proxies, "vpn-probe")[0]
                    if has_probe_selector
                    else None
                )
                switched_probe = False
                use_legacy_clean_fn = probe_clean_egress_via_proxy is not _ORIG_PROBE_CLEAN_EGRESS
                shared_limits = httpx.Limits(max_connections=16, max_keepalive_connections=0)
                try:
                    async with httpx.AsyncClient(
                        proxy=vpn_probe_proxy_url,
                        timeout=geo_timeout,
                        limits=shared_limits,
                        follow_redirects=True,
                        max_redirects=5,
                        trust_env=False,
                    ) as shared_geo_client:
                        for e in geo_targets:
                            t = str(e.get("tag") or "").strip()
                            raw_t = str(e.get("tag") or "")
                            c_tag = raw_t if raw_t in proxies else (t if t in proxies else None)
                            if not c_tag:
                                continue
                            clean_flag: bool | None = None
                            clean_reason = ""
                            did_detailed_probe = False
                            code: str | None = None
                            if has_probe_selector:
                                ok_sw = await clash_client.select_outbound("vpn-probe", c_tag)
                                if not ok_sw:
                                    continue
                                switched_probe = True
                            elif c_tag != active_leaf_geo:
                                continue
                            try:
                                if use_legacy_clean_fn:
                                    code, clean_flag = await asyncio.wait_for(
                                        probe_clean_egress_via_proxy(vpn_probe_proxy_url, timeout=geo_timeout),
                                        timeout=geo_timeout + 0.5,
                                    )
                                    clean_reason = "gemini_ok" if clean_flag is True else ("gemini_blocked" if clean_flag is False else "")
                                else:
                                    code, clean_flag, clean_reason = await asyncio.wait_for(
                                        probe_clean_egress_detailed_via_proxy(
                                            vpn_probe_proxy_url,
                                            timeout=geo_timeout,
                                            client=shared_geo_client,
                                        ),
                                        timeout=geo_timeout + 0.5,
                                    )
                                    did_detailed_probe = True
                            except (OSError, asyncio.TimeoutError):
                                code = None
                                clean_flag = None
                                clean_reason = "timeout"
                            clean_code = str(code or "").strip().upper()
                            if len(clean_code) == 2 and clean_code.isalpha():
                                geo_results[t] = clean_code
                            if did_detailed_probe:
                                clean_probed_tags.add(t)
                                clean_egress_results[t] = clean_flag
                            elif clean_flag is not None:
                                clean_egress_results[t] = bool(clean_flag)
                            if clean_reason:
                                clean_reason_results[t] = clean_reason
                finally:
                    if switched_probe and orig_probe_sel:
                        try:
                            await clash_client.select_outbound("vpn-probe", orig_probe_sel)
                        except Exception:
                            pass
        ai_elapsed = time.perf_counter() - t_ai0

        # Stage 2 (v0.7.10): Real HTTPS verification of Top-5 fastest alive non-RU candidates via cdn-cgi/trace.
        t_trace0 = time.perf_counter()
        trace_results: dict[str, dict[str, Any]] = {}
        trace_timeout = min(max(float(timeout), 1.0), 2.5)
        top5_candidates = [
            e
            for e in probed
            if e.get("alive")
            and not e.get("_skip_cb_record")
            and not e.get("is_placeholder")
            and bool(e.get("enabled", True))
            and str(e.get("_prev_cb") or "closed") != "open"
            and not is_obvious_ru_node(e)
        ]
        top5_candidates.sort(
            key=lambda e: (
                0 if e.get("tunnel_verified") else 1,
                float(e.get("ping_ms") if e.get("ping_ms") is not None else 99999.0),
                int(e.get("priority") if e.get("priority") is not None else 100),
                str(e.get("tag") or ""),
            )
        )
        top5_candidates = top5_candidates[:5]
        if top5_candidates:
            async def _run_trace_for_node(e: dict[str, Any]) -> tuple[str, dict[str, Any]]:
                t = str(e.get("tag") or "").strip()
                if trace_probe_fn is not None:
                    try:
                        res = await asyncio.wait_for(trace_probe_fn(e), timeout=trace_timeout + 0.5)
                    except asyncio.TimeoutError:
                        return t, {
                            "https_verified": False,
                            "verified_country": None,
                            "http_ttfb_ms": None,
                            "ru_egress": False,
                            "error": "timeout",
                        }
                    except Exception as exc:  # noqa: BLE001
                        return t, {
                            "https_verified": False,
                            "verified_country": None,
                            "http_ttfb_ms": None,
                            "ru_egress": False,
                            "error": str(exc)[:120] or type(exc).__name__,
                        }
                    if not isinstance(res, dict):
                        return t, {
                            "https_verified": False,
                            "verified_country": None,
                            "http_ttfb_ms": None,
                            "ru_egress": False,
                            "error": "invalid_trace_result",
                        }
                    v_cc = str(res.get("verified_country") or "").strip().upper()
                    v_cc = v_cc if (len(v_cc) == 2 and v_cc.isalpha()) else ""
                    v_ok = bool(res.get("https_verified"))
                    raw_ttfb = res.get("http_ttfb_ms")
                    ttfb = int(round(raw_ttfb)) if isinstance(raw_ttfb, (int, float)) and not isinstance(raw_ttfb, bool) else None
                    ru_eg = bool(res.get("ru_egress")) or v_cc == "RU"
                    return t, {
                        "https_verified": v_ok,
                        "verified_country": v_cc or None,
                        "http_ttfb_ms": ttfb,
                        "ru_egress": ru_eg,
                        "error": str(res.get("error") or ("" if v_ok else "https_verify_failed")),
                    }

                b_port = bridge_map.get(t)
                if b_port:
                    res = await probe_https_trace_via_proxy(f"socks5://127.0.0.1:{int(b_port)}", timeout=trace_timeout)
                    return t, res
                return t, {}

            if trace_probe_fn is not None:
                for t_tag, t_res in await asyncio.gather(*(_run_trace_for_node(c) for c in top5_candidates)):
                    if t_tag and t_res:
                        trace_results[t_tag] = t_res
            else:
                remaining_cands: list[dict[str, Any]] = []
                for c in top5_candidates:
                    ct = str(c.get("tag") or "").strip()
                    already_geo = geo_results.get(ct) or ""
                    if ct in clean_probed_tags and len(already_geo) == 2 and already_geo.isalpha():
                        ping_raw = c.get("ping_ms")
                        trace_results[ct] = {
                            "https_verified": True,
                            "verified_country": already_geo,
                            "http_ttfb_ms": (
                                int(round(ping_raw))
                                if isinstance(ping_raw, (int, float)) and not isinstance(ping_raw, bool)
                                else None
                            ),
                            "ru_egress": (already_geo == "RU"),
                            "error": "",
                        }
                    else:
                        remaining_cands.append(c)
                bridged_cands = [c for c in remaining_cands if str(c.get("tag") or "").strip() in bridge_map]
                native_cands = [c for c in remaining_cands if str(c.get("tag") or "").strip() not in bridge_map]
                if bridged_cands:
                    for t_tag, t_res in await asyncio.gather(*(_run_trace_for_node(c) for c in bridged_cands)):
                        if t_tag and t_res:
                            trace_results[t_tag] = t_res
                if native_cands and clash_client is not None and vpn_probe_proxy_url and clash_available:
                    async with self._get_probe_lock():
                        has_probe_sel = "vpn-probe" in proxies
                        orig_psel = (
                            ClashApiClient.resolve_active_proxy(proxies, "vpn-probe")[0]
                            if has_probe_sel
                            else None
                        )
                        switched_psel = False
                        try:
                            # Disable keep-alive so switching `vpn-probe` never reuses a socket pinned to the previous outbound.
                            async with httpx.AsyncClient(
                                proxy=vpn_probe_proxy_url,
                                timeout=trace_timeout,
                                limits=httpx.Limits(max_connections=4, max_keepalive_connections=0),
                                follow_redirects=False,
                                trust_env=False,
                            ) as shared_trace_client:
                                for e in native_cands:
                                    t = str(e.get("tag") or "").strip()
                                    raw_t = str(e.get("tag") or "")
                                    c_tag = raw_t if raw_t in proxies else (t if t in proxies else None)
                                    if not c_tag:
                                        continue
                                    if has_probe_sel:
                                        if not await clash_client.select_outbound("vpn-probe", c_tag):
                                            continue
                                        switched_psel = True
                                    elif c_tag != active_leaf_geo:
                                        continue
                                    t_res = await probe_https_trace_via_proxy(
                                        vpn_probe_proxy_url,
                                        timeout=trace_timeout,
                                        client=shared_trace_client,
                                    )
                                    trace_results[t] = t_res
                        finally:
                            if switched_psel and orig_psel:
                                try:
                                    await clash_client.select_outbound("vpn-probe", orig_psel)
                                except Exception:
                                    pass
        trace_elapsed = time.perf_counter() - t_trace0

        geo_now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        batch_health_records: list[dict[str, Any]] = []
        batch_half_open_tags: list[str] = []
        for enriched in probed:
            enriched.pop("_clash_tag", None)
            enriched.pop("_is_udp_proto", None)
            enriched.pop("_server", None)
            enriched.pop("_port", None)
            enriched.pop("_p1_udp_pass", None)
            skip_cb_record = bool(enriched.pop("_skip_cb_record", False))
            prev_cb = str(enriched.pop("_prev_cb", "closed"))
            prev_health = dict(enriched.pop("_prev_health", {}) or {})
            db_tag = str(enriched.get("tag") or "").strip()
            trace_info = trace_results.get(db_tag)
            tr_https_verified: bool | None = None
            tr_verified_country: str | None = None
            tr_http_ttfb_ms: int | None = None
            tr_ru_egress: bool | None = None
            if isinstance(trace_info, dict) and trace_info:
                tr_https_verified = bool(trace_info.get("https_verified"))
                raw_vcc = str(trace_info.get("verified_country") or "").strip().upper()
                tr_verified_country = raw_vcc if (len(raw_vcc) == 2 and raw_vcc.isalpha()) else None
                tr_http_ttfb_ms = trace_info.get("http_ttfb_ms")
                tr_ru_egress = bool(trace_info.get("ru_egress")) or (tr_verified_country == "RU")
                enriched["https_verified"] = tr_https_verified
                enriched["verified_country"] = tr_verified_country or ""
                enriched["http_ttfb_ms"] = tr_http_ttfb_ms
                enriched["ru_egress"] = tr_ru_egress
                if not tr_https_verified:
                    enriched["alive"] = False
                    enriched["probe_result"] = str(trace_info.get("error") or "https_verify_failed")[:120]
                    enriched["tunnel_verified"] = False
                elif tr_verified_country:
                    geo_results[db_tag] = tr_verified_country
                    enriched["effective_geo"] = tr_verified_country
                    enriched["egress_country"] = tr_verified_country
                    if tr_ru_egress:
                        enriched["geo_ru_tainted"] = True
                        clean_egress_results[db_tag] = False
                        clean_reason_results[db_tag] = "egress_geo=RU"
                    else:
                        enriched["tunnel_verified"] = True
                        if db_tag not in clean_egress_results:
                            clean_egress_results[db_tag] = True
                            clean_reason_results[db_tag] = f"trace_ok({tr_verified_country})"
            else:
                enriched["https_verified"] = bool(prev_health.get("https_verified"))
                enriched["verified_country"] = str(prev_health.get("verified_country") or "")
                enriched["http_ttfb_ms"] = prev_health.get("http_ttfb_ms")
                enriched["ru_egress"] = bool(prev_health.get("ru_egress"))
            is_x509 = _is_tls_cert_error(str(enriched.get("probe_result") or ""))
            is_transient_fail = bool(channel_outage and not enriched.get("alive") and not skip_cb_record and not is_x509)
            if is_transient_fail:
                enriched["probe_result"] = "transient_timeout"
                enriched["protocol_ok"] = bool(prev_health.get("protocol_ok", 1))

            new_geo = geo_results.get(db_tag)
            did_clean_probe = db_tag in clean_probed_tags
            new_clean = clean_egress_results.get(db_tag)
            new_reason = clean_reason_results.get(db_tag, "")
            prev_tcaps = prev_health.get("target_caps") if isinstance(prev_health.get("target_caps"), dict) else {}
            merged_tcaps_out = dict(prev_tcaps)
            if did_clean_probe:
                enriched["clean_egress"] = new_clean
                merged_tcaps_out["clean_egress"] = new_clean
                merged_tcaps_out["clean_egress_probe_v"] = CLEAN_EGRESS_PROBE_VERSION
            elif new_clean is not None:
                enriched["clean_egress"] = new_clean
                merged_tcaps_out["clean_egress"] = new_clean
            elif "clean_egress" in prev_tcaps:
                prev_ce = prev_tcaps.get("clean_egress")
                if prev_ce is True and not is_clean_egress_verified(prev_health):
                    enriched["clean_egress"] = None
                else:
                    enriched["clean_egress"] = prev_ce
            if new_reason:
                enriched["clean_egress_reason"] = new_reason
                merged_tcaps_out["clean_egress_reason"] = new_reason
            elif prev_tcaps.get("clean_egress_reason"):
                enriched["clean_egress_reason"] = str(prev_tcaps.get("clean_egress_reason") or "")
            enriched["target_caps"] = merged_tcaps_out
            if storage is not None and db_tag and not skip_cb_record:
                eff_prev_health = dict(prev_health)
                if prev_cb == "half_open" and not is_transient_fail:
                    batch_half_open_tags.append(db_tag)
                    eff_prev_health["cb_state"] = "half_open"
                node_for_db = dict(enriched)
                node_for_db["tag"] = db_tag
                tcap_update: dict[str, Any] = {}
                if did_clean_probe:
                    tcap_update["clean_egress"] = new_clean
                    tcap_update["clean_egress_probe_v"] = CLEAN_EGRESS_PROBE_VERSION
                elif new_clean is not None:
                    tcap_update["clean_egress"] = new_clean
                if new_reason:
                    tcap_update["clean_egress_reason"] = new_reason
                rec = self.record_node_result(
                    storage,
                    node_for_db,
                    ok=bool(enriched.get("alive")),
                    rtt_ms=enriched.get("ping_ms"),
                    protocol_ok=bool(enriched.get("protocol_ok", True)),
                    error=str(enriched.get("probe_result") or ""),
                    transient=is_transient_fail,
                    live_peers_exist=live_peers_exist,
                    effective_geo=new_geo,
                    geo_checked_at=geo_now_iso if (new_geo or tr_https_verified is not None) else None,
                    target_caps=(tcap_update or None),
                    https_verified=tr_https_verified,
                    verified_country=tr_verified_country,
                    http_ttfb_ms=tr_http_ttfb_ms,
                    ru_egress=tr_ru_egress,
                    existing_health=eff_prev_health,
                    persist=False,
                )
                batch_health_records.append(rec)
                enriched["cb_state"] = rec["cb_state"]
                enriched["consecutive_fails"] = rec["consecutive_fails"]
                enriched["ewma_rtt_ms"] = rec["ewma_rtt_ms"]
                enriched["protocol_ok"] = bool(rec["protocol_ok"])
                enriched["last_error"] = rec["last_error"]
                enriched["quarantined_until"] = rec["quarantined_until"]
                enriched["effective_geo"] = str(rec.get("effective_geo") or "")
                enriched["geo_ru_tainted"] = bool(rec.get("geo_ru_tainted"))
                enriched["geo_checked_at"] = str(rec.get("geo_checked_at") or "")
                enriched["https_verified"] = bool(rec.get("https_verified"))
                enriched["verified_country"] = str(rec.get("verified_country") or "")
                enriched["http_ttfb_ms"] = rec.get("http_ttfb_ms")
                enriched["ru_egress"] = bool(rec.get("ru_egress"))
            else:
                eff_geo = new_geo or str(prev_health.get("effective_geo") or prev_health.get("egress_country") or "").strip().upper()
                if enriched.get("alive"):
                    enriched["cb_state"] = "closed"
                    enriched["consecutive_fails"] = 0
                    enriched["last_error"] = ""
                    enriched["quarantined_until"] = ""
                else:
                    enriched["cb_state"] = prev_cb
                    enriched["consecutive_fails"] = int(prev_health.get("consecutive_fails") or 0)
                    enriched["last_error"] = str(prev_health.get("last_error") or "")
                    enriched["quarantined_until"] = str(prev_health.get("quarantined_until") or "")
                enriched["ewma_rtt_ms"] = prev_health.get("ewma_rtt_ms")
                enriched["effective_geo"] = eff_geo
                enriched["geo_ru_tainted"] = (eff_geo == "RU") if new_geo else is_egress_ru_tainted(prev_health)
                enriched["geo_checked_at"] = geo_now_iso if new_geo else str(prev_health.get("geo_checked_at") or "")

        if storage is not None and (batch_health_records or batch_half_open_tags):
            if hasattr(storage, "batch_upsert_vpn_node_health"):
                storage.batch_upsert_vpn_node_health(
                    batch_health_records,
                    half_open_tags=batch_half_open_tags,
                )
            else:
                for ho_tag in batch_half_open_tags:
                    storage.set_vpn_node_cb_state(ho_tag, "half_open")
                for rec in batch_health_records:
                    storage.upsert_vpn_node_health(rec)

        sel_mode = str(policy.get("mode") or "auto")
        pref_node = str(policy.get("priority_node") or "").strip()
        all_non_ru_tainted = (
            sel_mode != "priority"
            and any(
                n.get("alive")
                and self._node_region(n) != "ru"
                and not n.get("is_placeholder")
                and n.get("enabled", True)
                for n in probed
            )
            and not any(
                n.get("alive")
                and self._node_region(n) != "ru"
                and not n.get("is_placeholder")
                and n.get("enabled", True)
                and not is_egress_ru_tainted(n)
                for n in probed
            )
        )

        def _probed_sort_key(n: dict[str, Any]) -> tuple[Any, ...]:
            tag = str(n.get("tag") or "").strip()
            ping = n["ping_ms"] if n.get("ping_ms") is not None else 99999.0
            prio = int(n.get("priority") if n.get("priority") is not None else 100)
            fails = int(n.get("consecutive_fails") or 0)
            is_ru = 1 if (self._node_region(n) == "ru" or is_obvious_ru_node(n)) else 0
            is_geo_tainted = 1 if (bool(n.get("ru_egress")) or (not all_non_ru_tainted and is_egress_ru_tainted(n))) else 0
            verified_rank = 0 if (bool(n.get("https_verified")) and not is_geo_tainted) else 1
            clean_eg = n.get("clean_egress")
            clean_rank = 0 if clean_eg is True else (1 if clean_eg is None else 2)
            e2e_rank = 0 if n.get("tunnel_verified") else 1
            base = (
                1 if n.get("is_placeholder") else 0,
                0 if n.get("enabled", True) else 1,
                1 if n.get("cb_state") == "open" else 0,
                0 if n.get("alive") else 1,
                fails,
            )
            if sel_mode == "priority":
                is_explicit = (bool(pref_node) and tag == pref_node) or prio < 100
                return (
                    *base,
                    0 if (pref_node and tag == pref_node) else 1,
                    prio,
                    0 if is_explicit else (is_ru or is_geo_tainted),
                    verified_rank,
                    clean_rank,
                    e2e_rank,
                    ping,
                    tag,
                )
            return (*base, is_ru, is_geo_tainted, verified_rank, clean_rank, e2e_rank, ping, prio, tag)

        probed.sort(key=_probed_sort_key)
        real_total = sum(1 for n in probed if not n.get("is_placeholder") and bool(n.get("enabled", True)))
        real_alive = sum(1 for n in probed if not n.get("is_placeholder") and bool(n.get("enabled", True)) and n.get("alive"))
        elapsed_vpn = time.perf_counter() - probe_t0
        logger.info(
            "VPN test breakdown: total=%d tcp_alive=%d tested=%d | tcp=%.2fs http=%.2fs ai=%.2fs trace=%.2fs total_time=%.2fs",
            real_total,
            tcp_alive_count,
            tested_count,
            tcp_elapsed,
            http_elapsed,
            ai_elapsed,
            trace_elapsed,
            elapsed_vpn,
        )
        logger.info("VPN test finished: %d nodes (alive=%d) in %.2fs", real_total, real_alive, elapsed_vpn)
        return probed

    def rotate_vpn_node(
        self,
        storage: Storage,
        nodes: list[dict[str, Any]],
        *,
        clash_client: ClashApiClient | None = None,
        target_tag: str | None = None,
        selector_tag: str = "vpn-select",
    ) -> dict[str, Any]:
        """Rotate to an explicit, auto-pool, or next healthy/priority VPN node via Clash API without TUN restart."""
        if not nodes:
            return {"ok": False, "error": "Нет настроенных VPN-узлов", "selected": None}

        policy = storage.get_vpn_selection_policy()
        health_map = storage.get_vpn_node_health_map()
        with self._lock:
            prev_selector_now: str | None = self._active_node_tags.get(selector_tag)
            prev_leaf_tag: str | None = self._active_node_tags.get(selector_tag)
        if clash_client is not None:
            proxies = clash_client.get_proxies_sync()
            sel_now, leaf_now, _ = ClashApiClient.resolve_active_proxy(proxies, selector_tag)
            if sel_now:
                prev_selector_now = sel_now
            if leaf_now:
                prev_leaf_tag = leaf_now

        prev_node = next(
            (n for n in nodes if str(n.get("tag") or "").strip() == (prev_leaf_tag or "")),
            None,
        )
        prev_health = health_map.get(prev_leaf_tag or "") or {}
        prev_transport = str((prev_node or {}).get("transport") or (prev_node or {}).get("protocol") or "")
        had_proto_block = prev_health.get("protocol_ok") == 0

        if target_tag:
            clean_target = target_tag.strip()
            if clean_target == "vpn-auto" or clean_target.startswith("ut-"):
                switched_live = False
                closed_sockets = 0
                if clash_client is not None:
                    switched_live = clash_client.select_outbound_sync(selector_tag, clean_target)
                    if not switched_live:
                        return {
                            "ok": False,
                            "action": "switch_failed",
                            "error": f"Не удалось переключить {selector_tag} на {clean_target}",
                            "previous": prev_leaf_tag or prev_selector_now,
                            "selected": prev_leaf_tag or prev_selector_now,
                            "selector": selector_tag,
                            "switched_live": False,
                            "closed_connections": 0,
                            "transport": "auto",
                            "region": "auto",
                        }
                    if prev_leaf_tag and prev_leaf_tag != clean_target and prev_leaf_tag not in ("vpn-auto", "direct"):
                        closed_sockets = clash_client.close_connections_by_node_sync(prev_leaf_tag)
                with self._lock:
                    self._active_node_tags[selector_tag] = clean_target
                    self._last_switch_ts_by_selector[selector_tag] = time.monotonic()
                return {
                    "ok": True,
                    "previous": prev_leaf_tag or prev_selector_now,
                    "selected": clean_target,
                    "selector": selector_tag,
                    "switched_live": switched_live,
                    "closed_connections": closed_sockets,
                    "transport": "auto",
                    "region": "auto",
                }
            chosen = next((n for n in nodes if str(n.get("tag") or "").strip() == clean_target), None)
            if chosen is None:
                return {"ok": False, "error": f"Узел {clean_target} не найден", "selected": None}
            if is_placeholder_node(chosen):
                return {
                    "ok": False,
                    "error": f"Узел «{clean_target}» — служебный заголовок подписки, а не VPN-сервер",
                    "selected": None,
                }
        else:
            ranked = self.rank_candidates(
                nodes,
                health_map,
                mode=policy["mode"],
                preferred_tag=policy["priority_node"],
                exclude_tag=prev_leaf_tag,
                prev_transport=prev_transport,
                had_proto_block=had_proto_block,
                allow_quarantined=False,
            )
            if not ranked:
                ranked = self.rank_candidates(
                    nodes,
                    health_map,
                    mode=policy["mode"],
                    preferred_tag=policy["priority_node"],
                    exclude_tag=prev_leaf_tag,
                    prev_transport=prev_transport,
                    had_proto_block=had_proto_block,
                    allow_quarantined=True,
                )
            if not ranked:
                ranked = self.rank_candidates(
                    nodes,
                    health_map,
                    mode=policy["mode"],
                    preferred_tag=policy["priority_node"],
                    exclude_tag=None,
                    allow_quarantined=True,
                )
            if not ranked:
                return {
                    "ok": False,
                    "error": "Нет доступных реальных VPN-узлов (в подписке только служебные записи)",
                    "selected": None,
                }
            chosen = ranked[0]

        chosen_tag = str(chosen.get("tag") or "").strip()
        switched_live = False
        closed_sockets = 0
        if clash_client is not None:
            switched_live = clash_client.select_outbound_sync(selector_tag, chosen_tag)
            if not switched_live:
                return {
                    "ok": False,
                    "action": "switch_failed",
                    "error": f"Не удалось переключить {selector_tag} на {chosen_tag}",
                    "previous": prev_leaf_tag or prev_selector_now,
                    "selected": prev_leaf_tag or prev_selector_now,
                    "selector": selector_tag,
                    "switched_live": False,
                    "closed_connections": 0,
                    "transport": chosen.get("transport"),
                    "region": chosen.get("region"),
                }
            if prev_leaf_tag and prev_leaf_tag != chosen_tag and prev_leaf_tag not in ("vpn-auto", "direct"):
                closed_sockets = clash_client.close_connections_by_node_sync(prev_leaf_tag)

        with self._lock:
            self._active_node_tags[selector_tag] = chosen_tag
            self._last_switch_ts_by_selector[selector_tag] = time.monotonic()
        return {
            "ok": True,
            "previous": prev_leaf_tag or prev_selector_now,
            "selected": chosen_tag,
            "selector": selector_tag,
            "switched_live": switched_live,
            "closed_connections": closed_sockets,
            "transport": chosen.get("transport"),
            "region": chosen.get("region"),
        }

    async def reconcile_active_node(
        self,
        storage: Storage,
        nodes: list[dict[str, Any]],
        *,
        clash_client: ClashApiClient,
        selector_tag: str = "vpn-select",
        timeout: float = 4.5,
        force: bool = False,
        failback_cooldown_sec: float = 60.0,
        failover_cooldown_sec: float = 35.0,
        control_host_check_fn: Any | None = None,
        geo_probe_fn: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
    ) -> dict[str, Any]:
        """Automatically verify active VPN node health via Clash API and perform fast failover or priority failback."""
        proxies = await clash_client.get_proxies()
        if not proxies:
            return {"ok": False, "action": "clash_unavailable", "selected": None, "probed": []}

        real_nodes = [n for n in nodes if n.get("enabled", True) and not is_placeholder_node(n)]
        if not real_nodes:
            return {"ok": True, "action": "no_nodes", "selected": None, "probed": []}

        policy = storage.get_vpn_selection_policy()
        health_map = storage.get_vpn_node_health_map()
        sel_now, active_leaf, _ = ClashApiClient.resolve_active_proxy(proxies, selector_tag)
        pinned_ai = str(policy.get("ai_node") or "").strip()
        if selector_tag == "vpn-ai" and pinned_ai:
            return {
                "ok": True,
                "action": "keep_manual_ai",
                "selector": sel_now,
                "selected": active_leaf or pinned_ai,
                "previous": active_leaf or sel_now,
                "pending_node": None,
                "probed": [],
            }
        node_by_tag_all = {str(n.get("tag") or "").strip(): n for n in real_nodes if str(n.get("tag") or "").strip()}
        taint_fn = is_ai_ru_tainted if selector_tag == "vpn-ai" else is_egress_ru_tainted

        def _is_ru_or_tainted(node_tag: str, hmap: dict[str, dict[str, Any]]) -> bool:
            n_obj = node_by_tag_all.get(node_tag)
            if n_obj is not None and (self._node_region(n_obj) == "ru" or taint_fn(n_obj)):
                return True
            return taint_fn(hmap.get(node_tag))

        def _failover_cooldown_active() -> bool:
            with self._lock:
                last_fo = float(self._last_failover_ts_by_selector.get(selector_tag, 0.0))
                return (
                    not force
                    and failover_cooldown_sec > 0
                    and last_fo > 0
                    and (time.monotonic() - last_fo) < failover_cooldown_sec
                )

        clash_conns: list[dict[str, Any]] = []
        get_conns_fn = getattr(clash_client, "get_connections", None)
        if callable(get_conns_fn):
            try:
                conn_payload = await get_conns_fn()
                raw_c = (conn_payload.get("connections") or []) if isinstance(conn_payload, dict) else []
                clash_conns = [c for c in raw_c if isinstance(c, dict)]
            except Exception:  # noqa: BLE001
                clash_conns = []
        active_has_live_traffic = bool(active_leaf and _node_has_healthy_connections(clash_conns, active_leaf))
        initial_rx = _node_rx_bytes_snapshot(clash_conns, active_leaf) if active_leaf else {}
        active_rx_growing = False

        priority_node = str(policy.get("priority_node") or "").strip()
        has_custom_prio = bool(priority_node) or any(
            int(n.get("priority") if n.get("priority") is not None else 100) < 100 for n in real_nodes
        )
        effective_mode = "priority" if (policy.get("mode") == "priority" and has_custom_prio) else "auto"

        sem = asyncio.Semaphore(6)
        probed_results: dict[str, dict[str, Any]] = {}
        committed_tags: set[str] = set()

        async def _probe_via_clash(node: dict[str, Any], *, commit: bool = True) -> dict[str, Any]:
            tag = str(node.get("tag") or "").strip()
            if tag in probed_results and (not commit or tag in committed_tags):
                return probed_results[tag]
            async with sem:
                if tag in probed_results and (not commit or tag in committed_tags):
                    return probed_results[tag]
                if not tag or tag not in proxies:
                    res = {
                        "tag": tag,
                        "alive": False,
                        "ping_ms": None,
                        "probe_result": "not_in_clash",
                        "protocol_ok": True,
                        "cb_state": "closed",
                        "consecutive_fails": 0,
                        "ewma_rtt_ms": None,
                        "tunnel_verified": True,
                        "node": node,
                    }
                    if tag:
                        probed_results[tag] = res
                    return res

                prev_h = health_map.get(tag) or {}
                prev_cb = str(prev_h.get("cb_state") or "closed")
                if prev_cb == "open" and self._is_quarantine_expired(str(prev_h.get("quarantined_until") or "")):
                    prev_cb = "half_open"

                ok, rtt, err = await self._measure_clash_node_delay(clash_client, tag, timeout)
                proto_ok = True
                probe_err = err
                skip_cb_record = False
                if not ok:
                    proto = str(node.get("protocol") or "").lower()
                    is_udp = proto in ("wireguard", "amneziawg", "hysteria", "hysteria2", "tuic")
                    srv = str(node.get("server") or "").strip()
                    port = int(node.get("server_port") or 443)
                    probe_err, proto_ok, skip_cb_record = await self._classify_tunnel_failure(
                        err,
                        server=srv,
                        port=port,
                        is_udp=is_udp,
                        prev_proto_ok=bool(prev_h.get("protocol_ok", 1)),
                        timeout=timeout,
                    )

                if skip_cb_record:
                    res = {
                        "tag": tag,
                        "alive": False,
                        "ping_ms": None,
                        "probe_result": probe_err,
                        "protocol_ok": proto_ok,
                        "cb_state": prev_cb,
                        "consecutive_fails": int(prev_h.get("consecutive_fails") or 0),
                        "ewma_rtt_ms": prev_h.get("ewma_rtt_ms"),
                        "tunnel_verified": False,
                        "node": node,
                    }
                    probed_results[tag] = res
                    return res

                res = {
                    "tag": tag,
                    "alive": ok,
                    "ping_ms": rtt,
                    "probe_result": probe_err,
                    "protocol_ok": proto_ok,
                    "cb_state": prev_cb,
                    "consecutive_fails": int(prev_h.get("consecutive_fails") or 0),
                    "ewma_rtt_ms": prev_h.get("ewma_rtt_ms"),
                    "tunnel_verified": True,
                    "node": node,
                    "_skip_cb_record": skip_cb_record,
                    "_prev_cb": prev_cb,
                }
                if commit:
                    _commit_probe_result(res, live_peers_exist=True, transient=False)
                probed_results[tag] = res
                return res

        def _commit_probe_result(
            res: dict[str, Any],
            *,
            live_peers_exist: bool,
            transient: bool,
        ) -> None:
            tag = str(res.get("tag") or "").strip()
            if not tag or tag in committed_tags or res.get("_skip_cb_record"):
                return
            committed_tags.add(tag)
            prev_cb = str(res.get("_prev_cb") or "closed")
            if prev_cb == "half_open" and not transient:
                storage.set_vpn_node_cb_state(tag, "half_open")
            is_x509 = _is_tls_cert_error(str(res.get("probe_result") or ""))
            eff_transient = bool(transient and not res.get("alive") and not is_x509)
            if eff_transient:
                res["probe_result"] = "transient_timeout"
            node_for_db = dict(res["node"])
            node_for_db["tag"] = tag
            rec = self.record_node_result(
                storage,
                node_for_db,
                ok=bool(res.get("alive")),
                rtt_ms=res.get("ping_ms"),
                protocol_ok=bool(res.get("protocol_ok", True)),
                error=str(res.get("probe_result") or ""),
                transient=eff_transient,
                live_peers_exist=live_peers_exist,
            )
            res["cb_state"] = rec["cb_state"]
            res["consecutive_fails"] = rec["consecutive_fails"]
            res["ewma_rtt_ms"] = rec["ewma_rtt_ms"]
            res["protocol_ok"] = bool(rec["protocol_ok"])
            res["last_error"] = rec["last_error"]
            res["quarantined_until"] = rec["quarantined_until"]

        async def _probe_eligible_pool() -> bool:
            eligible: list[dict[str, Any]] = []
            all_in_clash: list[dict[str, Any]] = []
            for n in real_nodes:
                t = str(n.get("tag") or "").strip()
                if not t or t not in proxies or t in probed_results:
                    continue
                all_in_clash.append(n)
                h = health_map.get(t) or {}
                cb = str(h.get("cb_state") or "closed")
                is_quar = cb == "open" and not self._is_quarantine_expired(str(h.get("quarantined_until") or ""))
                if not is_quar or force:
                    eligible.append(n)
            pool_raw = eligible or all_in_clash
            # First-Fit batches of top-3 ranked candidates (avoid blasting 160 nodes at once).
            targets = self.rank_candidates(
                pool_raw,
                health_map,
                mode=effective_mode,
                preferred_tag=priority_node,
            )
            ctrl_fn = control_host_check_fn or self._check_direct_control_host
            channel_outage = False
            max_batches = 3
            batch_size = 3
            for b_idx in range(max_batches):
                batch = targets[b_idx * batch_size : (b_idx + 1) * batch_size]
                if not batch:
                    break
                await asyncio.gather(*(_probe_via_clash(n, commit=False) for n in batch))
                if any(
                    r.get("alive")
                    and not r.get("_skip_cb_record")
                    and r.get("probe_result") not in ("not_in_clash", "clash_unavailable", "bridge_unavailable")
                    for r in probed_results.values()
                ):
                    break
                # Stop early and report channel_outage only when real direct internet is unreachable.
                if not await ctrl_fn(timeout=min(timeout, 1.5)):
                    channel_outage = True
                    break

            quorum_items = [
                r
                for r in probed_results.values()
                if not r.get("_skip_cb_record")
                and r.get("probe_result") not in ("not_in_clash", "clash_unavailable", "bridge_unavailable")
            ]
            alive_cnt = sum(1 for r in quorum_items if r.get("alive"))
            if not channel_outage and quorum_items and alive_cnt == 0:
                if not await ctrl_fn(timeout=min(timeout, 1.5)):
                    channel_outage = True

            live_peers = alive_cnt > 0 and not channel_outage
            for r in list(probed_results.values()):
                _commit_probe_result(r, live_peers_exist=live_peers, transient=channel_outage)
            return channel_outage

        def _is_quarantined_tag(t: str) -> bool:
            h = health_map.get(t) or {}
            return str(h.get("cb_state") or "closed") == "open" and not self._is_quarantine_expired(
                str(h.get("quarantined_until") or "")
            )

        async def _check_active_node_alive(node: dict[str, Any], active_tag: str) -> bool:
            nonlocal active_rx_growing
            probe = await _probe_via_clash(node, commit=False)
            if probe.get("alive"):
                _commit_probe_result(probe, live_peers_exist=True, transient=False)
                return True
            if probe.get("probe_result") == "clash_unavailable":
                return False
            if _is_tls_cert_error(str(probe.get("probe_result") or "")):
                _commit_probe_result(probe, live_peers_exist=True, transient=False)
                return False

            # A5 Fast Failover: 1 short retry (0.25s) before declaring active node down & switching to a neighbor
            await asyncio.sleep(0.25)
            if active_has_live_traffic and callable(get_conns_fn):
                try:
                    after_payload = await get_conns_fn()
                    after_raw = (after_payload.get("connections") or []) if isinstance(after_payload, dict) else []
                    after_conns = [c for c in after_raw if isinstance(c, dict)]
                    after_rx = _node_rx_bytes_snapshot(after_conns, active_tag)
                    active_rx_growing = _node_has_growing_rx(initial_rx, after_rx)
                except Exception:  # noqa: BLE001
                    pass
            ok2, rtt2, err2 = await self._measure_clash_node_delay(clash_client, active_tag, timeout)
            if ok2:
                probe["alive"] = True
                probe["ping_ms"] = rtt2
                probe["probe_result"] = err2
                probe["protocol_ok"] = True
                _commit_probe_result(probe, live_peers_exist=True, transient=False)
                return True
            if not force and active_has_live_traffic and active_rx_growing:
                # Record soft failure while keeping active live session on first failure (switches on >=2)
                _commit_probe_result(probe, live_peers_exist=True, transient=False)
                if int(probe.get("consecutive_fails") or 0) < 2:
                    return True
            # Defer DB commit until _probe_eligible_pool checks top-3 peers and real internet uplink
            return False

        if effective_mode == "priority":
            def _prio_meta(n: dict[str, Any]) -> tuple[str, int, bool]:
                t = str(n.get("tag") or "").strip()
                try:
                    pr = int(n.get("priority") if n.get("priority") is not None else 100)
                except (TypeError, ValueError):
                    pr = 100
                explicit = bool((priority_node and t == priority_node) or pr < 100)
                return t, pr, explicit

            def _prio_sort_key(item: tuple[int, dict[str, Any]]) -> tuple[int, int, int]:
                idx, n = item
                t, pr, _ = _prio_meta(n)
                return (0 if (priority_node and t == priority_node) else 1, pr, idx)

            eligible_prio = [
                n
                for n in real_nodes
                if (self._node_region(n) != "ru" and not taint_fn(health_map.get(str(n.get("tag") or "").strip())))
                or _prio_meta(n)[2]
            ]
            has_non_ru_prio = any(
                self._node_region(n) != "ru" and not taint_fn(health_map.get(str(n.get("tag") or "").strip()))
                for n in real_nodes
            )
            ordered = [n for _idx, n in sorted(enumerate(eligible_prio), key=_prio_sort_key)]
            ordered_tags = [str(n.get("tag") or "").strip() for n in ordered]
            node_by_tag = {str(n.get("tag") or "").strip(): n for n in ordered if str(n.get("tag") or "").strip()}

            active_is_ru_tainted = bool(active_leaf and _is_ru_or_tainted(active_leaf, health_map))
            active_alive = False
            if active_leaf and active_leaf in node_by_tag and active_leaf in proxies:
                if active_is_ru_tainted and has_non_ru_prio:
                    # Never trap traffic (e.g. Gemini) on an RU-egress priority node if foreign nodes exist.
                    active_alive = False
                else:
                    active_alive = await _check_active_node_alive(node_by_tag[active_leaf], active_leaf)

            if active_alive and active_leaf in node_by_tag and geo_probe_fn is not None and has_non_ru_prio:
                try:
                    live_geo = await geo_probe_fn(node_by_tag[active_leaf])
                    clean_geo = str(live_geo or "").strip().upper()
                    if clean_geo:
                        h_cur = dict(health_map.get(active_leaf) or {})
                        h_cur["node_tag"] = active_leaf
                        h_cur["subscription_id"] = str(node_by_tag[active_leaf].get("subscription_id") or "default")
                        h_cur["effective_geo"] = clean_geo
                        h_cur["egress_country"] = clean_geo
                        h_cur["geo_ru_tainted"] = clean_geo == "RU"
                        h_cur["geo_checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                        storage.upsert_vpn_node_health(h_cur)
                        health_map[active_leaf] = h_cur
                        if clean_geo == "RU":
                            active_is_ru_tainted = True
                            active_alive = False
                except Exception:  # noqa: BLE001
                    pass

            if active_alive and ordered_tags and active_leaf == ordered_tags[0]:
                if sel_now != active_leaf:
                    await clash_client.select_outbound(selector_tag, active_leaf)
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                return {
                    "ok": True,
                    "action": "keep_priority",
                    "selector": active_leaf,
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }

            if active_alive and active_leaf in ordered_tags:
                active_rank = ordered_tags.index(active_leaf)
                higher_candidates = [
                    n
                    for n in ordered[:active_rank]
                    if str(n.get("tag") or "").strip() in proxies
                    and (force or not _is_quarantined_tag(str(n.get("tag") or "").strip()))
                    and not (has_non_ru_prio and _is_ru_or_tainted(str(n.get("tag") or "").strip(), health_map))
                ]
                top_alive: dict[str, Any] | None = None
                if higher_candidates:
                    await asyncio.gather(*(_probe_via_clash(n) for n in higher_candidates))
                    top_alive = next(
                        (
                            n
                            for n in ordered[:active_rank]
                            if probed_results.get(str(n.get("tag") or "").strip(), {}).get("alive")
                            and not (has_non_ru_prio and _is_ru_or_tainted(str(n.get("tag") or "").strip(), health_map))
                        ),
                        None,
                    )
                top_tag = str(top_alive.get("tag") or "").strip() if top_alive is not None else None
                if not force and active_has_live_traffic:
                    with self._lock:
                        self._active_node_tags[selector_tag] = active_leaf
                        self._pending_optimal_node = top_tag
                        self._pending_from_active_session = bool(top_tag)
                        pending_snap = self._pending_optimal_node
                    return {
                        "ok": True,
                        "action": "keep_active_session",
                        "selector": sel_now,
                        "selected": active_leaf,
                        "previous": active_leaf,
                        "pending_node": pending_snap,
                        "probed": list(probed_results.values()),
                    }
                if top_tag:
                    with self._lock:
                        last_sw = float(self._last_switch_ts_by_selector.get(selector_tag, 0.0))
                        cooldown_ok = (
                            force
                            or (self._pending_from_active_session and self._pending_optimal_node == top_tag)
                            or last_sw <= 0
                            or (time.monotonic() - last_sw) >= failback_cooldown_sec
                            or sel_now in ("vpn-auto", "direct")
                        )
                        pending_snap = self._pending_optimal_node
                    if cooldown_ok:
                        switched = await clash_client.select_outbound(selector_tag, top_tag)
                        if not switched:
                            return {
                                "ok": False,
                                "action": "switch_failed",
                                "selector": sel_now,
                                "selected": active_leaf,
                                "previous": active_leaf or sel_now,
                                "switched_live": False,
                                "closed_connections": 0,
                                "pending_node": pending_snap,
                                "probed": list(probed_results.values()),
                            }
                        with self._lock:
                            self._active_node_tags[selector_tag] = top_tag
                            self._pending_optimal_node = None
                            self._pending_from_active_session = False
                            self._last_switch_ts_by_selector[selector_tag] = time.monotonic()
                        return {
                            "ok": True,
                            "action": "failback_priority",
                            "selector": top_tag,
                            "selected": top_tag,
                            "previous": active_leaf or sel_now,
                            "switched_live": switched,
                            "closed_connections": 0,
                            "pending_node": None,
                            "probed": list(probed_results.values()),
                        }
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = top_tag
                    self._pending_from_active_session = False
                    pending_snap = self._pending_optimal_node
                return {
                    "ok": True,
                    "action": "keep_fallback",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": pending_snap,
                    "probed": list(probed_results.values()),
                }

            channel_outage = await _probe_eligible_pool()
            if channel_outage:
                return {
                    "ok": False,
                    "action": "transient_timeout",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf or sel_now,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }
            if _failover_cooldown_active():
                return {
                    "ok": True,
                    "action": "failover_cooldown",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf or sel_now,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }
            fresh_health = storage.get_vpn_node_health_map()
            alive_nodes = [
                p["node"]
                for p in probed_results.values()
                if p.get("alive") and not _is_ru_or_tainted(str(p.get("tag") or "").strip(), fresh_health)
            ]
            ranked = self.rank_candidates(
                alive_nodes,
                fresh_health,
                mode="priority",
                preferred_tag=priority_node,
                probed_map=probed_results,
            )
            if ranked:
                winner_tag = str(ranked[0].get("tag") or "").strip()
                switched = await clash_client.select_outbound(selector_tag, winner_tag)
                if not switched:
                    with self._lock:
                        pending_snap = self._pending_optimal_node
                    return {
                        "ok": False,
                        "action": "switch_failed",
                        "selector": sel_now,
                        "selected": active_leaf,
                        "previous": active_leaf or sel_now,
                        "switched_live": False,
                        "closed_connections": 0,
                        "pending_node": pending_snap,
                        "probed": list(probed_results.values()),
                    }
                closed = 0
                if (
                    (force or active_is_ru_tainted or not active_rx_growing)
                    and active_leaf
                    and active_leaf != winner_tag
                    and active_leaf not in ("vpn-auto", "direct")
                ):
                    closed = await clash_client.close_connections_by_node(active_leaf)
                now_mono = time.monotonic()
                with self._lock:
                    self._active_node_tags[selector_tag] = winner_tag
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                    self._last_switch_ts_by_selector[selector_tag] = now_mono
                    self._last_failover_ts_by_selector[selector_tag] = now_mono
                _log.warning("A5 VPN failover (priority): %s -> %s (closed=%d)", active_leaf or sel_now, winner_tag, closed)
                return {
                    "ok": True,
                    "action": "failover_priority",
                    "selector": winner_tag,
                    "selected": winner_tag,
                    "previous": active_leaf or sel_now,
                    "switched_live": switched,
                    "closed_connections": closed,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }

            if sel_now != "vpn-auto" and "vpn-auto" in proxies:
                await clash_client.select_outbound(selector_tag, "vpn-auto")
            with self._lock:
                self._pending_optimal_node = None
                self._pending_from_active_session = False
            return {
                "ok": False,
                "action": "all_unavailable",
                "selector": "vpn-auto" if "vpn-auto" in proxies else sel_now,
                "selected": None,
                "previous": active_leaf or sel_now,
                "pending_node": None,
                "probed": list(probed_results.values()),
            }

        # Auto mode
        node_by_tag = node_by_tag_all
        auto_info = proxies.get("vpn-auto") if isinstance(proxies.get("vpn-auto"), dict) else None
        auto_leaf = str(auto_info["now"]).strip() if (auto_info and auto_info.get("now")) else None

        def _is_auto_ru_excluded(node_tag: str) -> bool:
            return _is_ru_or_tainted(node_tag, health_map)

        sticky_ip = bool(policy.get("sticky_ip", True))
        active_is_ru = bool(active_leaf and _is_auto_ru_excluded(active_leaf))
        active_alive = False
        if active_leaf and active_leaf in node_by_tag and active_leaf in proxies and not active_is_ru:
            active_alive = await _check_active_node_alive(node_by_tag[active_leaf], active_leaf)
            if sticky_ip and active_alive:
                if sel_now == "vpn-auto":
                    await clash_client.select_outbound(selector_tag, active_leaf)
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                return {
                    "ok": True,
                    "action": "keep_sticky",
                    "selector": active_leaf,
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }
            if sel_now == "vpn-auto" and active_alive:
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                return {
                    "ok": True,
                    "action": "keep_auto",
                    "selector": "vpn-auto",
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }

        if not sticky_ip and sel_now != "vpn-auto":
            auto_alive = False
            if (
                auto_leaf
                and auto_leaf in node_by_tag
                and auto_leaf in proxies
                and not _is_auto_ru_excluded(auto_leaf)
            ):
                auto_probe = await _probe_via_clash(node_by_tag[auto_leaf])
                auto_alive = bool(auto_probe.get("alive"))
            if active_alive and not force and active_has_live_traffic:
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = "vpn-auto" if auto_alive else None
                    self._pending_from_active_session = bool(auto_alive)
                    pending_snap = self._pending_optimal_node
                return {
                    "ok": True,
                    "action": "keep_active_session",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": pending_snap,
                    "probed": list(probed_results.values()),
                }
            with self._lock:
                last_sw = float(self._last_switch_ts_by_selector.get(selector_tag, 0.0))
                cooldown_ok = (
                    not active_alive
                    or force
                    or (self._pending_from_active_session and self._pending_optimal_node == "vpn-auto")
                    or last_sw <= 0
                    or (time.monotonic() - last_sw) >= failback_cooldown_sec
                )
                pending_snap = self._pending_optimal_node
            if auto_alive and cooldown_ok and (active_alive or not _failover_cooldown_active()):
                switched = await clash_client.select_outbound(selector_tag, "vpn-auto")
                if not switched:
                    return {
                        "ok": False,
                        "action": "switch_failed",
                        "selector": sel_now,
                        "selected": active_leaf,
                        "previous": active_leaf or sel_now,
                        "switched_live": False,
                        "closed_connections": 0,
                        "pending_node": pending_snap,
                        "probed": list(probed_results.values()),
                    }
                closed = 0
                if (
                    (force or active_is_ru or not active_rx_growing)
                    and not active_alive
                    and active_leaf
                    and active_leaf != auto_leaf
                    and active_leaf not in ("vpn-auto", "direct")
                ):
                    closed = await clash_client.close_connections_by_node(active_leaf)
                now_mono = time.monotonic()
                with self._lock:
                    self._active_node_tags[selector_tag] = auto_leaf
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                    self._last_switch_ts_by_selector[selector_tag] = now_mono
                    if not active_alive:
                        self._last_failover_ts_by_selector[selector_tag] = now_mono
                if not active_alive:
                    _log.warning("A5 VPN failover (%s): %s -> vpn-auto (%s) (closed=%d)", sel_now, active_leaf or sel_now, auto_leaf, closed)
                return {
                    "ok": True,
                    "action": "return_to_auto",
                    "selector": "vpn-auto",
                    "selected": auto_leaf,
                    "previous": active_leaf or sel_now,
                    "switched_live": switched,
                    "closed_connections": closed,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }
            if active_alive:
                with self._lock:
                    self._active_node_tags[selector_tag] = active_leaf
                    self._pending_optimal_node = "vpn-auto" if auto_alive else None
                    self._pending_from_active_session = False
                    pending_snap = self._pending_optimal_node
                return {
                    "ok": True,
                    "action": "keep_failover",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf,
                    "pending_node": pending_snap,
                    "probed": list(probed_results.values()),
                }

        if not active_is_ru and _failover_cooldown_active():
            return {
                "ok": True,
                "action": "failover_cooldown",
                "selector": sel_now,
                "selected": active_leaf,
                "previous": active_leaf or sel_now,
                "pending_node": None,
                "probed": list(probed_results.values()),
            }

        # Fast path: use cached healthy non-RU/non-tainted neighbors from vpn_node_health
        # without blocking on GET /group/vpn-auto/delay across all servers.
        cached_neighbors: list[dict[str, Any]] = []
        for n in real_nodes:
            n_tag = str(n.get("tag") or "").strip()
            if not n_tag or n_tag == active_leaf or n_tag not in proxies:
                continue
            if _is_ru_or_tainted(n_tag, health_map):
                continue
            h_rec = health_map.get(n_tag) or {}
            if str(h_rec.get("cb_state") or "closed") == "open" and not self._is_quarantine_expired(
                str(h_rec.get("quarantined_until") or "")
            ):
                continue
            if not bool(h_rec.get("protocol_ok", True)):
                continue
            if int(h_rec.get("consecutive_fails") or 0) != 0:
                continue
            if h_rec.get("ewma_rtt_ms") is None:
                continue
            cached_neighbors.append(n)
        if cached_neighbors:
            ctrl_fn = control_host_check_fn or self._check_direct_control_host
            if not await ctrl_fn(timeout=min(timeout, 1.5)):
                with self._lock:
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                return {
                    "ok": False,
                    "action": "transient_timeout",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf or sel_now,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }
            ranked_cached = self.rank_candidates(cached_neighbors, health_map, mode="auto")
            if ranked_cached:
                if active_leaf and active_leaf in probed_results:
                    _commit_probe_result(probed_results[active_leaf], live_peers_exist=True, transient=False)
                winner_tag = str(ranked_cached[0].get("tag") or "").strip()
                switched = await clash_client.select_outbound(selector_tag, winner_tag)
                if switched:
                    closed = 0
                    if (
                        (force or active_is_ru or not active_rx_growing)
                        and active_leaf
                        and active_leaf != winner_tag
                        and active_leaf not in ("vpn-auto", "direct")
                    ):
                        closed = await clash_client.close_connections_by_node(active_leaf)
                    now_mono = time.monotonic()
                    with self._lock:
                        self._active_node_tags[selector_tag] = winner_tag
                        self._pending_optimal_node = None
                        self._pending_from_active_session = False
                        self._last_switch_ts_by_selector[selector_tag] = now_mono
                        self._last_failover_ts_by_selector[selector_tag] = now_mono
                    _log.warning(
                        "A5 VPN fast failover (cached): %s -> %s (closed=%d)",
                        active_leaf or sel_now,
                        winner_tag,
                        closed,
                    )
                    return {
                        "ok": True,
                        "action": "failover",
                        "selector": winner_tag,
                        "selected": winner_tag,
                        "previous": active_leaf or sel_now,
                        "switched_live": True,
                        "closed_connections": closed,
                        "pending_node": None,
                        "probed": list(probed_results.values()),
                    }

        channel_outage = await _probe_eligible_pool()
        if channel_outage:
            with self._lock:
                self._pending_optimal_node = None
                self._pending_from_active_session = False
            return {
                "ok": False,
                "action": "transient_timeout",
                "selector": sel_now,
                "selected": active_leaf,
                "previous": active_leaf or sel_now,
                "pending_node": None,
                "probed": list(probed_results.values()),
            }
        fresh_health = storage.get_vpn_node_health_map()
        if sel_now == "vpn-auto" and callable(getattr(clash_client, "test_group_delay", None)):
            await clash_client.test_group_delay(
                "vpn-auto",
                url="https://www.gstatic.com/generate_204",
                timeout_ms=int(max(timeout, 3.0) * 1000),
            )
            proxies_after = await clash_client.get_proxies()
            _, new_auto_leaf, _ = ClashApiClient.resolve_active_proxy(proxies_after, selector_tag)
            if (
                new_auto_leaf
                and new_auto_leaf != active_leaf
                and new_auto_leaf in node_by_tag
                and not _is_ru_or_tainted(new_auto_leaf, fresh_health)
            ):
                closed = 0
                if (
                    (force or active_is_ru or not active_rx_growing)
                    and active_leaf
                    and active_leaf not in ("vpn-auto", "direct")
                ):
                    closed = await clash_client.close_connections_by_node(active_leaf)
                now_mono = time.monotonic()
                with self._lock:
                    self._active_node_tags[selector_tag] = new_auto_leaf
                    self._pending_optimal_node = None
                    self._pending_from_active_session = False
                    self._last_switch_ts_by_selector[selector_tag] = now_mono
                    self._last_failover_ts_by_selector[selector_tag] = now_mono
                _log.warning("A5 VPN failover (vpn-auto retest): %s -> %s (closed=%d)", active_leaf, new_auto_leaf, closed)
                return {
                    "ok": True,
                    "action": "failover",
                    "selector": "vpn-auto",
                    "selected": new_auto_leaf,
                    "previous": active_leaf or sel_now,
                    "switched_live": True,
                    "closed_connections": closed,
                    "pending_node": None,
                    "probed": list(probed_results.values()),
                }

        alive_nodes = [
            p["node"]
            for p in probed_results.values()
            if p.get("alive") and not _is_ru_or_tainted(str(p.get("tag") or "").strip(), fresh_health)
        ]
        ranked = self.rank_candidates(
            alive_nodes,
            fresh_health,
            mode="auto",
            probed_map=probed_results,
        )
        if ranked:
            winner_tag = str(ranked[0].get("tag") or "").strip()
            switched = await clash_client.select_outbound(selector_tag, winner_tag)
            if not switched:
                with self._lock:
                    pending_snap = self._pending_optimal_node
                return {
                    "ok": False,
                    "action": "switch_failed",
                    "selector": sel_now,
                    "selected": active_leaf,
                    "previous": active_leaf or sel_now,
                    "switched_live": False,
                    "closed_connections": 0,
                    "pending_node": pending_snap,
                    "probed": list(probed_results.values()),
                }
            closed = 0
            if (
                (force or active_is_ru or not active_rx_growing)
                and active_leaf
                and active_leaf != winner_tag
                and active_leaf not in ("vpn-auto", "direct")
            ):
                closed = await clash_client.close_connections_by_node(active_leaf)
            now_mono = time.monotonic()
            with self._lock:
                self._active_node_tags[selector_tag] = winner_tag
                self._pending_optimal_node = None
                self._pending_from_active_session = False
                self._last_switch_ts_by_selector[selector_tag] = now_mono
                self._last_failover_ts_by_selector[selector_tag] = now_mono
            _log.warning("A5 VPN failover (%s): %s -> %s (closed=%d)", sel_now, active_leaf or sel_now, winner_tag, closed)
            return {
                "ok": True,
                "action": "failover",
                "selector": winner_tag,
                "selected": winner_tag,
                "previous": active_leaf or sel_now,
                "switched_live": switched,
                "closed_connections": closed,
                "pending_node": None,
                "probed": list(probed_results.values()),
            }

        with self._lock:
            self._pending_optimal_node = None
            self._pending_from_active_session = False
        return {
            "ok": False,
            "action": "all_unavailable",
            "selector": sel_now,
            "selected": None,
            "previous": active_leaf or sel_now,
            "pending_node": None,
            "probed": list(probed_results.values()),
        }

    async def check_tg_proxy(
        self,
        host: str = "127.0.0.1",
        port: int = 10808,
        timeout: float = 0.8,
    ) -> dict[str, Any]:
        """Verify local tg-ws-proxy TCP listener reachability."""
        res = await probe_tcp(host, port=port, timeout=timeout)
        return {
            "host": host,
            "port": port,
            "alive": res.result == "ok",
            "rtt_ms": round(res.rtt_ms, 1) if res.rtt_ms is not None else None,
        }

    async def check_health(
        self,
        nodes: list[dict[str, Any]],
        timeout: float = 4.5,
        tg_port: int = 10808,
        clash_client: ClashApiClient | None = None,
        storage: Storage | None = None,
        *,
        vpn_probe_proxy_url: str | None = None,
        geo_probe_fn: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
        force_geo: bool = False,
        e2e_top_n: int = 64,
        phase1_concurrency: int = 8,
        tcp_probe_fn: Callable[[dict[str, Any]], Awaitable[tuple[bool, float | None, str]]] | None = None,
        e2e_probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]] | None = None,
        trace_probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
        xray_bridge_ports: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Probe all VPN pool nodes and tg-ws-proxy concurrently to pick fastest healthy node."""
        probed_nodes, tg_info = await asyncio.gather(
            self.probe_vpn_nodes(
                nodes,
                timeout=timeout,
                clash_client=clash_client,
                storage=storage,
                vpn_probe_proxy_url=vpn_probe_proxy_url,
                geo_probe_fn=geo_probe_fn,
                force_geo=force_geo,
                e2e_top_n=e2e_top_n,
                phase1_concurrency=phase1_concurrency,
                tcp_probe_fn=tcp_probe_fn,
                e2e_probe_fn=e2e_probe_fn,
                trace_probe_fn=trace_probe_fn,
                xray_bridge_ports=xray_bridge_ports,
            ),
            self.check_tg_proxy(port=tg_port, timeout=min(timeout, 0.8)),
        )
        alive_nodes = [n for n in probed_nodes if n.get("alive") and n.get("cb_state") != "open"]
        if not alive_nodes:
            alive_nodes = [n for n in probed_nodes if n.get("alive")]
        best = alive_nodes[0] if alive_nodes else None
        if not probed_nodes:
            status = "empty"
        elif alive_nodes:
            status = "ok"
        else:
            status = "degraded"
        return {
            "layer": "vpn",
            "status": status,
            "total_count": len(probed_nodes),
            "alive_count": len(alive_nodes),
            "best_node": best.get("tag") if best else None,
            "best_ping_ms": best.get("ping_ms") if best else None,
            "nodes": probed_nodes,
            "tg_proxy_alive": bool(tg_info.get("alive")),
        }

    def inspect_status(
        self,
        decisions: list[Decision],
        nodes: list[dict[str, Any]],
        processes: dict[str, Any] | None = None,
        clash_client: ClashApiClient | None = None,
        storage: Storage | None = None,
    ) -> dict[str, Any]:
        """Summarize Layer 4 sing-box/VPN and tg-ws-proxy state synchronously."""
        vpn_domains = sorted({d.domain for d in decisions if d.layer == "vpn"})
        sb_running = bool(((processes or {}).get("sing-box") or {}).get("running"))
        tg_running = bool(((processes or {}).get("tg-ws-proxy") or {}).get("running"))
        real_nodes = [n for n in nodes if not is_placeholder_node(n)]
        placeholder_count = len(nodes) - len(real_nodes)
        if not nodes:
            self._active_node_tag = None
        policy = storage.get_vpn_selection_policy() if storage is not None else {"mode": "auto", "priority_node": "", "ai_node": ""}
        health_map = storage.get_vpn_node_health_map() if storage is not None else {}
        ai_pref = str(policy.get("ai_node") or "").strip()
        selector_now: str | None = None
        best_ping_ms: float | None = None
        best_node = (
            self._active_node_tag
            or (str(real_nodes[0].get("tag")) if real_nodes else (str(nodes[0].get("tag")) if nodes else None))
        )
        ai_selector_now: str | None = None
        ai_node: str | None = ai_pref or None
        ai_ping_ms: float | None = None
        if sb_running and clash_client is not None:
            proxies = clash_client.get_proxies_sync()
            sel_now, leaf_now, hist_delay = ClashApiClient.resolve_active_proxy(proxies, "vpn-select")
            if sel_now:
                selector_now = sel_now
                ai_selector_now = sel_now
            if leaf_now:
                best_node = leaf_now
                ai_node = leaf_now
                self._active_node_tag = leaf_now
            if hist_delay is not None:
                best_ping_ms = hist_delay
                ai_ping_ms = hist_delay
        if not ai_node:
            ai_node, _ = select_best_ai_node(nodes, health_map, preferred_ai_node=ai_pref or None, fallback_tag=best_node)
        return {
            "layer": "vpn",
            "status": "running" if sb_running else ("ready" if nodes else "empty"),
            "running": sb_running,
            "tg_proxy_running": tg_running,
            "total_count": len(nodes),
            "real_count": len(real_nodes),
            "placeholder_count": placeholder_count,
            "alive_count": None,
            "best_node": best_node,
            "best_ping_ms": best_ping_ms,
            "selector_now": selector_now,
            "ai_node": ai_node,
            "ai_selector_now": ai_selector_now,
            "ai_ping_ms": ai_ping_ms,
            "ai_mode": "manual" if ai_pref else "auto",
            "selection_mode": policy["mode"],
            "priority_node": policy["priority_node"],
            "vpn_domains_count": len(vpn_domains),
        }


def format_clash_chain_and_rule(clash_conn: dict[str, Any]) -> tuple[str, str, str]:
    """Format `(route_display, rule_display, net_ip_display)` from a Clash API `/connections` object."""
    raw_chains = clash_conn.get("chains") or []
    chains = [str(ch).strip() for ch in raw_chains if str(ch).strip()]
    if len(chains) >= 2:
        route_display = f"{chains[0]} ({chains[-1]})"
    elif len(chains) == 1:
        route_display = chains[0]
    else:
        route_display = "direct"

    raw_rule = str(clash_conn.get("rule") or "").strip()
    raw_payload = str(clash_conn.get("rulePayload") or "").strip()
    if raw_rule and raw_payload and raw_payload not in raw_rule:
        rule_display = f"{raw_rule}={raw_payload}"
    else:
        rule_display = raw_rule or raw_payload or "—"
    if "process_name=[" in rule_display:
        rule_display = re.sub(
            r"process_name=\[([^\]]+)\]",
            lambda m: f"process_name=[{len(m.group(1).split())} procs]",
            rule_display,
        )

    meta = clash_conn.get("metadata") or {}
    network = str(meta.get("network") or "tcp").strip().upper()
    dest_ip = str(meta.get("destinationIP") or "").strip()
    dest_port = str(meta.get("destinationPort") or "").strip()
    if dest_ip and dest_port:
        net_ip_display = f"{network} {dest_ip}:{dest_port}"
    elif dest_ip:
        net_ip_display = f"{network} {dest_ip}"
    else:
        net_ip_display = network or "—"
    return route_display, rule_display, net_ip_display


class VpnToDpiOffloadManager:
    """Declarative traffic-thresholded VPN->DPI atomic offload with passive canary and rollback."""

    @staticmethod
    def is_enabled(storage: Storage) -> bool:
        """Check `routing_offload_enabled` (soft-migrating legacy `routing_offload_mode`)."""
        raw_bool = storage.get_setting("routing_offload_enabled", "").strip().lower()
        if raw_bool:
            return raw_bool not in ("0", "false", "no", "off")
        raw_mode = storage.get_setting("routing_offload_mode", "auto").strip().lower()
        return raw_mode != "off"

    def __init__(
        self,
        *,
        traffic_threshold_bytes: int = 12 * 1024 * 1024,
        traffic_window_sec: float = 60.0,
        canary_window_sec: float = 28.0,
        canary_confirm_bytes: int = 256 * 1024,
        canary_short_fail_max_bytes: int = 40 * 1024,
        canary_max_short_fails: int = 3,
        rollback_cooldown_sec: float = 3600.0,
        stage_reload_delay_sec: float = 1.15,
        stream_host_cache_ttl_sec: float = 1800.0,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.traffic_threshold_bytes = int(traffic_threshold_bytes)
        self.traffic_window_sec = float(traffic_window_sec)
        self.canary_window_sec = float(canary_window_sec)
        self.canary_confirm_bytes = int(canary_confirm_bytes)
        self.canary_short_fail_max_bytes = int(canary_short_fail_max_bytes)
        self.canary_max_short_fails = int(canary_max_short_fails)
        self.rollback_cooldown_sec = float(rollback_cooldown_sec)
        self.stage_reload_delay_sec = float(stage_reload_delay_sec)
        self.stream_host_cache_ttl_sec = float(stream_host_cache_ttl_sec)
        self._clock_fn: Callable[[], float] = clock_fn or time.monotonic
        self._lock = threading.RLock()
        self._stage_locks: dict[int, asyncio.Lock] = {}
        self._conn_bytes: dict[str, int] = {}
        self._traffic_events: dict[str, deque[tuple[float, int]]] = {}
        self._targets_by_key: dict[str, OffloadTarget] = {}
        self._recent_hosts: dict[str, deque[str]] = {}
        self._cooldown_until: dict[str, float] = {}
        self._active_canaries: dict[str, dict[str, Any]] = {}
        self._confirmed_keys: set[str] = set()
        self._local_stream_host_cache: dict[str, tuple[str, float]] = {}
        self._pin_skip_log_at: dict[str, float] = {}
        self._last_net_key: str | None = None

    def _get_stage_lock(self) -> asyncio.Lock:
        loop_id = id(asyncio.get_running_loop())
        with self._lock:
            lock = self._stage_locks.get(loop_id)
            if lock is None:
                if len(self._stage_locks) > 16:
                    self._stage_locks.clear()
                lock = asyncio.Lock()
                self._stage_locks[loop_id] = lock
            return lock

    def reset_network_state(self, net_key: str | None = None) -> None:
        """Invalidate cached local stream hosts whenever the active network key changes."""
        with self._lock:
            if net_key is None or (self._last_net_key is not None and net_key != self._last_net_key):
                self._local_stream_host_cache.clear()
            if net_key is not None:
                self._last_net_key = net_key

    def get_cached_local_stream_host(self, key: str, *, now: float | None = None) -> str | None:
        t = float(self._clock_fn() if now is None else now)
        with self._lock:
            entry = self._local_stream_host_cache.get(key)
            if not entry:
                return None
            host, expires_at = entry
            if t >= expires_at:
                self._local_stream_host_cache.pop(key, None)
                return None
            return host

    def set_cached_local_stream_host(self, key: str, host: str, *, now: float | None = None) -> None:
        clean = str(host or "").strip().lower().strip(".")
        if not clean:
            return
        t = float(self._clock_fn() if now is None else now)
        with self._lock:
            self._local_stream_host_cache[key] = (clean, t + self.stream_host_cache_ttl_sec)

    def is_on_cooldown(self, key: str, now: float | None = None) -> bool:
        t = float(self._clock_fn() if now is None else now)
        with self._lock:
            return t < float(self._cooldown_until.get(key, 0.0))

    def get_recent_hosts(self, key: str) -> list[str]:
        with self._lock:
            return list(self._recent_hosts.get(key) or ())

    def record_vpn_connections(
        self,
        clash_connections: Sequence[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> list[OffloadTarget]:
        """Accumulate VPN traffic per OffloadTarget key and return targets exceeding threshold."""
        t = float(self._clock_fn() if now is None else now)
        cutoff = t - self.traffic_window_sec
        seen_ids: set[str] = set()
        ready: list[OffloadTarget] = []
        with self._lock:
            for conn in clash_connections:
                if not isinstance(conn, dict):
                    continue
                cid = str(conn.get("id") or "")
                chains_low = [str(ch).strip().lower() for ch in (conn.get("chains") or ())]
                if "direct" in chains_low or "vpn-ai" in chains_low:
                    continue
                if not any(tag in chains_low for tag in ("vpn-select", "vpn-auto")):
                    continue
                meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().strip(".")
                if not host:
                    continue
                target = resolve_offload_target(host)
                if target.policy == "never" or not target.domains:
                    continue
                if t < float(self._cooldown_until.get(target.key, 0.0)):
                    continue
                if target.key in self._active_canaries or target.key in self._confirmed_keys:
                    continue

                total_b = int(conn.get("download") or 0) + int(conn.get("upload") or 0)
                if cid:
                    seen_ids.add(cid)
                    prev_b = self._conn_bytes.get(cid, 0)
                    delta_b = max(0, total_b - prev_b)
                    self._conn_bytes[cid] = max(prev_b, total_b)
                else:
                    delta_b = max(0, total_b)

                self._targets_by_key[target.key] = target
                rh = self._recent_hosts.setdefault(target.key, deque(maxlen=16))
                if host in rh:
                    rh.remove(host)
                rh.appendleft(host)

                dq = self._traffic_events.setdefault(target.key, deque())
                if delta_b > 0:
                    dq.append((t, delta_b))

            for old_cid in list(self._conn_bytes.keys()):
                if old_cid not in seen_ids:
                    self._conn_bytes.pop(old_cid, None)

            for key, dq in list(self._traffic_events.items()):
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                if not dq:
                    continue
                if t < float(self._cooldown_until.get(key, 0.0)):
                    continue
                if key in self._active_canaries or key in self._confirmed_keys:
                    continue
                window_bytes = sum(b for _, b in dq)
                tgt = self._targets_by_key.get(key)
                if tgt is None:
                    continue
                if tgt.offload_threshold_mb is not None and float(tgt.offload_threshold_mb) > 0:
                    eff_threshold_bytes = int(round(float(tgt.offload_threshold_mb) * 1024 * 1024))
                else:
                    eff_threshold_bytes = self.traffic_threshold_bytes
                if window_bytes >= eff_threshold_bytes:
                    logger.info(
                        "VPN->DPI offload threshold hit: key=%s mb=%.2f threshold_mb=%.2f",
                        key,
                        window_bytes / (1024 * 1024),
                        eff_threshold_bytes / (1024 * 1024),
                    )
                    ready.append(tgt)
        return ready

    def collect_candidate_strategies(
        self,
        target: OffloadTarget,
        strategy_id: str | None,
        backend: Any,
        storage: Storage,
        net_key: str,
        *,
        max_candidates: int = 8,
    ) -> list[str]:
        """Collect up to `max_candidates` deduplicated DPI strategy IDs (excluding pass/1)."""
        excluded = {"", "pass", "none", "1", "vpn-select", "vpn-auto"}
        target_doms_set = {str(d or "").strip().lower() for d in target.domains if str(d or "").strip()}
        strategies_map: dict[str, Strategy] = {}
        try:
            strategies_map = {s.id: s for s in (storage.get_strategies() or ())}
        except Exception:  # noqa: BLE001
            strategies_map = {}

        palette_idx_raw = getattr(backend, "_dpi_palette_index", None)
        palette_idx: dict[str, int] = dict(palette_idx_raw) if isinstance(palette_idx_raw, dict) else {}
        min_slot = 1 if min((int(v or 0) for v in palette_idx.values() if int(v or 0) > 0), default=2) == 1 else 2
        canonical_palette: dict[str, int] = {}
        if strategies_map:
            try:
                _, canonical_palette = build_dpi_palette(strategies_map, start_index=min_slot)
            except Exception:  # noqa: BLE001
                canonical_palette = {}

        slot_to_sid: dict[int, str] = {}
        for sid, slot in canonical_palette.items():
            s_int = int(slot or 0)
            if s_int >= min_slot:
                slot_to_sid[s_int] = str(sid)
        for sid, slot in palette_idx.items():
            s_int = int(slot or 0)
            if s_int >= min_slot:
                slot_to_sid[s_int] = str(sid)

        out: list[str] = []
        seen: set[str] = set()

        def _add(cand: str | None, *, allow_unknown: bool = False) -> None:
            sid = str(cand or "").strip()
            if not sid or sid.lower() in excluded or sid in seen:
                return
            if strategies_map and not allow_unknown and sid not in strategies_map:
                return
            seen.add(sid)
            out.append(sid)

        strategy_family = str(getattr(target, "strategy_family", None) or "general").strip().lower()

        # 1) Actively used DPI strategies right now in dpi_routes.tsv (cluster domains first, then global freq).
        cfg_dir_raw = getattr(backend, "configs_dir", None)
        if cfg_dir_raw:
            tsv_path = Path(cfg_dir_raw) / "dpi_routes.tsv"
            if tsv_path.is_file():
                cluster_counts: Counter[int] = Counter()
                other_counts: Counter[int] = Counter()
                try:
                    for line in tsv_path.read_text(encoding="ascii", errors="ignore").splitlines():
                        parts = line.strip().split("\t")
                        if len(parts) != 2:
                            continue
                        dom = parts[0].strip().lower()
                        if not dom:
                            continue
                        try:
                            slot = int(parts[1].strip())
                        except ValueError:
                            continue
                        if slot < min_slot:
                            continue
                        if dom in target_doms_set or any(dom.endswith("." + td) for td in target_doms_set):
                            cluster_counts[slot] += 1
                        else:
                            other_counts[slot] += 1
                except OSError:
                    pass
                for slot, _cnt in cluster_counts.most_common():
                    sid = slot_to_sid.get(slot)
                    if sid:
                        _add(sid, allow_unknown=(sid in palette_idx))
                for slot, _cnt in other_counts.most_common():
                    sid = slot_to_sid.get(slot)
                    if sid:
                        _add(sid, allow_unknown=(sid in palette_idx))

        active_decs: list[Decision] = []
        try:
            active_decs = list(storage.get_decisions(net_key, active_only=True) or ())
        except Exception:  # noqa: BLE001
            active_decs = []

        # 2) Already-active DPI strategy on domains of the same cluster from decisions.
        for d in active_decs:
            if d.layer == "dpi" and d.strategy_id:
                dom = (d.domain or "").strip().lower()
                if dom in target_doms_set or any(dom.endswith("." + td) for td in target_doms_set):
                    _add(d.strategy_id)

        # 3) Explicit requested strategy & per-family calibrated TLS strategy.
        if strategy_id:
            _add(strategy_id, allow_unknown=True)
        try:
            if hasattr(storage, "get_best_tls_for_family"):
                _add(storage.get_best_tls_for_family(net_key, strategy_family))
            else:
                prof = storage.get_network_profile(net_key)
                _add(str((prof or {}).get("best_tls_strategy") or "").strip())
        except Exception:  # noqa: BLE001
            pass

        # 4) Top ranked strategies for this strategy_family + active palette diversity.
        if hasattr(backend, "select_speculative_dpi_preset"):
            try:
                _add(backend.select_speculative_dpi_preset(storage=storage, net_key=net_key))
            except Exception:  # noqa: BLE001
                pass
        if hasattr(storage, "get_top_strategies_for_network"):
            try:
                for top_sid in storage.get_top_strategies_for_network(
                    net_key, limit=8, strategy_family=strategy_family
                ) or ():
                    _add(top_sid)
            except Exception:  # noqa: BLE001
                pass

        ordered_palette_sids: list[str] = []
        for src in (palette_idx, canonical_palette):
            for sid, slot in sorted(src.items(), key=lambda kv: int(kv[1] or 0)):
                if int(slot or 0) >= min_slot and sid not in ordered_palette_sids:
                    ordered_palette_sids.append(sid)

        for sid in ordered_palette_sids:
            _add(sid, allow_unknown=(sid in palette_idx))

        from netdoctor.core.strategy_ranker import StrategyRanker

        prior_order = list(out)
        try:
            ranked = StrategyRanker(storage).rank_candidates(
                net_key,
                strategy_family,
                out,
                prior_order,
            )
        except Exception:  # noqa: BLE001
            ranked = prior_order

        limit = max(1, int(max_candidates))
        return ranked[:limit]

    @staticmethod
    def _stage_fallback_tsv(
        configs_dir: Path,
        domains: Sequence[str],
        strategy_id: str,
        storage: Storage,
        backend: Any,
    ) -> dict[str, Any] | None:
        tsv_path = configs_dir / "dpi_routes.tsv"
        prev_routes: dict[str, int] = {}
        had_tsv = tsv_path.is_file()
        if had_tsv:
            try:
                for line in tsv_path.read_text(encoding="ascii", errors="ignore").splitlines():
                    parts = line.strip().split("\t")
                    if len(parts) == 2 and parts[0].strip():
                        try:
                            prev_routes[parts[0].strip().lower()] = int(parts[1].strip())
                        except ValueError:
                            continue
            except OSError:
                pass
        palette = dict(getattr(backend, "_dpi_palette_index", None) or {})
        if strategy_id not in palette:
            try:
                strats = {s.id: s for s in (storage.get_strategies() or ())}
                if strats:
                    _, palette = build_dpi_palette(strats)
            except Exception:  # noqa: BLE001
                pass
        slot = int(palette.get(strategy_id) or 0)
        if slot <= 0:
            return None
        staged = dict(prev_routes)
        for dom in domains:
            if dom:
                staged[dom] = slot
        update_dpi_routes_atomic(configs_dir, staged)
        return {"ok": True, "prev_routes": prev_routes, "had_tsv": had_tsv, "strategy_id": strategy_id, "slot": slot}

    async def execute_atomic_offload(
        self,
        target: OffloadTarget,
        strategy_id: str | None,
        backend: Any,
        storage: Storage,
        net_key: str,
        *,
        probe_fn: Callable[..., Awaitable[dict[str, Any]]] | None = None,
        discover_fn: Callable[..., Awaitable[str | None]] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Stage candidate DPI routes in dpi_routes.tsv, run 2-phase probe, then atomically move target.domains."""
        self.reset_network_state(net_key)
        if target.policy == "never" or not target.domains:
            return {"ok": False, "stage": "policy_never", "key": target.key}
        t = float(self._clock_fn() if now is None else now)
        if self.is_on_cooldown(target.key, now=t):
            return {"ok": False, "stage": "cooldown", "key": target.key}

        # 1. Respect manual pins in vpn or direct layer.
        target_doms_set = {str(d or "").strip().lower() for d in target.domains if str(d or "").strip()}
        try:
            active_decs = list(storage.get_decisions(net_key, active_only=True) or ())
        except Exception:  # noqa: BLE001
            active_decs = []
        pinned_doms = sorted(
            {
                (d.domain or "").strip().lower()
                for d in active_decs
                if (d.domain or "").strip().lower() in target_doms_set
                and bool(getattr(d, "pinned", False))
                and str(d.layer or "").strip().lower() in ("vpn", "direct")
            }
        )
        if pinned_doms:
            should_log = False
            with self._lock:
                last_log = float(self._pin_skip_log_at.get(target.key, -1e9))
                if (t - last_log) >= 300.0:
                    self._pin_skip_log_at[target.key] = t
                    should_log = True
                self._traffic_events.pop(target.key, None)
            if should_log:
                logger.info(
                    "VPN->DPI offload skipped (manual pin): key=%s pinned=%s",
                    target.key,
                    ",".join(pinned_doms),
                )
            return {"ok": False, "stage": "pinned_skip", "key": target.key, "domains": pinned_doms}

        candidates = self.collect_candidate_strategies(target, strategy_id, backend, storage, net_key, max_candidates=8)
        if not candidates:
            with self._lock:
                self._cooldown_until[target.key] = t + self.rollback_cooldown_sec
                self._traffic_events.pop(target.key, None)
            logger.warning("VPN->DPI offload skipped (no candidate strategies): key=%s", target.key)
            return {"ok": False, "stage": "no_candidates", "key": target.key}

        recent_hosts = self.get_recent_hosts(target.key)
        stream_host, payload_host = select_two_phase_probe_hosts(target, recent_hosts)
        probe_host = select_probe_host_for_target(target, recent_hosts)
        stage_domains = list(
            dict.fromkeys(
                d
                for d in (
                    *target.domains,
                    stream_host,
                    payload_host,
                    probe_host,
                    *(getattr(target, "secondary_probe_hosts", ()) or ()),
                )
                if d and str(d).strip()
            )
        )

        # 2. Temporarily stage each candidate strategy in dpi_routes.tsv BEFORE probing.
        has_backend_stage = hasattr(backend, "stage_dpi_routes_temporary") and hasattr(backend, "restore_dpi_routes_snapshot")
        fallback_cfg_dir = Path(backend.configs_dir) if (not has_backend_stage and getattr(backend, "configs_dir", None)) else None
        initial_snapshot: dict[str, Any] | None = None
        chosen_strategy: str | None = None
        probe_res: dict[str, Any] = {}
        tried_cands: list[str] = []
        effective_cooldown = self.rollback_cooldown_sec
        committed = False

        def _restore_initial_snapshot() -> None:
            if initial_snapshot is None:
                return
            try:
                if has_backend_stage:
                    backend.restore_dpi_routes_snapshot(initial_snapshot)
                elif fallback_cfg_dir is not None:
                    tsv_p = fallback_cfg_dir / "dpi_routes.tsv"
                    ver_p = fallback_cfg_dir / "dpi_routes.ver"
                    if not initial_snapshot.get("had_tsv", True) and not initial_snapshot.get("prev_routes"):
                        tsv_p.unlink(missing_ok=True)
                        ver_p.unlink(missing_ok=True)
                    else:
                        update_dpi_routes_atomic(fallback_cfg_dir, dict(initial_snapshot.get("prev_routes") or {}))
            except Exception as exc:  # noqa: BLE001
                logger.warning("VPN->DPI restore dpi_routes failed: key=%s error=%s", target.key, exc)

        async with self._get_stage_lock():
            try:
                for cand in candidates:
                    tried_cands.append(cand)
                    staged_info: dict[str, Any] | None = None
                    if has_backend_stage:
                        try:
                            res_stage = backend.stage_dpi_routes_temporary(
                                stage_domains, cand, storage=storage, net_key=net_key
                            )
                            if isinstance(res_stage, dict) and res_stage.get("ok"):
                                staged_info = res_stage
                                if initial_snapshot is None:
                                    initial_snapshot = res_stage
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("VPN->DPI stage failed: key=%s strategy=%s error=%s", target.key, cand, exc)
                    elif fallback_cfg_dir is not None:
                        try:
                            res_stage = self._stage_fallback_tsv(fallback_cfg_dir, stage_domains, cand, storage, backend)
                            if res_stage is not None:
                                staged_info = res_stage
                                if initial_snapshot is None:
                                    initial_snapshot = res_stage
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("VPN->DPI fallback stage failed: key=%s strategy=%s error=%s", target.key, cand, exc)

                    if staged_info is not None and self.stage_reload_delay_sec > 0:
                        await asyncio.sleep(self.stage_reload_delay_sec)

                    logger.info(
                        "VPN->DPI offload probe: key=%s strategy=%s stream_host=%s payload_host=%s staged=%s",
                        target.key,
                        cand,
                        stream_host or "-",
                        payload_host or probe_host,
                        bool(staged_info),
                    )
                    if probe_fn is not None:
                        probe_res = await probe_fn(probe_host, target=target, strategy_id=cand)
                    else:
                        cached_sh = self.get_cached_local_stream_host(target.key, now=t)
                        probe_res = await probe_dpi_two_phase(
                            target,
                            recent_hosts=recent_hosts,
                            min_bytes=131072,
                            cached_stream_host=cached_sh,
                            discover_fn=discover_fn,
                        )
                        discovered_sh = probe_res.get("discovered_stream_host") if isinstance(probe_res, dict) else None
                        if discovered_sh:
                            self.set_cached_local_stream_host(target.key, str(discovered_sh), now=t)

                    if isinstance(probe_res, dict) and probe_res.get("ok"):
                        chosen_strategy = cand
                        try:
                            from netdoctor.core.strategy_ranker import StrategyRanker

                            raw_ttfb = probe_res.get("ttfb_ms")
                            if raw_ttfb is None:
                                raw_ttfb = probe_res.get("phase1_ms")
                            StrategyRanker(storage).record_outcome(
                                net_key,
                                str(getattr(target, "strategy_family", None) or "general"),
                                cand,
                                True,
                                ttfb_ms=(float(raw_ttfb) if raw_ttfb is not None else None),
                                now=t,
                            )
                        except Exception:  # noqa: BLE001
                            pass
                        break
                    stage_str = str((probe_res or {}).get("stage") or "").strip().lower() if isinstance(probe_res, dict) else "invalid"
                    err_str = str((probe_res or {}).get("error") or "").strip() if isinstance(probe_res, dict) else repr(probe_res)
                    try:
                        from netdoctor.core.strategy_ranker import StrategyRanker

                        StrategyRanker(storage).record_outcome(
                            net_key,
                            str(getattr(target, "strategy_family", None) or "general"),
                            cand,
                            False,
                            stage=stage_str,
                            error=err_str,
                            now=t,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    disc_sh_log = (probe_res or {}).get("discovered_stream_host") if isinstance(probe_res, dict) else None
                    p1_ms = (probe_res or {}).get("phase1_ms") if isinstance(probe_res, dict) else None
                    p2_ms = (probe_res or {}).get("phase2_ms") if isinstance(probe_res, dict) else None
                    logger.warning(
                        "VPN->DPI offload probe failed: key=%s strategy=%s stage=%s error=%s discovered_stream_host=%s phase1_ms=%s phase2_ms=%s",
                        target.key,
                        cand,
                        stage_str,
                        err_str,
                        disc_sh_log or "-",
                        p1_ms if p1_ms is not None else "-",
                        p2_ms if p2_ms is not None else "-",
                    )
                    has_declared_payload_host = bool(getattr(target, "payload_probe_host", None))
                    is_deterministic_non_dpi = (
                        "SSLCertVerificationError" in err_str
                        or stage_str in ("http_400", "http_403", "http_404")
                        or (
                            not has_declared_payload_host
                            and err_str == "insufficient_response"
                            and stage_str in ("http_200", "http_302")
                        )
                    )
                    if is_deterministic_non_dpi:
                        effective_cooldown = max(self.rollback_cooldown_sec, 3600.0)
                        logger.info(
                            "VPN->DPI offload early-exit (non-DPI failure): key=%s strategy=%s stage=%s error=%s cooldown_sec=%.0f",
                            target.key,
                            cand,
                            stage_str,
                            err_str,
                            effective_cooldown,
                        )
                        break

                if chosen_strategy is None:
                    with self._lock:
                        self._cooldown_until[target.key] = t + effective_cooldown
                        self._traffic_events.pop(target.key, None)
                    logger.warning(
                        "VPN->DPI offload aborted (all candidates failed): key=%s tried=%s cooldown_sec=%.0f",
                        target.key,
                        ",".join(tried_cands),
                        effective_cooldown,
                    )
                    return {
                        "ok": False,
                        "stage": "probe_failed",
                        "key": target.key,
                        "probe_host": payload_host or probe_host,
                        "tried_strategies": tried_cands,
                        "probe": probe_res,
                    }

                strategy_id = chosen_strategy
                preserve_sub = target.policy == "atomic_cluster"
                # 3. Persist DPI decisions for ALL domains in target atomically before reloading routers.
                for dom in target.domains:
                    storage.save_decision(
                        Decision(
                            network_key=net_key,
                            domain=dom,
                            probe_host=probe_host if dom == target.domains[0] else None,
                            protocol=Protocol.TLS,
                            layer="dpi",
                            strategy_id=strategy_id,
                            status="offloaded",
                            consecutive_fails=0,
                            pinned=False,
                        ),
                        preserve_subdomain=preserve_sub,
                    )
                committed = True
            finally:
                if not committed:
                    _restore_initial_snapshot()

        # 4. Write dpi_routes.tsv + dpi_routes.ver FIRST (before sing-box reload -> zero bare-packet window).
        if hasattr(backend, "apply_dpi_route_hot_reload"):
            backend.apply_dpi_route_hot_reload(
                target.domains[0],
                strategy_id,
                layer="dpi",
                storage=storage,
                net_key=net_key,
                save=False,
            )

        # 5. Single atomic sing-box ruleset/config update moving all domains to rs-direct + dns-doh.
        if hasattr(backend, "sync_rulesets_live"):
            backend.sync_rulesets_live(storage=storage)
        elif hasattr(backend, "reload_singbox_if_changed"):
            backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=False)

        # 6. Gently close old VPN sockets for this cluster so player switches off VPN-signed URLs.
        closed_vpn = 0
        clash_api = getattr(backend, "clash_api", None)
        if clash_api is not None and hasattr(clash_api, "close_vpn_connections_for_domains_sync"):
            try:
                closed_vpn = int(clash_api.close_vpn_connections_for_domains_sync(target.domains) or 0)
            except Exception:  # noqa: BLE001
                closed_vpn = 0
        try:
            from netdoctor.core.policy_engine import flush_windows_dns_cache

            flush_windows_dns_cache()
        except Exception:  # noqa: BLE001
            pass

        # 7. Start passive canary window.
        with self._lock:
            self._traffic_events.pop(target.key, None)
            self._active_canaries[target.key] = {
                "target": target,
                "strategy_id": strategy_id,
                "started_at": t,
                "conn_max_bytes": {},
                "closed_short_fails": 0,
                "closed_good_bytes": 0,
                "last_active_ids": set(),
            }

        disc_sh_ok = (probe_res or {}).get("discovered_stream_host") or (probe_res or {}).get("stream_host") if isinstance(probe_res, dict) else None
        p1_ms_ok = (probe_res or {}).get("phase1_ms") if isinstance(probe_res, dict) else None
        p2_ms_ok = (probe_res or {}).get("phase2_ms") if isinstance(probe_res, dict) else None
        logger.info(
            "VPN->DPI atomic offload active (canary): key=%s strategy=%s domains=%d closed_vpn=%d discovered_stream_host=%s phase1_ms=%s phase2_ms=%s",
            target.key,
            strategy_id,
            len(target.domains),
            closed_vpn,
            disc_sh_ok or "-",
            p1_ms_ok if p1_ms_ok is not None else "-",
            p2_ms_ok if p2_ms_ok is not None else "-",
        )
        return {
            "ok": True,
            "stage": "offloaded_canary",
            "key": target.key,
            "domains": list(target.domains),
            "strategy_id": strategy_id,
            "probe_host": probe_host,
            "closed_vpn_conns": closed_vpn,
            "probe": probe_res,
        }

    def rollback_atomic_offload(
        self,
        target: OffloadTarget,
        backend: Any,
        storage: Storage,
        net_key: str,
        *,
        reason: str = "canary_failed",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically roll back ALL target.domains to vpn-select, clear DPI slots, and apply 60m cooldown."""
        t = float(self._clock_fn() if now is None else now)
        preserve_sub = target.policy == "atomic_cluster"
        for dom in target.domains:
            storage.save_decision(
                Decision(
                    network_key=net_key,
                    domain=dom,
                    protocol=Protocol.TLS,
                    layer="vpn",
                    strategy_id="vpn-select",
                    status="active",
                    consecutive_fails=0,
                    pinned=False,
                ),
                preserve_subdomain=preserve_sub,
            )

        if hasattr(backend, "apply_dpi_route_hot_reload"):
            backend.apply_dpi_route_hot_reload(
                target.domains[0],
                None,
                layer="vpn",
                storage=storage,
                net_key=net_key,
                save=False,
            )

        if hasattr(backend, "sync_rulesets_live"):
            backend.sync_rulesets_live(storage=storage)
        elif hasattr(backend, "reload_singbox_if_changed"):
            backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=False)

        closed_direct = 0
        clash_api = getattr(backend, "clash_api", None)
        if clash_api is not None and hasattr(clash_api, "close_direct_connections_for_domains_sync"):
            try:
                closed_direct = int(clash_api.close_direct_connections_for_domains_sync(target.domains) or 0)
            except Exception:  # noqa: BLE001
                closed_direct = 0
        try:
            from netdoctor.core.policy_engine import flush_windows_dns_cache

            flush_windows_dns_cache()
        except Exception:  # noqa: BLE001
            pass

        cooldown_until = t + self.rollback_cooldown_sec
        with self._lock:
            canary_state = self._active_canaries.pop(target.key, None)
            self._confirmed_keys.discard(target.key)
            self._traffic_events.pop(target.key, None)
            self._cooldown_until[target.key] = cooldown_until
        rb_sid = str((canary_state or {}).get("strategy_id") or "").strip()
        if rb_sid:
            try:
                from netdoctor.core.strategy_ranker import StrategyRanker

                StrategyRanker(storage).record_outcome(
                    net_key,
                    str(getattr(target, "strategy_family", None) or "general"),
                    rb_sid,
                    False,
                    stage="canary_rollback",
                    error=reason,
                    now=t,
                )
            except Exception:  # noqa: BLE001
                pass

        logger.warning(
            "VPN->DPI canary rollback: key=%s reason=%s cooldown_sec=%.0f closed_direct=%d",
            target.key,
            reason,
            self.rollback_cooldown_sec,
            closed_direct,
        )
        return {
            "ok": True,
            "stage": "rolled_back",
            "key": target.key,
            "domains": list(target.domains),
            "reason": reason,
            "closed_direct_conns": closed_direct,
            "cooldown_sec": self.rollback_cooldown_sec,
        }

    def _collect_canary_actions(
        self,
        clash_connections: Sequence[dict[str, Any]],
        t: float,
    ) -> tuple[list[dict[str, Any]], list[tuple[OffloadTarget, str]], list[tuple[str, OffloadTarget, int]]]:
        """Inspect active canaries and return (immediate_results, to_rollback, to_idle_probe)."""
        to_rollback: list[tuple[OffloadTarget, str]] = []
        to_idle_probe: list[tuple[str, OffloadTarget, int]] = []
        results: list[dict[str, Any]] = []

        with self._lock:
            for key, state in list(self._active_canaries.items()):
                target: OffloadTarget = state["target"]
                doms = target.domains
                cur_ids: set[str] = set()
                conn_max: dict[str, int] = state["conn_max_bytes"]
                for conn in clash_connections:
                    if not isinstance(conn, dict):
                        continue
                    chains_low = [str(ch).strip().lower() for ch in (conn.get("chains") or ())]
                    if "direct" not in chains_low or "vpn-select" in chains_low:
                        continue
                    meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                    host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().strip(".")
                    if not host or not any(host == d or host.endswith("." + d) for d in doms):
                        continue
                    cid = str(conn.get("id") or f"anon:{host}:{len(cur_ids)}")
                    b = int(conn.get("download") or 0) + int(conn.get("upload") or 0)
                    cur_ids.add(cid)
                    if b > conn_max.get(cid, 0):
                        conn_max[cid] = b

                prev_ids: set[str] = state["last_active_ids"]
                for closed_id in prev_ids - cur_ids:
                    cb = int(conn_max.pop(closed_id, 0))
                    if 0 < cb <= self.canary_short_fail_max_bytes:
                        state["closed_short_fails"] += 1
                    elif cb > 0:
                        state["closed_good_bytes"] += cb
                state["last_active_ids"] = cur_ids

                total_direct = int(state["closed_good_bytes"]) + sum(conn_max.values())
                short_fails = int(state["closed_short_fails"])
                elapsed = t - float(state["started_at"])

                if short_fails >= self.canary_max_short_fails:
                    to_rollback.append((target, f"short_fails:{short_fails}"))
                elif elapsed >= self.canary_window_sec and total_direct < self.canary_confirm_bytes:
                    if bool(getattr(target, "canary_idle_probe_confirm", False)):
                        self._active_canaries.pop(key, None)
                        to_idle_probe.append((key, target, total_direct))
                    else:
                        to_rollback.append((target, f"insufficient_bytes:{total_direct}"))
                elif total_direct >= self.canary_confirm_bytes:
                    popped_state = self._active_canaries.pop(key, None)
                    self._confirmed_keys.add(key)
                    logger.info("VPN->DPI canary confirmed: key=%s bytes=%d", key, total_direct)
                    results.append(
                        {
                            "ok": True,
                            "stage": "confirmed",
                            "key": key,
                            "bytes": total_direct,
                            "strategy_id": (popped_state or {}).get("strategy_id"),
                            "strategy_family": str(getattr(target, "strategy_family", None) or "general"),
                        }
                    )

        return results, to_rollback, to_idle_probe

    async def evaluate_canaries_async(
        self,
        clash_connections: Sequence[dict[str, Any]],
        backend: Any,
        storage: Storage,
        net_key: str,
        *,
        probe_fn: Callable[..., Any] | None = None,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Monitor active post-offload canaries; run 1 control probe for idle-confirm targets."""
        self.reset_network_state(net_key)
        t = float(self._clock_fn() if now is None else now)
        results, to_rollback, to_idle_probe = self._collect_canary_actions(clash_connections, t)

        for key, target, total_direct in to_idle_probe:
            try:
                if probe_fn is not None:
                    raw_res = probe_fn(target)
                    probe_res = await raw_res if inspect.isawaitable(raw_res) else raw_res
                else:
                    probe_res = await probe_dpi_two_phase(
                        target,
                        recent_hosts=self.get_recent_hosts(key),
                        min_bytes=131072,
                        cached_stream_host=self.get_cached_local_stream_host(key, now=t),
                    )
            except Exception as exc:  # noqa: BLE001
                probe_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

            if isinstance(probe_res, dict) and probe_res.get("ok"):
                with self._lock:
                    self._confirmed_keys.add(key)
                logger.info("VPN->DPI canary confirmed (idle-probe): key=%s bytes=%d", key, total_direct)
                results.append(
                    {
                        "ok": True,
                        "stage": "confirmed",
                        "reason": "idle_probe",
                        "key": key,
                        "bytes": total_direct,
                        "probe": probe_res,
                    }
                )
            else:
                to_rollback.append((target, f"insufficient_bytes_idle_probe_failed:{total_direct}"))

        for res in results:
            if res.get("stage") == "confirmed" and res.get("strategy_id"):
                try:
                    from netdoctor.core.strategy_ranker import StrategyRanker

                    StrategyRanker(storage).record_outcome(
                        net_key,
                        str(res.get("strategy_family") or "general"),
                        str(res["strategy_id"]),
                        True,
                        now=t,
                    )
                except Exception:  # noqa: BLE001
                    pass
        for target, reason in to_rollback:
            rb = self.rollback_atomic_offload(target, backend, storage, net_key, reason=reason, now=t)
            results.append(rb)
        return results

    def evaluate_canaries(
        self,
        clash_connections: Sequence[dict[str, Any]],
        backend: Any,
        storage: Storage,
        net_key: str,
        *,
        probe_fn: Callable[..., Any] | None = None,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Sync wrapper for monitoring active post-offload canaries and confirming or rolling back."""
        self.reset_network_state(net_key)
        t = float(self._clock_fn() if now is None else now)
        results, to_rollback, to_idle_probe = self._collect_canary_actions(clash_connections, t)

        for key, target, total_direct in to_idle_probe:
            try:
                if probe_fn is not None:
                    raw_res = probe_fn(target)
                    probe_res = asyncio.run(raw_res) if inspect.isawaitable(raw_res) else raw_res
                else:
                    probe_res = asyncio.run(
                        probe_dpi_two_phase(
                            target,
                            recent_hosts=self.get_recent_hosts(key),
                            min_bytes=131072,
                            cached_stream_host=self.get_cached_local_stream_host(key, now=t),
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                probe_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

            if isinstance(probe_res, dict) and probe_res.get("ok"):
                with self._lock:
                    self._confirmed_keys.add(key)
                logger.info("VPN->DPI canary confirmed (idle-probe): key=%s bytes=%d", key, total_direct)
                results.append(
                    {
                        "ok": True,
                        "stage": "confirmed",
                        "reason": "idle_probe",
                        "key": key,
                        "bytes": total_direct,
                        "probe": probe_res,
                    }
                )
            else:
                to_rollback.append((target, f"insufficient_bytes_idle_probe_failed:{total_direct}"))

        for target, reason in to_rollback:
            rb = self.rollback_atomic_offload(target, backend, storage, net_key, reason=reason, now=t)
            results.append(rb)
        return results


class UnansweredWatch:
    """Detect TCP IP-blocks from SYN_SENT / 0B TCP connections hanging >= 7s."""

    SYN_SENT_THRESHOLD_SEC: float = 7.0
    OUTAGE_IP_THRESHOLD: int = 8
    CLOSED_IP_TTL_SEC: float = 3600.0

    def __init__(
        self,
        *,
        threshold_sec: float = SYN_SENT_THRESHOLD_SEC,
        outage_ip_threshold: int = OUTAGE_IP_THRESHOLD,
        closed_ip_ttl_sec: float = CLOSED_IP_TTL_SEC,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.threshold_sec = float(threshold_sec)
        self.outage_ip_threshold = int(outage_ip_threshold)
        self.closed_ip_ttl_sec = float(closed_ip_ttl_sec)
        self._clock_fn: Callable[[], float] = clock_fn or time.monotonic
        self._syn_first_seen: dict[str, float] = {}
        self.closed_ips: dict[str, tuple[float, str]] = {}

    def _prune_closed_locked(self, now: float) -> None:
        expired = [ip for ip, (exp, _dom) in self.closed_ips.items() if exp <= now]
        for ip in expired:
            self.closed_ips.pop(ip, None)

    def is_ip_closed(self, ip: str, now: float | None = None) -> bool:
        clean = str(ip or "").strip().split("%", 1)[0]
        if not clean:
            return False
        cur = float(self._clock_fn()) if now is None else float(now)
        with self._lock:
            self._prune_closed_locked(cur)
            entry = self.closed_ips.get(clean)
            return entry is not None and entry[0] > cur

    def mark_ip_closed(
        self,
        ip: str,
        domain: str = "",
        ttl_sec: float | None = None,
        now: float | None = None,
    ) -> None:
        clean = str(ip or "").strip().split("%", 1)[0]
        if not clean:
            return
        cur = float(self._clock_fn()) if now is None else float(now)
        ttl = self.closed_ip_ttl_sec if ttl_sec is None else float(ttl_sec)
        with self._lock:
            self._prune_closed_locked(cur)
            self.closed_ips[clean] = (cur + max(1.0, ttl), str(domain or "").strip().lower().rstrip("."))

    def list_closed_ips(self, now: float | None = None) -> dict[str, str]:
        cur = float(self._clock_fn()) if now is None else float(now)
        with self._lock:
            self._prune_closed_locked(cur)
            return {ip: dom for ip, (_exp, dom) in self.closed_ips.items()}

    def observe_tick(
        self,
        inet_conns: Sequence[Any],
        clash_conns: Sequence[dict[str, Any]],
        ip_to_domain: dict[str, str],
        *,
        vpn_ips: Iterable[str] = (),
        now: float | None = None,
    ) -> dict[str, Any]:
        cur = float(self._clock_fn()) if now is None else float(now)
        vpn_ip_set = {str(x).strip().split("%", 1)[0].strip("[]") for x in vpn_ips if str(x or "").strip()}
        ep_ip_to_host: dict[str, str] = {}
        healthy_ips: set[str] = set()
        pending_ips: dict[str, float] = {}

        for c in clash_conns or ():
            if not isinstance(c, dict):
                continue
            meta = c.get("metadata") or {}
            rip = str(meta.get("destinationIP") or "").strip().split("%", 1)[0]
            if not rip or not _is_external_ip(rip) or rip in vpn_ip_set:
                continue
            raw_host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
            if raw_host and not _is_ip_literal(raw_host):
                ep_ip_to_host.setdefault(rip, raw_host)
            try:
                up_b = int(c.get("upload") or 0)
            except (TypeError, ValueError):
                up_b = 0
            try:
                dn_b = int(c.get("download") or 0)
            except (TypeError, ValueError):
                dn_b = 0
            if dn_b > 0:
                healthy_ips.add(rip)
                continue
            network = str(meta.get("network") or "tcp").strip().lower()
            try:
                rport = int(meta.get("destinationPort") or 0)
            except (TypeError, ValueError):
                rport = 0
            if network != "tcp" or rport not in (80, 443):
                continue
            age_sec = _parse_clash_conn_age_sec(c.get("start"))
            if up_b == 0 or (age_sec is not None and age_sec >= self.threshold_sec):
                prev_age = pending_ips.get(rip, 0.0)
                eff_age = float(age_sec) if age_sec is not None else 0.0
                pending_ips[rip] = max(prev_age, eff_age)

        for c in inet_conns or ():
            sock_status = str(getattr(c, "status", "") or "").upper()
            if sock_status != "SYN_SENT":
                continue
            raddr = getattr(c, "raddr", None)
            if not raddr:
                continue
            rip = str(getattr(raddr, "ip", None) or (raddr[0] if len(raddr) >= 1 else "")).split("%", 1)[0].strip()
            try:
                rport = int(getattr(raddr, "port", None) or (raddr[1] if len(raddr) >= 2 else 0))
            except (TypeError, ValueError):
                rport = 0
            if rport not in (80, 443) or not rip or not _is_external_ip(rip) or rip in vpn_ip_set:
                continue
            laddr = getattr(c, "laddr", None)
            lport = int(getattr(laddr, "port", 0) if laddr else 0)
            if is_probe_port(lport):
                continue
            if rip not in pending_ips:
                pending_ips[rip] = 0.0

        for hip in healthy_ips:
            pending_ips.pop(hip, None)

        confirmed: list[tuple[str, str, float]] = []
        with self._lock:
            self._prune_closed_locked(cur)
            for k in [k for k in self._syn_first_seen if k not in pending_ips]:
                self._syn_first_seen.pop(k, None)
            if len(pending_ips) >= self.outage_ip_threshold:
                return {
                    "outage_suppressed": True,
                    "pending_count": len(pending_ips),
                    "confirmed": [],
                }
            for rip, clash_age in pending_ips.items():
                init_ts = (cur - clash_age) if clash_age > 0.0 else cur
                first_ts = self._syn_first_seen.setdefault(rip, init_ts)
                if clash_age > 0.0 and (cur - clash_age) < first_ts:
                    first_ts = cur - clash_age
                    self._syn_first_seen[rip] = first_ts
                elapsed = max(0.0, cur - first_ts)
                if elapsed < self.threshold_sec:
                    continue
                dom = (ep_ip_to_host.get(rip) or ip_to_domain.get(rip) or "").strip().lower().rstrip(".")
                if (
                    not dom
                    or _is_ip_literal(dom)
                    or _is_ru_auto_heal_excluded(dom)
                    or _is_telemetry_noise_domain(dom)
                    or _is_rdns_ptr_hostname(dom)
                ):
                    continue
                confirmed.append((rip, dom, elapsed))

        return {
            "outage_suppressed": False,
            "pending_count": len(pending_ips),
            "confirmed": confirmed,
        }


class RealtimeConnectionMonitor:
    """Real-time connection scanner & automatic per-domain strategy orchestrator."""

    def __init__(self, rdns_ttl_sec: float = 300.0, cooldown_sec: float = 6.0, app_graph: Any | None = None) -> None:
        self._lock = threading.RLock()
        self.rdns_ttl_sec = rdns_ttl_sec
        self.cooldown_sec = cooldown_sec
        self.ip_to_domain: dict[str, str] = {}
        self.rdns_cache: dict[str, tuple[str | None, float]] = {}
        self.rdns_inflight: set[str] = set()
        self.pid_names: dict[int, str] = {}
        self._pid_names_exp: dict[int, float] = {}
        self._pid_meta_cache: dict[int, tuple[str, str, float]] = {}
        if app_graph is None:
            from netdoctor.core.app_graph import AppGraphIndexer

            self.app_graph = AppGraphIndexer()
        else:
            self.app_graph = app_graph
        self.domain_fail_counts: dict[str, int] = {}
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=100)
        self.cooldown_until: dict[str, float] = {}
        self.auto_healed_count = 0
        self._rdns_sem = threading.Semaphore(4)
        self._verdicts_sig: tuple[str, int, str, int] | None = None
        self._verdicts_ip_map: dict[str, str] = {}
        self._log_ip_cache: dict[str, tuple[tuple[int, int], dict[str, str]]] = {}
        self._last_scan: tuple[float, str, list[dict[str, Any]]] | None = None
        self._proc_stall_strikes: dict[str, int] = {}
        self._last_stalled_direct_procs: dict[str, dict[str, int]] = {}
        self._last_stalled_vpn_flows: int = 0
        self._vpn_stall_events: deque[tuple[float, str]] = deque()
        self._manual_vpn_proc_optout: set[str] = set()
        self.pending_bundle_alerts: deque[dict[str, Any]] = deque(maxlen=20)
        self._emitted_bundle_alerts: set[str] = set()
        self.fail_strikes: dict[str, tuple[int, float, float]] = {}
        self._conn_byte_snapshots: dict[str, tuple[int, int, float]] = {}
        self._internet_health_cache: tuple[float, bool] | None = None
        self._internet_health_ttl_sec: float = 10.0
        self._internet_health_neg_ttl_sec: float = 3.0
        self._internet_health_max_rtt_ms: float = 1500.0
        self._was_internet_down: bool = False
        self._internet_recovered_pending: bool = False
        self._strike_min_window_sec: float = 15.0
        self._fast_stall_strike_min_window_sec: float = 2.0
        self._stall_first_seen: dict[str, float] = {}
        self._strike_max_window_sec: float = 180.0
        self._clock_fn: Callable[[], float] = time.monotonic
        self.offload_manager = VpnToDpiOffloadManager(clock_fn=self._clock_fn)
        self.unanswered_watch = UnansweredWatch(clock_fn=self._clock_fn)
        self._last_inet_conns: list[Any] = []

    def _record_dead_host_backoff(self, dom: str) -> float:
        dom_low = dom.strip().lower()
        with self._lock:
            cnt = self.domain_fail_counts.get(dom_low, 0) + 1
            self.domain_fail_counts[dom_low] = cnt
            cd_s = min(600.0, 60.0 * (2 ** min(cnt - 1, 4)))
            until = float(self._clock_fn()) + cd_s
            self.cooldown_until[dom] = until
            self.cooldown_until[dom_low] = until
            return cd_s

    async def _probe_via_vpn(self, probe_host: str, backend: Any, timeout: float = 2.5) -> bool | None:
        """Probe `probe_host` via sing-box VPN proxy; return None if VPN proxy is unavailable."""
        try:
            procs = backend._collect_processes_state() if hasattr(backend, "_collect_processes_state") else {}
            if not bool((procs.get("sing-box") or {}).get("running")):
                return None
            vpn_probe_port = int(getattr(backend, "_vpn_probe_port", 0) or 0)
            if vpn_probe_port <= 0:
                return None

            def _port_open() -> bool:
                try:
                    with socket.create_connection(("127.0.0.1", vpn_probe_port), timeout=0.25):
                        return True
                except OSError:
                    return False

            if not await asyncio.to_thread(_port_open):
                return None
            res = await probe_domain_connectivity(
                probe_host,
                proxy_url=f"http://127.0.0.1:{vpn_probe_port}",
                timeout=min(float(timeout), 2.5),
            )
            return bool(res.get("ok"))
        except Exception:
            return False

    def consume_internet_recovered(self) -> bool:
        """Consume and return True once when local internet transitions offline -> online."""
        with self._lock:
            if self._internet_recovered_pending:
                self._internet_recovered_pending = False
                return True
            return False

    async def check_local_internet_health(
        self,
        *,
        timeout: float = 1.5,
        probe_fn: Callable[[str], Awaitable[Any]] | None = None,
        bypass_positive_cache: bool = False,
    ) -> bool:
        """Verify local uplink via 2 direct control hosts (ya.ru, vk.com) over IP_UNICAST_IF."""
        now = float(self._clock_fn())
        with self._lock:
            if self._internet_health_cache is not None:
                ts, cached_ok = self._internet_health_cache
                if not cached_ok and (now - ts) < self._internet_health_neg_ttl_sec:
                    return False
                if cached_ok and not bypass_positive_cache and (now - ts) < self._internet_health_ttl_sec:
                    return True

        eff_to = max(0.2, min(float(timeout), 1.5))

        async def _check_host(host: str) -> bool:
            if probe_fn is not None:
                res = await probe_fn(host)
                if isinstance(res, dict):
                    ok = bool(res.get("ok"))
                    rtt = res.get("rtt_ms")
                    return ok and (rtt is None or float(rtt) <= self._internet_health_max_rtt_ms)
                res_str = getattr(res, "result", "")
                rtt = getattr(res, "rtt_ms", None)
                return res_str == "ok" and (rtt is None or float(rtt) <= self._internet_health_max_rtt_ms)
            try:
                infos = await asyncio.wait_for(
                    asyncio.to_thread(socket.getaddrinfo, host, 443, socket.AF_INET, socket.SOCK_STREAM),
                    timeout=eff_to,
                )
                ip = str(infos[0][4][0]) if infos else ""
            except Exception:
                ip = ""
            if not ip:
                return False
            tcp = await probe_tcp(ip, 443, timeout=eff_to)
            return tcp.result == "ok" and (tcp.rtt_ms is None or float(tcp.rtt_ms) <= self._internet_health_max_rtt_ms)

        results = await asyncio.gather(_check_host("ya.ru"), _check_host("vk.com"), return_exceptions=True)
        healthy = any(r is True for r in results)
        with self._lock:
            self._internet_health_cache = (float(self._clock_fn()), healthy)
            if not healthy:
                self._was_internet_down = True
                self._internet_recovered_pending = False
            elif self._was_internet_down:
                self._was_internet_down = False
                self._internet_recovered_pending = True
        return healthy

    def get_recent_connections(self, net_key: str, max_age_sec: float = 2.0) -> list[dict[str, Any]] | None:
        """Return shallow copy of recent scan_active_connections rows if fresh and matching network_key."""
        with self._lock:
            if self._last_scan is None:
                return None
            ts, scan_key, rows = self._last_scan
            if scan_key == net_key and (time.monotonic() - ts) <= max_age_sec:
                return [dict(r) for r in rows]
        return None

    def invalidate_scan_cache(self) -> None:
        """Clear cached connection scan result (e.g. after saving new decisions)."""
        with self._lock:
            self._last_scan = None

    _MAX_CACHE_ENTRIES: int = 4096

    def _prune_caches_locked(self, now: float) -> None:
        cap = self._MAX_CACHE_ENTRIES
        if len(self.rdns_cache) > cap:
            for k in [k for k, (_h, exp) in self.rdns_cache.items() if exp <= now]:
                self.rdns_cache.pop(k, None)
            overflow = len(self.rdns_cache) - cap
            if overflow > 0:
                for k in list(self.rdns_cache)[:overflow]:
                    self.rdns_cache.pop(k, None)
        if len(self.ip_to_domain) > cap:
            overflow = len(self.ip_to_domain) - cap
            for k in list(self.ip_to_domain)[:overflow]:
                self.ip_to_domain.pop(k, None)
        if len(self.cooldown_until) > cap:
            for k in [k for k, exp in self.cooldown_until.items() if exp <= now]:
                self.cooldown_until.pop(k, None)
            overflow = len(self.cooldown_until) - cap
            if overflow > 0:
                for k in list(self.cooldown_until)[:overflow]:
                    self.cooldown_until.pop(k, None)

    def _schedule_rdns(self, ip_str: str) -> None:
        now = time.monotonic()
        with self._lock:
            cached = self.rdns_cache.get(ip_str)
            if cached and cached[1] > now:
                return
            if ip_str in self.rdns_inflight:
                return
            if not self._rdns_sem.acquire(blocking=False):
                return
            self.rdns_inflight.add(ip_str)

        def _lookup() -> None:
            host: str | None = None
            try:
                raw_host, _, _ = socket.gethostbyaddr(ip_str)
                if raw_host and "." in raw_host:
                    host = raw_host.lower().rstrip(".")
            except (OSError, socket.herror, socket.gaierror):
                host = None
            finally:
                done_now = time.monotonic()
                with self._lock:
                    self.rdns_cache[ip_str] = (host, done_now + self.rdns_ttl_sec)
                    if host and ip_str not in self.ip_to_domain:
                        self.ip_to_domain[ip_str] = host
                    self.rdns_inflight.discard(ip_str)
                    self._prune_caches_locked(done_now)
                self._rdns_sem.release()

        try:
            threading.Thread(target=_lookup, name="netdoc-rdns", daemon=True).start()
        except Exception:
            with self._lock:
                self.rdns_inflight.discard(ip_str)
            self._rdns_sem.release()

    def _resolve_pid_name(self, pid: int | None) -> str:
        if not pid or pid <= 0:
            return "system"
        now = time.monotonic()
        with self._lock:
            if pid in self.pid_names and self._pid_names_exp.get(pid, now + 1.0) > now:
                return self.pid_names[pid]
        try:
            name = psutil.Process(pid).name() or f"pid:{pid}"
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            name = f"pid:{pid}"
        with self._lock:
            if len(self.pid_names) > 1024:
                self.pid_names.clear()
                self._pid_names_exp.clear()
            self.pid_names[pid] = name
            self._pid_names_exp[pid] = now + 15.0
        return name

    def _resolve_pid_exe_and_parent(self, pid: int | None) -> tuple[str, str]:
        if not pid or pid <= 0:
            return "", ""
        now = time.monotonic()
        with self._lock:
            cached = self._pid_meta_cache.get(pid)
            if cached is not None and cached[2] > now:
                return cached[0], cached[1]
        exe_path = ""
        parent_exe = ""
        try:
            proc = psutil.Process(pid)
            exe_path = str(proc.exe() or "").strip()
            parent = proc.parent()
            if parent is not None:
                parent_exe = str(parent.exe() or "").strip()
        except (psutil.Error, OSError):
            pass
        with self._lock:
            if len(self._pid_meta_cache) > 1024:
                self._pid_meta_cache.clear()
            self._pid_meta_cache[pid] = (exe_path, parent_exe, now + 60.0)
        return exe_path, parent_exe

    def update_ip_map_from_storage_and_logs(
        self,
        storage: Storage,
        logs_dir: Path,
        clash_client: ClashApiClient | None = None,
        clash_connections: list[dict[str, Any]] | None = None,
    ) -> None:
        """Populate ip->domain cache from DB verdicts/probes, sing-box/winws2 logs, and Clash API connections."""
        import json

        new_map: dict[str, str] = {}
        try:
            sig_row = storage.get_verdicts_signature()
            db_sig = (
                str(storage.db_path),
                int(sig_row[0]),
                str(sig_row[1]),
                int(sig_row[2]),
            )
            with self._lock:
                verdicts_cached = dict(self._verdicts_ip_map) if self._verdicts_sig == db_sig else None
            if verdicts_cached is not None:
                new_map.update(verdicts_cached)
            else:
                ip_to_domains: dict[str, set[str]] = {}
                for dom_raw, probes_raw in storage.list_verdict_probes():
                    dom = dom_raw.lower()
                    try:
                        probes = json.loads(probes_raw or "{}")
                    except (json.JSONDecodeError, TypeError):
                        continue
                    dns = probes.get("dns") or {}
                    doh_ips = [str(x) for x in (dns.get("doh_ips") or []) if x]
                    doh_set = set(doh_ips)
                    candidate_ips: list[str] = list(doh_ips)
                    if dns.get("system") == "ok":
                        for ip_val in dns.get("system_ips") or []:
                            ip_s = str(ip_val)
                            if ip_s and (not doh_set or ip_s in doh_set):
                                candidate_ips.append(ip_s)
                    target_ip = (probes.get("tcp") or {}).get("target_ip")
                    if target_ip:
                        ip_s = str(target_ip)
                        if not doh_set or ip_s in doh_set:
                            candidate_ips.append(ip_s)
                    for ip_s in candidate_ips:
                        if _is_external_ip(ip_s) and not _is_shared_cdn_anycast_ip(ip_s):
                            ip_to_domains.setdefault(ip_s, set()).add(dom)
                verdicts_map = {
                    ip_s: next(iter(doms))
                    for ip_s, doms in ip_to_domains.items()
                    if len(doms) == 1
                }
                with self._lock:
                    self._verdicts_sig = db_sig
                    self._verdicts_ip_map = verdicts_map
                new_map.update(verdicts_map)
        except Exception:  # noqa: BLE001 - best-effort cache seeding
            pass

        for fname in ("sing-box.log", "winws2-tcp.log", "winws2.log"):
            fpath = logs_dir / fname
            try:
                st = fpath.stat()
                fsig = (st.st_mtime_ns, st.st_size)
            except OSError:
                continue
            cache_key = str(fpath)
            with self._lock:
                cached_log = self._log_ip_cache.get(cache_key)
            if cached_log is not None and cached_log[0] == fsig:
                new_map.update(cached_log[1])
                continue
            text = _tail_text(fpath, max_bytes=131072)
            log_map: dict[str, str] = {}
            if text:
                for dom, ip_val in _LOG_DOMAIN_IP_RE.findall(text):
                    if _is_external_ip(ip_val) and not _is_shared_cdn_anycast_ip(ip_val):
                        log_map[ip_val] = dom.lower()
                for ip_val, dom in _WINWS2_IP_HOST_RE.findall(text):
                    if _is_external_ip(ip_val) and not _is_shared_cdn_anycast_ip(ip_val):
                        log_map[ip_val] = dom.lower()
                if fname == "sing-box.log":
                    for ip_val, dom in _parse_singbox_dns_ip_map(text).items():
                        if not _is_shared_cdn_anycast_ip(ip_val):
                            log_map[ip_val] = dom
            with self._lock:
                self._log_ip_cache[cache_key] = (fsig, log_map)
            new_map.update(log_map)

        raw_clash_conns: list[Any] = []
        if clash_connections is not None:
            raw_clash_conns = clash_connections
        elif clash_client is not None:
            try:
                conn_data = clash_client.get_connections_sync()
                if isinstance(conn_data, dict):
                    raw_clash_conns = conn_data.get("connections") or []
            except Exception:  # noqa: BLE001
                raw_clash_conns = []

        for c in raw_clash_conns:
            if not isinstance(c, dict):
                continue
            meta = c.get("metadata") or {}
            host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
            dest_ip = str(meta.get("destinationIP") or "").strip()
            if host and not _is_ip_literal(host) and dest_ip and _is_external_ip(dest_ip):
                new_map[dest_ip] = host

        with self._lock:
            stale_cdn = [
                k
                for k in self.ip_to_domain
                if _is_shared_cdn_anycast_ip(k) and k not in new_map
            ]
            for k in stale_cdn:
                del self.ip_to_domain[k]
            self.ip_to_domain.update(new_map)
            self._prune_caches_locked(time.monotonic())

    @staticmethod
    def _read_inet_connections() -> list[Any]:
        try:
            return list(psutil.net_connections(kind="inet"))
        except psutil.Error:
            collected: list[Any] = []
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    collected.extend(proc.net_connections(kind="inet"))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, psutil.Error):
                    continue
            return collected

    def scan_active_connections(
        self,
        storage: Storage,
        logs_dir: Path,
        net_key: str | None = None,
        targets_file: str | Path = "configs/targets.yaml",
        hosts_path: str | Path | None = None,
        clash_client: ClashApiClient | None = None,
        clash_connections: list[dict[str, Any]] | None = None,
        dpi_domains: Iterable[str] | None = None,
        *,
        dpi_routes_map: Mapping[str, int] | None = None,
        dpi_slot_to_strategy: Mapping[int, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Inspect active outbound sockets & Clash flows, resolve process/domain/strategy, and classify health."""
        clash_conns: list[dict[str, Any]] = []
        if clash_connections is not None:
            clash_conns = [c for c in clash_connections if isinstance(c, dict)]
        elif clash_client is not None:
            try:
                conn_data = clash_client.get_connections_sync()
                raw_conns = (conn_data.get("connections") or []) if isinstance(conn_data, dict) else []
                clash_conns = [c for c in raw_conns if isinstance(c, dict)]
            except Exception:  # noqa: BLE001
                clash_conns = []

        self.update_ip_map_from_storage_and_logs(
            storage,
            logs_dir,
            clash_client=None,
            clash_connections=clash_conns,
        )
        guard = build_unlocker_protection_context(storage=storage, hosts_path=hosts_path)
        guard_enabled = bool(guard["enabled"])
        protected_procs_low = {p.lower() for p in guard["processes"]}
        protected_ips = set(guard["proxy_ips"])
        protected_domains = set(guard["domains"])

        resolved_key = net_key
        if resolved_key is None:
            row = storage.get_network_row()
            resolved_key = str(row["network_key"]) if row else "AS12389:home:default"

        decisions = storage.get_decisions(resolved_key, active_only=False)
        decisions_map: dict[tuple[str, str], Decision] = {
            (d.domain.lower(), d.protocol.value): d for d in decisions
        }
        eff_dpi_routes_map: dict[str, int] = {}
        if dpi_routes_map is not None:
            for k, v in dpi_routes_map.items():
                nk = normalize_host(k)
                if nk:
                    eff_dpi_routes_map[nk] = int(v)
        elif dpi_domains is not None:
            for d in dpi_domains:
                nk = normalize_host(d)
                if nk:
                    eff_dpi_routes_map[nk] = 1
        for d in decisions:
            if d.layer == "dpi" and d.status in ("active", "offloaded") and d.domain:
                nk = normalize_host(d.domain)
                if nk:
                    eff_dpi_routes_map.setdefault(nk, 1)
        eff_slot_to_sid = {int(k): str(v) for k, v in (dpi_slot_to_strategy or {}).items()}
        raw_vpn_procs = storage.get_setting(f"vpn_processes:{resolved_key}", "")
        if not raw_vpn_procs:
            raw_vpn_procs = storage.get_setting("vpn_processes", "")
        infra_low = {p.lower() for p in DEFAULT_BYPASS_PROCESSES} | {"sing-box", "sing-box.exe"}
        vpn_procs_low = {p.lower() for p in parse_process_list(raw_vpn_procs)} - infra_low
        try:
            for app_row in (*storage.get_vpn_apps(), *storage.get_tcp_vpn_apps()):
                base = Path(str(app_row.get("exe_path") or "").replace("\\", "/")).name.strip().lower()
                if base:
                    vpn_procs_low.add(base)
            _bm = storage.get_bundle_modes(resolved_key)
            vpn_bids = {
                bid
                for bid, rec in _bm.items()
                if str(rec.get("mode") or "").lower() in ("vpn", "tcp_vpn_udp_direct")
            }
            if vpn_bids:
                from netdoctor.core.bundles import compile_bundle_rules, load_bundles

                vpn_bundles = [b for b in load_bundles(storage=storage) if b.id in vpn_bids]
                if vpn_bundles:
                    _cb = compile_bundle_rules(vpn_bundles, _bm)
                    vpn_procs_low.update(p.lower() for p in (_cb.get("vpn_processes") or ()))
                    vpn_procs_low.update(p.lower() for p in (_cb.get("tcp_vpn_processes") or ()))
            vpn_procs_low -= infra_low
        except Exception:
            pass
        known_targets = {e["domain"].lower() for e in load_targets_from_yaml(targets_file) if e.get("domain")}

        # Tail logs rather than reading multi-MB logs completely on every 3s tick
        rotations = parse_circular_rotations(_tail_text(resolve_winws2_log_path(logs_dir), max_bytes=131072))
        rotated_domains = {
            str(ev["domain"]).lower() for ev in rotations[-20:] if ev.get("domain")
        }
        sb_tail = _tail_text(logs_dir / "sing-box.log", max_bytes=131072)
        failed_ip_only, failed_endpoints = _parse_singbox_failed_endpoints(sb_tail)

        healthy_clash_endpoints: set[tuple[str, int, str]] = set()
        healthy_clash_domains: set[str] = set()
        stalled_clash_endpoints: set[tuple[str, int, str]] = set()
        stalled_16kb_clash_endpoints: set[tuple[str, int, str]] = set()
        stalled_direct_procs: dict[str, dict[str, int]] = {}
        stalled_vpn_flows = 0
        stalled_vpn_tick: list[tuple[float, str]] = []
        clash_flows: list[dict[str, Any]] = []
        self_pid = os.getpid()
        self_exe_paths: set[str] = set()
        try:
            self_exe_paths.add(os.path.normcase(os.path.abspath(sys.executable)))
        except (OSError, ValueError):
            pass
        try:
            proc_exe = psutil.Process(self_pid).exe()
            if proc_exe:
                self_exe_paths.add(os.path.normcase(os.path.abspath(proc_exe)))
        except (psutil.Error, OSError, ValueError):
            pass

        vpn_hosts, vpn_ips = extract_vpn_node_targets(storage.get_all_subscription_nodes())
        try:
            self.app_graph.set_excluded_targets(vpn_hosts, vpn_ips)
        except Exception:
            pass

        scan_now = float(self._clock_fn())
        new_byte_snapshots: dict[str, tuple[int, int, float]] = {}
        clash_meta_by_ep: dict[tuple[str, int, str], dict[str, Any]] = {}
        with self._lock:
            prev_byte_snapshots = dict(self._conn_byte_snapshots)

        for c in clash_conns:
            meta = c.get("metadata") or {}
            rip = str(meta.get("destinationIP") or "").strip()
            try:
                rport = int(meta.get("destinationPort") or 0)
            except (TypeError, ValueError):
                rport = 0
            try:
                sport = int(meta.get("sourcePort") or 0)
            except (TypeError, ValueError):
                sport = 0
            if not rip or not _is_external_ip(rip) or rport <= 0 or is_probe_port(sport):
                continue

            raw_proc = str(meta.get("processPath") or meta.get("process") or "").strip()
            proc_name = Path(raw_proc.replace("\\", "/")).name if raw_proc else "sing-box"
            if not proc_name:
                proc_name = "sing-box"
            low_proc = proc_name.lower()
            if raw_proc and is_self_excluded_process(raw_proc, self_exe_paths=self_exe_paths):
                continue

            network = str(meta.get("network") or "tcp").strip().lower()
            if network == "udp":
                proto = "quic" if rport == 443 else "udp"
            else:
                proto = "tls" if rport in (443, 8443) else ("http" if rport == 80 else "tcp")
            t_proto = "udp" if proto in ("quic", "udp") else "tcp"

            host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
            if host and _is_ip_literal(host):
                host = ""
            if is_self_excluded_host(rip, vpn_hosts, vpn_ips) or (host and is_self_excluded_host(host, vpn_hosts, vpn_ips)):
                continue

            try:
                upload_b = int(c.get("upload") or 0)
            except (TypeError, ValueError):
                upload_b = 0
            try:
                download_b = int(c.get("download") or 0)
            except (TypeError, ValueError):
                download_b = 0
            age_sec = _parse_clash_conn_age_sec(c.get("start"))
            snap_key = str(c.get("id") or f"{proc_name}:{rip}:{rport}:{t_proto}")
            prev_snap = prev_byte_snapshots.get(snap_key)
            if prev_snap is not None and prev_snap[1] == download_b:
                # Preserve timestamp from when download_b stopped advancing, even as upload_b grows
                dn_frozen_ts = prev_snap[2]
                new_byte_snapshots[snap_key] = (upload_b, download_b, dn_frozen_ts)
                snap_age_sec = scan_now - dn_frozen_ts
            else:
                new_byte_snapshots[snap_key] = (upload_b, download_b, scan_now)
                snap_age_sec = 0.0

            is_16kb_stall = (
                upload_b > 0
                and 14_000 <= download_b <= 20_500
                and proto in ("tls", "http", "tcp")
                and (
                    (rip, rport) in failed_endpoints
                    or (
                        prev_snap is not None
                        and snap_age_sec >= 1.0
                        and download_b == prev_snap[1]
                        and upload_b > prev_snap[0]
                    )
                )
            )
            is_healthy = upload_b > 0 and download_b > 0 and not is_16kb_stall
            is_stalled = (
                (
                    upload_b > 0
                    and download_b == 0
                    and proto in ("tls", "http", "tcp")
                    and (age_sec is None or age_sec >= 1.5)
                )
                or is_16kb_stall
            )
            stall_age_sec: float | None = None
            if is_16kb_stall:
                stall_age_sec = snap_age_sec if prev_snap is not None else (age_sec if age_sec is not None else 0.0)
            elif is_stalled:
                stall_age_sec = age_sec if age_sec is not None else 0.0
            if is_healthy:
                healthy_clash_endpoints.add((rip, rport, t_proto))
                if host:
                    healthy_clash_domains.add(host)
                    matched_h, _ = _match_decision_domain(host, decisions_map)
                    if matched_h:
                        healthy_clash_domains.add(matched_h)
            if is_stalled:
                stalled_clash_endpoints.add((rip, rport, t_proto))
                chains = c.get("chains") or []
                if chains and not any(str(ch).lower() == "direct" for ch in chains):
                    stalled_vpn_flows += 1
                    target_host = host or rip
                    if target_host:
                        stalled_vpn_tick.append((scan_now, target_host))
            if is_16kb_stall:
                stalled_16kb_clash_endpoints.add((rip, rport, t_proto))

            # Passive incremental indexing into SQLite app graph (0 writes/sec in steady state) + RAM failed-socket ring buffer
            is_raw_non_web = (
                (t_proto == "udp" and rport not in (53, 123, 137, 138, 1900, 5353, 5355))
                or (t_proto == "tcp" and rport not in _WEB_PORTS and rport != 53)
            )
            if raw_proc and ("\\" in raw_proc or "/" in raw_proc):
                try:
                    self.app_graph.observe_process(
                        storage,
                        raw_proc,
                        has_raw_sockets=is_raw_non_web,
                    )
                    if host:
                        self.app_graph.observe_domain(storage, raw_proc, host)
                    if is_16kb_stall or is_stalled or (rip, rport) in failed_endpoints:
                        self.app_graph.record_failed_socket(
                            raw_proc,
                            host or f"{rip}:{rport}",
                            "16kb_stall" if is_16kb_stall else ("stalled" if is_stalled else "dial_failed"),
                        )
                except Exception:
                    pass

            if (
                raw_proc
                and proc_name
                and low_proc not in _INTERNAL_PROXY_PROCESSES
                and rport not in (53, 123, 137, 138, 1900, 5353, 5355)
            ):
                chains = c.get("chains") or []
                via_direct = (not chains) or any(str(ch).lower() == "direct" for ch in chains)
                if via_direct:
                    is_non_quic_or_non_web = (not (t_proto == "udp" and rport == 443)) and (
                        t_proto == "udp" or rport not in _WEB_PORTS
                    )
                    if is_healthy or is_non_quic_or_non_web:
                        rec = stalled_direct_procs.setdefault(
                            proc_name,
                            {
                                "stalled": 0,
                                "healthy": 0,
                                "healthy_udp": 0,
                                "healthy_tcp": 0,
                                "stalled_16kb": 0,
                            },
                        )
                        if is_healthy:
                            if t_proto == "udp" and rport != 443:
                                rec["healthy_udp"] += 1
                            elif t_proto == "tcp" and rport not in _WEB_PORTS:
                                rec["healthy_tcp"] += 1
                        if is_non_quic_or_non_web:
                            if is_16kb_stall:
                                rec["stalled"] += 1
                                rec["stalled_16kb"] += 1
                            elif t_proto != "udp" and upload_b > 0 and download_b == 0 and (age_sec is None or age_sec >= 5.0):
                                rec["stalled"] += 1
                            elif upload_b > 0 and download_b > 0:
                                rec["healthy"] += 1

            route_display, rule_display, net_ip_display = format_clash_chain_and_rule(c)
            ep_key = (rip, rport, t_proto)
            prev_meta = clash_meta_by_ep.get(ep_key)
            if prev_meta is not None:
                prev_meta["upload_bytes"] = int(prev_meta.get("upload_bytes") or 0) + upload_b
                prev_meta["download_bytes"] = int(prev_meta.get("download_bytes") or 0) + download_b
                if stall_age_sec is not None:
                    prev_sa = prev_meta.get("stall_age_sec")
                    prev_meta["stall_age_sec"] = max(float(prev_sa), stall_age_sec) if prev_sa is not None else stall_age_sec
                prev_meta["clash_chains"] = list(c.get("chains") or []) or prev_meta.get("clash_chains") or []
                prev_meta["clash_rule"] = str(c.get("rule") or "") or prev_meta.get("clash_rule") or ""
                prev_meta["clash_rule_payload"] = str(c.get("rulePayload") or "") or prev_meta.get("clash_rule_payload") or ""
                prev_meta["route_display"] = route_display or prev_meta.get("route_display") or ""
                prev_meta["rule_display"] = rule_display or prev_meta.get("rule_display") or ""
                prev_meta["net_ip_display"] = net_ip_display or prev_meta.get("net_ip_display") or ""
            else:
                clash_meta_by_ep[ep_key] = {
                    "clash_chains": list(c.get("chains") or []),
                    "clash_rule": str(c.get("rule") or ""),
                    "clash_rule_payload": str(c.get("rulePayload") or ""),
                    "route_display": route_display,
                    "rule_display": rule_display,
                    "net_ip_display": net_ip_display,
                    "upload_bytes": upload_b,
                    "download_bytes": download_b,
                    "stall_age_sec": stall_age_sec,
                }
            clash_flows.append(
                {
                    "process": proc_name,
                    "rip": rip,
                    "rport": rport,
                    "proto": proto,
                    "t_proto": t_proto,
                    "host": host,
                    "is_healthy": is_healthy,
                    "is_stalled": is_stalled,
                    "is_16kb_stall": is_16kb_stall,
                    "stall_age_sec": stall_age_sec,
                    "clash_chains": list(c.get("chains") or []),
                    "clash_rule": str(c.get("rule") or ""),
                    "clash_rule_payload": str(c.get("rulePayload") or ""),
                    "route_display": route_display,
                    "rule_display": rule_display,
                    "net_ip_display": net_ip_display,
                    "upload_bytes": upload_b,
                    "download_bytes": download_b,
                }
            )

        def _build_conn_row(
            *,
            proc_name: str,
            pid: int | None,
            rip: str,
            rport: int,
            proto: str,
            sock_status: str,
            observed_host: str | None,
            active_healthy: bool = False,
            upload_bytes: int | None = None,
            download_bytes: int | None = None,
            stall_age_sec: float | None = None,
        ) -> dict[str, Any]:
            matched_domain, dec = _match_decision_domain(observed_host, decisions_map)
            display_domain = observed_host or matched_domain or "—"

            layer = dec.layer if dec else "direct"
            strategy_id = dec.strategy_id if dec else None

            is_unlocker_conn = guard_enabled and (
                proc_name.lower() in protected_procs_low
                or rip in protected_ips
                or any(
                    display_domain == pd or display_domain.endswith("." + pd)
                    for pd in protected_domains
                    if display_domain != "—"
                )
            )
            t_proto = "udp" if proto in ("quic", "udp") else "tcp"
            endpoint_stalled = (rip, rport, t_proto) in stalled_clash_endpoints or sock_status in ("STALLED", "16KB_STALL")
            is_healthy_conn = bool(
                (
                    active_healthy
                    or (rip, rport, t_proto) in healthy_clash_endpoints
                    or (matched_domain and matched_domain in healthy_clash_domains)
                )
                and not endpoint_stalled
                and sock_status != "SYN_SENT"
            )
            is_telemetry = _is_telemetry_noise_domain(display_domain)

            if is_unlocker_conn:
                layer = "unlocker"
                strategy_id = "hosts/unlocker"
                health = "protected"
            elif proc_name.lower() in vpn_procs_low:
                layer = "vpn"
                strategy_id = "vpn-proc"
                health = "protected"
            elif is_healthy_conn:
                health = "protected" if (dec is not None and dec.layer in ("dpi", "vpn", "dns")) else "direct"
            elif is_telemetry:
                health = "protected" if (dec is not None and dec.layer in ("dpi", "vpn", "dns")) else "direct"
            elif sock_status == "16KB_STALL" or (
                (rport in _WEB_PORTS or t_proto == "tcp")
                and (
                    sock_status in ("SYN_SENT", "STALLED")
                    or endpoint_stalled
                    or (rip, rport) in failed_endpoints
                    or rip in failed_ip_only
                )
            ):
                health = "needs_fix"
            elif dec is not None and dec.status != "active":
                health = "needs_fix"
            elif matched_domain and matched_domain in rotated_domains and (dec is None or dec.layer == "dpi"):
                health = "needs_fix"
            elif dec is not None and dec.layer in ("dpi", "vpn", "dns"):
                health = "protected"
            else:
                health = "direct"

            cmeta = clash_meta_by_ep.get((rip, rport, t_proto)) or {}
            row_route_disp = str(cmeta.get("route_display") or layer)
            row_rule_disp = str(cmeta.get("rule_display") or "—")
            row_net_ip_disp = str(cmeta.get("net_ip_display") or f"{proto.upper()} {rip}:{rport}")
            clash_chains = cmeta.get("clash_chains") or []
            clash_rule = str(cmeta.get("clash_rule") or "")
            clash_rule_payload = str(cmeta.get("clash_rule_payload") or "")
            has_clash_meta = bool(clash_chains or clash_rule)
            eff_layer = layer
            if has_clash_meta and not is_unlocker_conn:
                clash_layer, matched_outbound = classify_clash_connection(
                    {
                        "chains": clash_chains,
                        "rule": clash_rule,
                        "rulePayload": clash_rule_payload,
                        "metadata": {"host": display_domain if display_domain != "—" else ""},
                    },
                    dpi_routes_map=eff_dpi_routes_map,
                )
                layer = clash_layer
                eff_layer = clash_layer
                if clash_layer in ("vpn", "ai"):
                    if health == "direct":
                        health = "protected"
                    if not strategy_id or strategy_id.lower() in ("direct", "direct-out", "auto_demotion"):
                        strategy_id = matched_outbound
                elif clash_layer == "dpi":
                    if health == "direct":
                        health = "protected"
                    if row_route_disp.lower() in ("", "direct", "direct-out"):
                        row_route_disp = "dpi"
                    if not strategy_id or strategy_id.strip().lower() in (
                        "direct",
                        "direct-out",
                        "auto_demotion",
                        "vpn-select",
                        "vpn-auto",
                        "vpn-ai",
                    ):
                        matched_slot = lookup_dpi_slot(display_domain if display_domain != "—" else "", eff_dpi_routes_map)
                        slot_sid = eff_slot_to_sid.get(matched_slot) if (matched_slot is not None and matched_slot > 0) else None
                        dec_dpi_sid = (
                            dec.strategy_id
                            if dec is not None
                            and dec.layer == "dpi"
                            and dec.strategy_id
                            and dec.strategy_id.strip().lower() != "auto_demotion"
                            else None
                        )
                        strategy_id = slot_sid or dec_dpi_sid or "dpi"
                else:
                    # Direct connection must never display a VPN node tag as strategy/route.
                    if strategy_id and (
                        strategy_id.lower() in ("vpn-select", "vpn-auto", "vpn-ai")
                        or any(str(ch).strip().lower() == strategy_id.lower() for ch in clash_chains if str(ch).strip().lower() not in ("direct", "direct-out"))
                    ):
                        strategy_id = None
                    row_route_disp = "direct"
            up_b = int(upload_bytes if upload_bytes is not None else (cmeta.get("upload_bytes") or 0))
            dn_b = int(download_bytes if download_bytes is not None else (cmeta.get("download_bytes") or 0))
            return {
                "process": proc_name,
                "pid": pid,
                "remote_ip": rip,
                "remote_port": rport,
                "remote": f"{rip}:{rport}",
                "protocol": proto,
                "socket_status": sock_status,
                "domain": display_domain,
                "matched_domain": matched_domain or "",
                "layer": layer,
                "effective_layer": eff_layer,
                "strategy_id": strategy_id,
                "clash_chains": clash_chains,
                "clash_rule": clash_rule,
                "clash_rule_payload": clash_rule_payload,
                "route_display": row_route_disp,
                "rule_display": row_rule_disp,
                "net_ip_display": row_net_ip_disp,
                "upload_bytes": up_b,
                "download_bytes": dn_b,
                "upload": up_b,
                "download": dn_b,
                "stall_age_sec": stall_age_sec if stall_age_sec is not None else cmeta.get("stall_age_sec"),
                "health": health,
                "active_healthy": is_healthy_conn,
                "has_decision": dec is not None,
                "decision_status": dec.status if dec is not None else "active",
            }

        conns = self._read_inet_connections()
        with self._lock:
            self._last_inet_conns = list(conns)
        seen_keys: set[tuple[str, str, int, str]] = set()
        rows_out: list[dict[str, Any]] = []

        for c in conns:
            raddr = getattr(c, "raddr", None)
            if not raddr:
                continue
            rip = str(getattr(raddr, "ip", None) or (raddr[0] if len(raddr) >= 1 else ""))
            rport = int(getattr(raddr, "port", None) or (raddr[1] if len(raddr) >= 2 else 0))
            if not rip or not _is_external_ip(rip) or rport <= 0:
                continue

            sock_status = str(getattr(c, "status", "") or "NONE")
            if sock_status in ("LISTEN", "CLOSE_WAIT", "TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK"):
                continue

            laddr = getattr(c, "laddr", None)
            lport = int(getattr(laddr, "port", 0) if laddr else 0)
            if is_probe_port(lport):
                continue

            pid = getattr(c, "pid", None)
            if pid is not None and pid == self_pid:
                continue
            proc_name = self._resolve_pid_name(pid)
            p_exe_chk = ""
            if pid is not None and pid > 0:
                try:
                    p_exe_chk, _ = self._resolve_pid_exe_and_parent(pid)
                except Exception:
                    p_exe_chk = ""
            if is_self_excluded_process(p_exe_chk or proc_name, pid=pid, self_exe_paths=self_exe_paths):
                continue
            if proc_name.lower() in _INTERNAL_PROXY_PROCESSES:
                continue

            sock_type = getattr(c, "type", socket.SOCK_STREAM)
            if sock_type == socket.SOCK_DGRAM:
                proto = "quic" if rport == 443 else "udp"
            else:
                proto = "tls" if rport in (443, 8443) else ("http" if rport == 80 else "tcp")

            dedup_key = (proc_name, rip, rport, proto)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            with self._lock:
                observed_host = self.ip_to_domain.get(rip)
            if is_self_excluded_host(rip, vpn_hosts, vpn_ips) or (
                observed_host and is_self_excluded_host(observed_host, vpn_hosts, vpn_ips)
            ):
                continue
            if not observed_host:
                self._schedule_rdns(rip)

            # Propagate Clash stall state onto deduped psutil rows so 16KB/Clash stalls aren't masked as ESTABLISHED
            t_proto = "udp" if proto in ("quic", "udp") else "tcp"
            ep_key = (rip, rport, t_proto)
            if ep_key in stalled_16kb_clash_endpoints:
                sock_status = "16KB_STALL"
            elif ep_key in stalled_clash_endpoints and sock_status != "SYN_SENT":
                sock_status = "STALLED"

            # Passively index process/domain into app graph (0 DB writes in steady state) & RAM failed-socket ring buffer
            if pid is not None and pid > 0:
                try:
                    p_exe, parent_exe = self._resolve_pid_exe_and_parent(pid)
                    if p_exe:
                        self.app_graph.observe_process(
                            storage,
                            p_exe,
                            parent_exe=parent_exe,
                            has_raw_sockets=(
                                (t_proto == "udp" and rport not in (53, 123, 137, 138, 1900, 5353, 5355))
                                or (t_proto == "tcp" and rport not in _WEB_PORTS and rport != 53)
                            ),
                        )
                        if observed_host:
                            self.app_graph.observe_domain(storage, p_exe, observed_host)
                        if sock_status in ("SYN_SENT", "STALLED", "16KB_STALL") or (rip, rport) in failed_endpoints:
                            self.app_graph.record_failed_socket(
                                p_exe,
                                observed_host or f"{rip}:{rport}",
                                sock_status.lower() if sock_status != "ESTABLISHED" else "dial_failed",
                            )
                except Exception:
                    pass

            rows_out.append(
                _build_conn_row(
                    proc_name=proc_name,
                    pid=pid,
                    rip=rip,
                    rport=rport,
                    proto=proto,
                    sock_status=sock_status,
                    observed_host=observed_host,
                )
            )

        for flow in clash_flows:
            dedup_key = (flow["process"], flow["rip"], flow["rport"], flow["proto"])
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            with self._lock:
                observed_host = flow["host"] or self.ip_to_domain.get(flow["rip"])
            if is_self_excluded_host(flow["rip"], vpn_hosts, vpn_ips) or (
                observed_host and is_self_excluded_host(observed_host, vpn_hosts, vpn_ips)
            ):
                continue
            if not observed_host:
                self._schedule_rdns(flow["rip"])

            sock_status = (
                "16KB_STALL"
                if flow.get("is_16kb_stall")
                else (
                    "STALLED"
                    if (flow["is_stalled"] or (flow["rip"], flow["rport"], flow["t_proto"]) in stalled_clash_endpoints)
                    else "ESTABLISHED"
                )
            )
            rows_out.append(
                _build_conn_row(
                    proc_name=flow["process"],
                    pid=None,
                    rip=flow["rip"],
                    rport=flow["rport"],
                    proto=flow["proto"],
                    sock_status=sock_status,
                    observed_host=observed_host,
                    active_healthy=bool(flow.get("is_healthy")),
                    upload_bytes=flow.get("upload_bytes"),
                    download_bytes=flow.get("download_bytes"),
                    stall_age_sec=flow.get("stall_age_sec"),
                )
            )

        # Mix recent RAM failed-socket events (window=30s) so short-lived raw/non-web TCP failures don't vanish between ticks
        existing_row_keys = {
            (str(r.get("process") or "").lower(), str(r.get("remote") or "").lower())
            for r in rows_out
        }
        existing_dom_keys = {
            (str(r.get("process") or "").lower(), str(r.get("domain") or "").lower())
            for r in rows_out
            if r.get("domain") and r.get("domain") != "—"
        }
        for ev in self.app_graph.get_recent_failed_sockets(window_sec=30.0):
            ev_exe = str(ev.get("exe_path") or "").strip()
            ev_proc = Path(ev_exe.replace("\\", "/")).name if ev_exe else "unknown"
            if is_self_excluded_process(ev_exe or ev_proc):
                continue
            ev_target = str(ev.get("target") or "").strip().lower()
            if not ev_target:
                continue
            host_part = ev_target.rsplit(":", 1)[0] if ":" in ev_target and ev_target.count(":") == 1 else ev_target
            if is_self_excluded_host(host_part, vpn_hosts, vpn_ips):
                continue
            if (ev_proc.lower(), ev_target) in existing_row_keys or (ev_proc.lower(), host_part) in existing_dom_keys:
                continue
            rip_s, rport_s = "", 0
            if ":" in ev_target and ev_target.count(":") == 1:
                h_s, p_s = ev_target.rsplit(":", 1)
                if p_s.isdigit():
                    rip_s, rport_s = h_s, int(p_s)
            is_ip_t = _is_ip_literal(host_part)
            dom_s = "—" if is_ip_t else host_part
            proto_s = "tls" if rport_s in (443, 8443) else ("http" if rport_s == 80 else "tcp")
            m_dom, m_dec = _match_decision_domain(None if is_ip_t else dom_s, decisions_map)
            rows_out.append(
                {
                    "process": ev_proc,
                    "pid": None,
                    "remote_ip": rip_s,
                    "remote_port": rport_s,
                    "remote": ev_target if is_ip_t else f"{rip_s}:{rport_s}" if rip_s else ev_target,
                    "protocol": proto_s,
                    "socket_status": str(ev.get("error") or "failed").upper(),
                    "domain": dom_s,
                    "matched_domain": m_dom or "",
                    "layer": m_dec.layer if m_dec is not None else "direct",
                    "strategy_id": m_dec.strategy_id if m_dec is not None else None,
                    "health": "needs_fix",
                    "active_healthy": False,
                    "has_decision": m_dec is not None,
                    "decision_status": m_dec.status if m_dec is not None else "active",
                    "upload_bytes": 0,
                    "download_bytes": 0,
                    "source": "failed_socket_ring",
                }
            )
            existing_row_keys.add((ev_proc.lower(), ev_target))

        health_order = {"needs_fix": 0, "protected": 1, "direct": 2}
        rows_out.sort(key=lambda r: (health_order.get(r["health"], 9), r["process"].lower(), r["domain"]))
        with self._lock:
            self._conn_byte_snapshots = new_byte_snapshots
            self._last_stalled_direct_procs = {k: dict(v) for k, v in stalled_direct_procs.items()}
            self._last_stalled_vpn_flows = stalled_vpn_flows
            while self._vpn_stall_events and (scan_now - self._vpn_stall_events[0][0]) > 30.0:
                self._vpn_stall_events.popleft()
            self._vpn_stall_events.extend(stalled_vpn_tick)
            self._last_scan = (time.monotonic(), resolved_key, [dict(r) for r in rows_out])
        return rows_out

    def record_event(self, domain: str, process: str, action: str, layer: str, strategy_id: str | None) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self.recent_events.appendleft(
                {
                    "timestamp": stamp,
                    "domain": domain,
                    "process": process,
                    "action": action,
                    "layer": layer,
                    "strategy_id": strategy_id,
                }
            )

    def _collect_fix_candidates(
        self,
        connections: list[dict[str, Any]],
        logs_dir: Path,
        max_domains: int,
        protected_domains: set[str] | None = None,
        vpn_processes: list[str] | None = None,
        vpn_server_hosts: set[str] | None = None,
    ) -> list[tuple[str, str, str]]:
        """Return list of (domain, process_name, reason) eligible for real-time healing."""
        now = time.monotonic()
        candidates: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        prot = protected_domains or set()
        vpn_hosts = {
            h.strip().lower().rstrip(".")
            for h in (vpn_server_hosts or ())
            if h and h.strip() and not _is_ip_literal(h.strip())
        }
        vpn_ips = {
            h.strip().lower().strip("[]")
            for h in (vpn_server_hosts or ())
            if h and h.strip() and _is_ip_literal(h.strip())
        }

        def _is_vpn_host(domain: str) -> bool:
            return is_self_excluded_host(domain, vpn_hosts, vpn_ips)

        with self._lock:
            cooldowns = dict(self.cooldown_until)

        needs_fix_domains = {
            str(c.get("domain") or "").lower()
            for c in connections
            if c.get("domain") and c.get("domain") != "—" and c.get("health") == "needs_fix"
        }
        active_healthy_domains = {
            str(c.get("domain") or "").lower()
            for c in connections
            if c.get("domain")
            and c.get("domain") != "—"
            and c.get("health") != "needs_fix"
            and bool(c.get("active_healthy"))
        } - needs_fix_domains
        healthy_domains = {
            str(c.get("domain") or "").lower()
            for c in connections
            if c.get("domain")
            and c.get("domain") != "—"
            and c.get("health") != "needs_fix"
            and (c.get("active_healthy") or c.get("socket_status") == "ESTABLISHED")
        } - needs_fix_domains

        vpn_proc_set = {str(p or "").strip().lower() for p in (vpn_processes or ()) if str(p or "").strip()}
        now_clk = float(self._clock_fn())
        with self._lock:
            for h_dom in healthy_domains:
                self._stall_first_seen.pop(h_dom, None)
            for k in [k for k, ts in self._stall_first_seen.items() if (now_clk - ts) > 300.0]:
                self._stall_first_seen.pop(k, None)
        ordered_conns = sorted(
            connections,
            key=lambda c: 0 if not c.get("has_decision") else 1,
        )
        for conn in ordered_conns:
            dom = str(conn.get("domain") or "")
            proc_name = str(conn.get("process") or "")
            proc_low = Path(proc_name.replace("\\", "/")).name.strip().lower()
            proto_val = str(conn.get("protocol") or "").lower()
            try:
                rport_val = int(conn.get("remote_port") or 0)
            except (TypeError, ValueError):
                rport_val = 0
            is_web_tcp = (not proto_val or proto_val in ("tls", "http")) and (rport_val == 0 or rport_val in _WEB_PORTS)
            if (
                conn.get("layer") == "unlocker"
                or conn.get("health") != "needs_fix"
                or (proto_val and proto_val not in ("tls", "http"))
                or (rport_val > 0 and rport_val not in _WEB_PORTS)
                or is_self_excluded_process(proc_name)
                or (proc_low and proc_low in vpn_proc_set)
                or (is_game_process(proc_name) and not is_web_tcp)
                or not dom
                or dom == "—"
                or _is_ru_auto_heal_excluded(dom)
                or _is_rdns_ptr_hostname(dom)
                or _is_telemetry_noise_domain(dom)
                or _is_vpn_host(dom)
                or is_self_excluded_host(str(conn.get("remote_ip") or ""), vpn_hosts, vpn_ips)
                or self.unanswered_watch.is_ip_closed(str(conn.get("remote_ip") or ""))
                or dom.lower() in healthy_domains
            ):
                continue
            if dom in seen or max(cooldowns.get(dom, 0.0), cooldowns.get(dom.lower(), 0.0)) > now:
                continue
            seen.add(dom)
            sock_st = str(conn.get("socket_status") or "")
            if sock_st == "SYN_SENT":
                reason = "SYN_SENT stall"
            elif sock_st == "16KB_STALL":
                reason = "16kb_stall"
            elif sock_st == "STALLED":
                reason = "0B_stall"
            else:
                reason = "degraded/unprotected"
            if sock_st in ("16KB_STALL", "STALLED", "SYN_SENT"):
                try:
                    s_age = max(0.0, float(conn.get("stall_age_sec") or 0.0))
                except (TypeError, ValueError):
                    s_age = 0.0
                with self._lock:
                    self._stall_first_seen.setdefault(dom.lower(), now_clk - s_age)
            candidates.append((dom, str(conn.get("process") or "system"), reason))
            if len(candidates) >= max_domains:
                return candidates

        for rot in reversed(parse_circular_rotations(_tail_text(resolve_winws2_log_path(logs_dir), max_bytes=131072))):
            dom = str(rot.get("domain") or "").lower()
            if (
                not dom
                or dom in seen
                or dom in active_healthy_domains
                or max(cooldowns.get(dom, 0.0), cooldowns.get(dom.lower(), 0.0)) > now
                or _is_rdns_ptr_hostname(dom)
                or _is_telemetry_noise_domain(dom)
                or _is_vpn_host(dom)
            ):
                continue
            if any(dom == pd or dom.endswith("." + pd) for pd in prot):
                continue
            seen.add(dom)
            candidates.append((dom, "winws2", f"circular strategy={rot.get('strategy')}"))
            if len(candidates) >= max_domains:
                break

        if len(candidates) < max_domains:
            sb_tail = _tail_text(logs_dir / "sing-box.log", max_bytes=65536)
            for target in _parse_singbox_failed_targets(sb_tail):
                if _is_ip_literal(target):
                    with self._lock:
                        dom = str(self.ip_to_domain.get(target) or "").lower().strip(".")
                else:
                    dom = target.lower().strip(".")
                if (
                    not dom
                    or dom in seen
                    or dom in active_healthy_domains
                    or max(cooldowns.get(dom, 0.0), cooldowns.get(dom.lower(), 0.0)) > now
                    or _is_rdns_ptr_hostname(dom)
                    or _is_telemetry_noise_domain(dom)
                    or _is_vpn_host(dom)
                ):
                    continue
                if any(dom == pd or dom.endswith("." + pd) for pd in prot):
                    continue
                seen.add(dom)
                candidates.append((dom, "sing-box", "sing-box error"))
                if len(candidates) >= max_domains:
                    break
        return candidates

    async def auto_heal_connections(
        self,
        backend: Any,
        max_domains_per_tick: int = 2,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """Scan live connections and automatically diagnose + assign working strategies for broken domains."""
        logs_dir = Path(backend.logs_dir)
        hosts_path = getattr(backend, "hosts_path", None)
        clash_client = None
        if hasattr(backend, "_collect_processes_state") and hasattr(backend, "clash_api"):
            try:
                proc_state = backend._collect_processes_state()
                if bool((proc_state.get("sing-box") or {}).get("running")):
                    clash_client = backend.clash_api
            except Exception:  # noqa: BLE001
                clash_client = None

        storage = Storage(backend.db_path)
        shared_clash_conns: list[dict[str, Any]] | None = None
        if clash_client is not None:
            try:
                conn_payload = clash_client.get_connections_sync()
                raw_c = (conn_payload.get("connections") or []) if isinstance(conn_payload, dict) else []
                shared_clash_conns = [c for c in raw_c if isinstance(c, dict)]
            except Exception:  # noqa: BLE001
                shared_clash_conns = []
        try:
            net_key, _, _, _ = backend._resolve_network_info(storage)
            active_preset_id = storage.get_setting("active_zapret_preset_id", "auto").strip()
            guard = build_unlocker_protection_context(storage=storage, hosts_path=hosts_path)
            connections = self.scan_active_connections(
                storage,
                logs_dir,
                net_key=net_key,
                hosts_path=hosts_path,
                clash_client=None,
                clash_connections=shared_clash_conns if shared_clash_conns is not None else [],
            )
            now_mono = float(self._clock_fn())
            with self._lock:
                while self._vpn_stall_events and (now_mono - self._vpn_stall_events[0][0]) > 30.0:
                    self._vpn_stall_events.popleft()
                vpn_stall_events = list(self._vpn_stall_events)
                vpn_stalls = self._last_stalled_vpn_flows
            if callable(getattr(backend, "notify_active_vpn_stalls", None)):
                try:
                    if vpn_stall_events:
                        distinct_hosts = sorted({h for _, h in vpn_stall_events})
                        if len(vpn_stall_events) >= 3:
                            backend.notify_active_vpn_stalls(
                                len(vpn_stall_events),
                                hosts=distinct_hosts,
                                debounce_sec=2.5,
                            )
                    elif vpn_stalls >= 2:
                        backend.notify_active_vpn_stalls(vpn_stalls, debounce_sec=2.5)
                except Exception:
                    pass
            # When the user activated a fixed working Zapret2 preset, do NOT spin the DPI orchestrator
            # or overwrite/reload winws2 — just return live connections for monitoring!
            if active_preset_id and active_preset_id != "auto":
                with self._lock:
                    events = list(self.recent_events)
                return {"connections": connections, "healed": [], "events": events, "preset_locked": True}
            raw_vpn_procs = storage.get_setting(f"vpn_processes:{net_key}", "")
            if not raw_vpn_procs:
                raw_vpn_procs = storage.get_setting("vpn_processes", "")
            vpn_procs = parse_process_list(raw_vpn_procs)
            try:
                for app_row in (*storage.get_vpn_apps(), *storage.get_tcp_vpn_apps()):
                    base = Path(str(app_row.get("exe_path") or "").replace("\\", "/")).name.strip()
                    if base and base.lower() not in {p.lower() for p in vpn_procs}:
                        vpn_procs.append(base)
                _bm_alert = storage.get_bundle_modes(net_key)
                _alert_bids = {
                    bid
                    for bid, rec in _bm_alert.items()
                    if str(rec.get("mode") or "").lower() in ("vpn", "tcp_vpn_udp_direct")
                }
                if _alert_bids:
                    from netdoctor.core.bundles import compile_bundle_rules, load_bundles

                    _ab = compile_bundle_rules(
                        [b for b in load_bundles(storage=storage) if b.id in _alert_bids],
                        _bm_alert,
                    )
                    for proc in (*(_ab.get("vpn_processes") or ()), *(_ab.get("tcp_vpn_processes") or ())):
                        if proc and proc.lower() not in {p.lower() for p in vpn_procs}:
                            vpn_procs.append(proc)
            except Exception:
                pass
            is_dpi_only = storage.get_setting("stack_mode", "hybrid").strip().lower() == "dpi_only"
            has_real_vpn = (not is_dpi_only) and storage.has_usable_vpn()
            default_policy_action = "direct" if is_dpi_only else "vpn"
            default_auto_escalate = True
            try:
                from netdoctor.core.policy_engine import PolicyEngine

                _dp = PolicyEngine(storage).get_default_policy()
                default_policy_action = _dp.action
                default_auto_escalate = _dp.auto_escalate
            except Exception:  # noqa: BLE001
                pass
            if default_policy_action == "direct" and not default_auto_escalate:
                return {
                    "ok": True,
                    "fixed": [],
                    "candidates": 0,
                    "auto_escalate_disabled": True,
                    "offload_events": [],
                }
            can_dns_bypass = True
            offload_events: list[dict[str, Any]] = []
            if has_real_vpn and shared_clash_conns:
                try:
                    self.offload_manager._clock_fn = self._clock_fn
                    offload_events.extend(
                        await self.offload_manager.evaluate_canaries_async(
                            shared_clash_conns, backend, storage, net_key, now=now_mono
                        )
                    )
                    offload_enabled = VpnToDpiOffloadManager.is_enabled(storage)
                    heavy_targets = (
                        self.offload_manager.record_vpn_connections(
                            shared_clash_conns, now=now_mono
                        )
                        if offload_enabled
                        else []
                    )
                    if offload_enabled and heavy_targets and _is_admin():
                        prof = storage.get_network_profile(net_key)
                        best_tls = str((prof or {}).get("best_tls_strategy") or "").strip()
                        if not best_tls and hasattr(backend, "select_speculative_dpi_preset"):
                            best_tls = str(backend.select_speculative_dpi_preset(storage=storage, net_key=net_key) or "").strip()
                        off_res = await self.offload_manager.execute_atomic_offload(
                            heavy_targets[0], best_tls or None, backend, storage, net_key, now=now_mono
                        )
                        offload_events.append(off_res)
                        if off_res.get("ok"):
                            self.record_event(
                                heavy_targets[0].domains[0],
                                "auto-offload",
                                "vpn_to_dpi_canary",
                                "dpi",
                                str(off_res.get("strategy_id") or best_tls),
                            )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("VPN->DPI offload tick failed: %s", exc, exc_info=True)
            from netdoctor.self_exclusion import collect_vpn_infrastructure_domains as _collect_vpn_infra

            _raw_nodes = storage.get_all_subscription_nodes()
            _subs = storage.get_subscriptions() if hasattr(storage, "get_subscriptions") else ()
            vpn_hosts_set = _collect_vpn_infra(_raw_nodes, _subs)
            _, vpn_ips_set = extract_vpn_node_targets(_raw_nodes)
            vpn_server_hosts = vpn_hosts_set | vpn_ips_set

            # UnansweredWatch: detect TCP IP-blocks (SYN_SENT / 0B TCP >= 7s)
            uw_healed: list[dict[str, Any]] = []
            uw_changed_vpn = False
            self.unanswered_watch._clock_fn = self._clock_fn
            with self._lock:
                inet_snap = list(self._last_inet_conns)
                ip_dom_snap = dict(self.ip_to_domain)
            uw_res = self.unanswered_watch.observe_tick(
                inet_snap,
                shared_clash_conns if shared_clash_conns is not None else [],
                ip_dom_snap,
                vpn_ips=vpn_ips_set,
                now=now_mono,
            )
            if uw_res.get("confirmed"):
                uw_pinned = storage.get_pinned_domains(net_key)
                uw_decisions = {
                    (d.domain.lower(), d.protocol): d for d in storage.get_decisions(net_key, active_only=False)
                }
                for uw_ip, uw_dom, uw_elapsed in uw_res["confirmed"]:
                    uw_low = uw_dom.lower().strip(".")
                    if _is_ru_auto_heal_excluded(uw_low):
                        continue
                    uw_etld = normalize_domain_etld1(uw_low)
                    uw_ex = uw_decisions.get((uw_low, Protocol.TLS)) or uw_decisions.get((uw_etld, Protocol.TLS))
                    if (
                        any(uw_low == p or uw_low.endswith("." + p) for p in uw_pinned)
                        or (uw_ex is not None and getattr(uw_ex, "pinned", False))
                    ):
                        continue
                    if not is_dpi_only and has_real_vpn:
                        if uw_ex is not None and uw_ex.status == "active" and uw_ex.layer == "vpn":
                            continue
                        uw_dec = Decision(
                            network_key=net_key,
                            domain=uw_low,
                            protocol=Protocol.TLS,
                            layer="vpn",
                            strategy_id="vpn-select",
                            status="active",
                            consecutive_fails=0,
                        )
                        storage.save_decision(uw_dec)
                        storage.save_verdict(
                            net_key,
                            DiagnosticReport(
                                domain=uw_low,
                                network={"network_key": net_key},
                                probes=ProbesSummary(
                                    tcp=TcpProbeResult(result="timeout", target_ip=uw_ip)
                                ),
                                verdicts=[VerdictClass.IP_BLOCK],
                                confidence=0.9,
                                recommended=[RecommendedAction(layer="vpn", action="vpn-select")],
                            ),
                            protocol=Protocol.TLS,
                        )
                        try:
                            storage.record_domain_test(
                                net_key,
                                uw_low,
                                ok=False,
                                layer="vpn",
                                stage="syn_timeout",
                                error=f"ip_block: SYN_SENT >= {uw_elapsed:.1f}s ({uw_ip}) -> VPN",
                            )
                        except Exception:
                            pass
                        with self._lock:
                            self.cooldown_until[uw_low] = now_mono + 60.0
                            self.auto_healed_count += 1
                        self.record_event(
                            uw_low,
                            "unanswered-watch",
                            f"IP-блок (SYN_SENT {uw_elapsed:.1f}s) -> vpn/vpn-select",
                            "vpn",
                            "vpn-select",
                        )
                        uw_healed.append(
                            {
                                "domain": uw_low,
                                "process": "unanswered-watch",
                                "layer": "vpn",
                                "strategy_id": "vpn-select",
                                "reason": "ip_block",
                            }
                        )
                        uw_changed_vpn = True
                    else:
                        if self.unanswered_watch.is_ip_closed(uw_ip, now=now_mono):
                            continue
                        self.unanswered_watch.mark_ip_closed(
                            uw_ip,
                            domain=uw_low,
                            ttl_sec=self.unanswered_watch.CLOSED_IP_TTL_SEC,
                            now=now_mono,
                        )
                        storage.save_verdict(
                            net_key,
                            DiagnosticReport(
                                domain=uw_low,
                                network={"network_key": net_key},
                                probes=ProbesSummary(
                                    tcp=TcpProbeResult(result="timeout", target_ip=uw_ip)
                                ),
                                verdicts=[VerdictClass.IP_BLOCK],
                                confidence=0.9,
                                recommended=[RecommendedAction(layer="direct", action="needs_vpn")],
                            ),
                            protocol=Protocol.TLS,
                        )
                        try:
                            storage.record_domain_test(
                                net_key,
                                uw_low,
                                ok=False,
                                layer="direct",
                                stage="ip_block",
                                error=f"ip_block: SYN_SENT >= {uw_elapsed:.1f}s ({uw_ip}) — needs_vpn",
                            )
                        except Exception:
                            pass
                        with self._lock:
                            self.cooldown_until[uw_low] = now_mono + self.unanswered_watch.CLOSED_IP_TTL_SEC
                        self.record_event(
                            uw_low,
                            "unanswered-watch",
                            f"IP-блок ({uw_ip}, SYN_SENT {uw_elapsed:.1f}s) — нужен VPN",
                            "direct",
                            "needs_vpn",
                        )

            candidates = self._collect_fix_candidates(
                connections,
                logs_dir,
                max_domains_per_tick,
                protected_domains=set(guard["domains"]) if guard["enabled"] else None,
                vpn_processes=vpn_procs,
                vpn_server_hosts=vpn_server_hosts,
            )
            bundle_alerts: list[tuple[str, str, bool]] = []
            prot_low = {p.lower() for p in guard["processes"]} if guard["enabled"] else set()
            vpn_low = {p.lower() for p in vpn_procs}
            from netdoctor.core.bundles import KERNEL_ANTICHEAT_PROCESSES_LOW, load_bundles as _load_b_alerts, match_process_to_bundle as _match_b_alerts

            _direct_mode_low: set[str] = set(KERNEL_ANTICHEAT_PROCESSES_LOW)
            try:
                for app_row in storage.get_direct_apps():
                    bn = Path(str(app_row.get("exe_path") or "").strip().replace("\\", "/")).name.lower()
                    if bn:
                        _direct_mode_low.add(bn)
            except Exception:
                pass
            _all_b_alerts = _load_b_alerts(storage=storage)
            _bm_for_alerts = storage.get_bundle_modes(net_key)
            for _b in _all_b_alerts:
                _rec = _bm_for_alerts.get(_b.id) or {}
                if str(_rec.get("mode") or _b.default_mode or "direct_clean").lower() == "direct_clean" and bool(_rec.get("pinned")):
                    _direct_mode_low.update(p.lower() for p in _b.processes if p)

            with self._lock:
                proc_stats = dict(self._last_stalled_direct_procs)
                optout = set(self._manual_vpn_proc_optout)
                for p_name, counts in proc_stats.items():
                    low = p_name.lower()
                    if (
                        not low
                        or low == "system"
                        or low in _NON_AUTO_VPN_PROCESSES
                        or low in _INTERNAL_PROXY_PROCESSES
                        or low in prot_low
                        or low in vpn_low
                        or low in optout
                        or low in _direct_mode_low
                    ):
                        continue
                    matched_b_al = _match_b_alerts(p_name, _all_b_alerts)
                    healthy_udp = int(counts.get("healthy_udp", 0) or 0)
                    healthy_tcp = int(counts.get("healthy_tcp", 0) or 0)
                    healthy_any = int(counts.get("healthy", 0) or 0)
                    stalled_16kb = int(counts.get("stalled_16kb", 0) or 0)
                    eff_stalled = int(counts.get("stalled", 0) or 0)
                    # Suppress false Steam/game alerts when live UDP or TCP traffic is healthy.
                    if matched_b_al is not None and matched_b_al.coupling == "storefront" and (healthy_any > 0 or healthy_tcp > 0 or healthy_udp > 0) and stalled_16kb == 0:
                        self._proc_stall_strikes.pop(low, None)
                        continue
                    hard_stall = stalled_16kb > 0
                    if (healthy_any > 0 or healthy_udp > 0 or healthy_tcp > 0) and not hard_stall:
                        self._proc_stall_strikes.pop(low, None)
                    elif eff_stalled >= 1:
                        strikes = self._proc_stall_strikes.get(low, 0) + 1
                        if eff_stalled >= 2 or strikes >= 2:
                            self._proc_stall_strikes.pop(low, None)
                            if low not in self._emitted_bundle_alerts:
                                self._emitted_bundle_alerts.add(low)
                                bundle_alerts.append((p_name, low, stalled_16kb > 0))
                        else:
                            self._proc_stall_strikes[low] = strikes
        finally:
            storage.close()

        for proc_name, low, is_16kb_proc in bundle_alerts:
            bundle_label = proc_name
            bundle_id = ""
            try:
                from netdoctor.core.bundles import load_bundles, match_process_to_bundle

                matched_b = match_process_to_bundle(proc_name, load_bundles())
                if matched_b is not None:
                    bundle_label = matched_b.name
                    bundle_id = matched_b.id
            except Exception:
                pass
            if is_16kb_proc:
                msg = f"У {bundle_label} обрыв TCP (~16 КБ / Cloudflare ТСПУ) — перевести на VPN?"
            else:
                msg = f"У {bundle_label} проблемы со связью — подобрать другой маршрут?"
            self.record_event(bundle_id or proc_name, proc_name, msg, "recommend", bundle_id or "bundle_issue")
            with self._lock:
                self.pending_bundle_alerts.append(
                    {
                        "bundle_id": bundle_id,
                        "bundle_name": bundle_label,
                        "process": proc_name,
                        "stalled_16kb": is_16kb_proc,
                        "message": msg,
                    }
                )

        healed: list[dict[str, Any]] = list(uw_healed)
        if uw_changed_vpn:
            self.invalidate_scan_cache()
            if hasattr(backend, "sync_rulesets_live"):
                try:
                    backend.sync_rulesets_live()
                except Exception:  # noqa: BLE001
                    pass
            elif hasattr(backend, "trigger_apply_configs"):
                try:
                    backend.trigger_apply_configs()
                except Exception:  # noqa: BLE001
                    pass
        if not candidates:
            with self._lock:
                was_down = self._was_internet_down
            if was_down:
                await self.check_local_internet_health(timeout=min(timeout, 1.5))
                if self.consume_internet_recovered() and callable(getattr(backend, "on_internet_recovered", None)):
                    try:
                        backend.on_internet_recovered()
                    except Exception:
                        pass
            with self._lock:
                events = list(self.recent_events)
            return {"connections": connections, "healed": healed, "events": events}

        if not await self.check_local_internet_health(timeout=min(timeout, 1.5)):
            with self._lock:
                events = list(self.recent_events)
            return {
                "connections": connections,
                "healed": [],
                "events": events,
                "reload_deferred": [],
                "local_internet_down": True,
            }
        if self.consume_internet_recovered() and callable(getattr(backend, "on_internet_recovered", None)):
            try:
                backend.on_internet_recovered()
            except Exception:
                pass

        bypass = detect_bypass_active()
        any_saved = False
        dpi_or_vpn_changed = False
        winws2_changed = False
        singbox_changed = False
        has_new_domain = False
        bypass_fell = not bypass

        if candidates:
            net = await detect_network_fingerprint(timeout=timeout)

            # Load DB state and filter pinned domains BEFORE awaiting network probes concurrently
            storage = Storage(backend.db_path)
            try:
                net_key = storage.upsert_network(net)
                backend._seed_default_strategies(storage)
                strategy_pool = storage.get_strategies()
                is_dpi_only = storage.get_setting("stack_mode", "hybrid").strip().lower() == "dpi_only"
                has_real_vpn = (not is_dpi_only) and storage.has_usable_vpn()
                can_dns_bypass = True
                active_decisions = {
                    (d.domain.lower(), d.protocol): d for d in storage.get_decisions(net_key, active_only=False)
                }
                pinned_domains = storage.get_pinned_domains(net_key)
            finally:
                storage.close()

            def _is_domain_pinned(dom_raw: str) -> bool:
                low = dom_raw.lower().strip(".")
                if not low or not pinned_domains:
                    return False
                return any(low == p or low.endswith("." + p) for p in pinned_domains)

            eligible: list[tuple[str, str, str, Decision | None]] = []
            now_cd = float(self._clock_fn())
            with self._lock:
                for dom, proc_name, reason in candidates:
                    existing = (
                        active_decisions.get((dom.lower(), Protocol.TLS))
                        or active_decisions.get((normalize_domain_etld1(dom), Protocol.TLS))
                    )
                    if _is_domain_pinned(dom) or (existing is not None and getattr(existing, "pinned", False)):
                        # User explicitly pinned this working rule — never churn it automatically!
                        continue
                    if existing is not None and existing.status == "active" and existing.layer == "vpn":
                        dom_low = dom.lower()
                        cnt = self.domain_fail_counts.get(dom_low, 0) + 1
                        self.domain_fail_counts[dom_low] = cnt
                        cd_s = min(600.0, 60.0 * (2 ** min(cnt - 1, 4)))
                        self.cooldown_until[dom] = now_cd + cd_s
                        self.cooldown_until[dom_low] = now_cd + cd_s
                        self.fail_strikes.pop(dom_low, None)
                        continue
                    eligible.append((dom, proc_name, reason, existing))
                self._prune_caches_locked(now_cd)

            if eligible:
                procs_pre = backend._collect_processes_state() if hasattr(backend, "_collect_processes_state") else {}
                winws_running_pre = bool(
                    (procs_pre.get("winws2-tcp") or {}).get("running")
                    or (procs_pre.get("winws2-udp") or {}).get("running")
                    or (procs_pre.get("winws2") or {}).get("running")
                )

                def _reload_winws2_now() -> dict[str, Any]:
                    if hasattr(backend, "reload_winws2_if_changed"):
                        res = backend.reload_winws2_if_changed(min_interval_sec=0.0, defer_if_active=bool(bypass))
                        return res if isinstance(res, dict) else {"ok": True}
                    if hasattr(backend, "reload_winws2"):
                        res = backend.reload_winws2()
                        return res if isinstance(res, dict) else {"ok": True}
                    if hasattr(backend, "trigger_apply_configs"):
                        backend.trigger_apply_configs()
                    return {"ok": True}

                pre_excluded_for_direct: set[str] = set()
                use_patched_probes = run_domain_probes is not _ORIG_RUN_DOMAIN_PROBES
                ordered_tls_ids = [s.id for s in _ordered_pool(strategy_pool, Protocol.TLS) if s.args_template]
                sem = asyncio.Semaphore(3)
                direct_reload_lock = asyncio.Lock()

                def _set_post_cooldown(domain_key: str, ex_dec: Decision | None) -> None:
                    if ex_dec is None:
                        cd_s = min(self.cooldown_sec, 4.0)
                    else:
                        prev_f = ex_dec.consecutive_fails
                        cd_s = min(300.0, self.cooldown_sec * (2 ** min(max(prev_f, 0), 4)))
                    with self._lock:
                        self.cooldown_until[domain_key] = float(self._clock_fn()) + cd_s

                async def _heal_one(dom: str, proc_name: str, reason: str, existing: Decision | None) -> None:
                    nonlocal any_saved, dpi_or_vpn_changed, winws2_changed, singbox_changed, has_new_domain, bypass_fell
                    async with sem:
                        if is_self_excluded_host(dom, vpn_hosts_set, vpn_ips_set) or (
                            is_self_excluded_process(proc_name) and reason != "sing-box error"
                        ):
                            return
                        dom_low = dom.strip().lower()
                        probe_host = resolve_probe_host(dom, decision=existing)
                        probes = (
                            await run_domain_probes(probe_host, timeout=timeout)
                            if use_patched_probes
                            else await run_fast_triage_probes(dom, probe_host=probe_host, timeout=min(float(timeout), 1.5))
                        )
                        if existing is None and probes.tcp.result == "refused":
                            return
                        if probes.dns.system != "ok" and probes.dns.doh != "ok" and probe_host == dom_low:
                            return

                        report = classify_probes(domain=dom, probes=probes, network=net, bypass_active=bypass)
                        probe_failed = any(
                            v in report.verdicts
                            for v in (
                                VerdictClass.SNI_DPI,
                                VerdictClass.THROTTLE,
                                VerdictClass.IP_BLOCK,
                                VerdictClass.DNS_POISON,
                                VerdictClass.GEO_BLOCK,
                                VerdictClass.PROTOCOL_BLOCK,
                                VerdictClass.UNKNOWN,
                            )
                        )
                        reason_low = reason.lower()
                        is_16kb_reason = "16kb" in reason_low
                        is_0b_reason = "0b_stall" in reason_low or "clash stall" in reason_low
                        is_hard_stall = is_16kb_reason or is_0b_reason
                        if (
                            is_16kb_reason
                            and not probe_failed
                            and getattr(probes.stall, "result", "") == "ok"
                            and int(getattr(probes.stall, "bytes_read", 0) or 0) < 65536
                        ):
                            report.verdicts.append(VerdictClass.THROTTLE)
                            probe_failed = True
                        if not probe_failed:
                            with self._lock:
                                self.fail_strikes.pop(dom_low, None)
                                self.domain_fail_counts.pop(dom_low, None)
                            return

                        # Never rely on a warm positive internet-health cache before counting strikes or mutating DB.
                        if not await self.check_local_internet_health(
                            timeout=min(timeout, 1.5),
                            bypass_positive_cache=True,
                        ):
                            return

                        etld_dom = normalize_domain_etld1(dom_low)
                        preserve_sub = bool(
                            dom_low != etld_dom
                            and existing is not None
                            and existing.domain.lower() == etld_dom
                        )

                        # New domains, host-specific subdomain overrides, and confirmed hard stalls in dpi_only heal immediately;
                        # existing active decisions use 2-strike FSM (fast 2.0s window for hard stalls in hybrid, 15.0s otherwise).
                        if existing is not None and not preserve_sub and not (is_hard_stall and is_dpi_only):
                            min_win = self._fast_stall_strike_min_window_sec if is_hard_stall else self._strike_min_window_sec
                            now_st = float(self._clock_fn())
                            with self._lock:
                                prev_strike = self.fail_strikes.get(dom_low)
                                if prev_strike is None or (now_st - prev_strike[1]) > self._strike_max_window_sec:
                                    self.fail_strikes[dom_low] = (1, now_st, now_st)
                                    return
                                cnt, first_ts_s, _last_ts = prev_strike
                                if (now_st - first_ts_s) < min_win:
                                    self.fail_strikes[dom_low] = (cnt, first_ts_s, now_st)
                                    return
                                new_cnt = cnt + 1
                                self.fail_strikes[dom_low] = (new_cnt, first_ts_s, now_st)
                                if new_cnt < 2:
                                    return

                        now_trig = float(self._clock_fn())
                        with self._lock:
                            first_ts = self._stall_first_seen.pop(dom_low, None)
                        reaction_sec = max(0.0, now_trig - first_ts) if first_ts is not None else 0.0
                        reason_tag = "16kb_stall" if is_16kb_reason else ("0B_stall" if is_0b_reason else reason)
                        logger.info(
                            "auto_heal trigger: domain=%s reason=%s reaction=%.2fs mode=%s proc=%s",
                            dom,
                            reason_tag,
                            reaction_sec,
                            "dpi_only" if is_dpi_only else "hybrid",
                            proc_name,
                        )

                        ip = probes.tcp.target_ip or (
                            probes.dns.doh_ips[0]
                            if probes.dns.doh_ips
                            else (probes.dns.system_ips[0] if probes.dns.system_ips else "")
                        )

                        tls_state = getattr(probes.tls, "real_sni", "")
                        if ip and tls_state in ("cert_mismatch", "reset", "timeout") and (
                            tls_state == "cert_mismatch"
                            or self.domain_fail_counts.get(dom_low, 0) >= 1
                            or existing is not None
                        ):
                            try:
                                cert_chk = await check_tls_certificate_and_dns_stub(
                                    probe_host, ip, timeout=min(float(timeout), 2.0)
                                )
                            except Exception:  # noqa: BLE001
                                cert_chk = {"ok": True, "stage": "ok"}
                            c_stage = str(cert_chk.get("stage") or "ok")
                            if c_stage in ("dns_stub", "cert_mismatch", "russian_trusted_ca", "isp_stub_cert"):
                                c_err = str(cert_chk.get("error") or c_stage)
                                st_cert = Storage(backend.db_path)
                                try:
                                    st_cert.save_verdict(
                                        net_key,
                                        build_empirical_verdict_report(
                                            dom,
                                            probes,
                                            [VerdictClass.DNS_POISON if c_stage == "dns_stub" else VerdictClass.UNKNOWN],
                                            recommended_layer="direct",
                                            recommended_action=c_stage,
                                            network=net,
                                            bypass_active=bypass,
                                        ),
                                        protocol=Protocol.TLS,
                                    )
                                    st_cert.record_domain_test(
                                        net_key,
                                        dom,
                                        ok=False,
                                        layer=existing.layer if existing is not None else "direct",
                                        stage=c_stage,
                                        error=c_err,
                                    )
                                finally:
                                    st_cert.close()
                                self.record_event(dom, proc_name, f"Заглушка/сертификат ({c_stage})", "direct", None)
                                _set_post_cooldown(dom, existing)
                                return

                        tls_failed = any(
                            v in report.verdicts
                            for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.IP_BLOCK, VerdictClass.UNKNOWN)
                        )
                        tls_broken = (tls_failed or "circular" in reason or is_16kb_reason) and (
                            "SYN_SENT" in reason
                            or is_0b_reason
                            or is_16kb_reason
                            or "circular" in reason
                            or (existing is not None and existing.layer == "dpi" and bypass)
                        )
                        wants_smart_dns = (
                            can_dns_bypass
                            and (
                                VerdictClass.DNS_POISON in report.verdicts
                                or VerdictClass.GEO_BLOCK in report.verdicts
                                or (not has_real_vpn and VerdictClass.IP_BLOCK in report.verdicts)
                                or is_geoblock_or_ai_domain(dom)
                            )
                            and (tls_failed or existing is None or existing.layer != "dns" or not existing.strategy_id)
                        )

                        st_local = Storage(backend.db_path)
                        try:
                            proc_base_low = Path(str(proc_name or "").replace("\\", "/")).name.strip().lower()
                            is_game_origin = (
                                is_game_process(proc_name)
                                and proc_base_low not in _STOREFRONT_LAUNCHER_PROCESSES_LOW
                            )
                            effective_vpn_avail = False if is_game_origin else has_real_vpn
                            new_dec: Decision | None = None
                            action = ""
                            empirical_verdict = list(report.verdicts)

                            is_transport_stall = any(
                                tok in reason_low for tok in ("16kb", "0b_stall", "clash stall", "syn_sent", "dial_failed", "sing-box error")
                            )

                            if existing is not None and existing.layer == "dns" and bypass and tls_broken and can_dns_bypass:
                                new_dec = promote_fallback_on_failure(
                                    st_local, existing.model_copy(deep=True), vpn_available=effective_vpn_avail
                                )
                                action = f"DNS fallback ({reason}) -> {new_dec.layer}/{new_dec.strategy_id or '—'}"
                            elif existing is not None and existing.layer == "dpi" and bypass and tls_broken and not (preserve_sub and is_16kb_reason):
                                is_vpn_first_heal = bool(effective_vpn_avail and not is_dpi_only)
                                if is_vpn_first_heal:
                                    # In vpn_first mode never downgrade a failing domain to unpinned direct/dpi.
                                    new_dec = Decision(
                                        network_key=net_key,
                                        domain=dom,
                                        protocol=Protocol.TLS,
                                        layer="vpn",
                                        strategy_id="vpn-select",
                                        status="active",
                                        consecutive_fails=0,
                                    )
                                    st_local.save_decision(new_dec)
                                    action = f"VPN-first ({reason}) -> vpn/vpn-select"
                                else:
                                    recovered_direct = False
                                    if winws_running_pre and _is_admin() and not is_16kb_reason:
                                        direct_dec = Decision(
                                            network_key=net_key,
                                            domain=dom,
                                            protocol=Protocol.TLS,
                                            layer="direct",
                                            strategy_id=None,
                                            status="active",
                                            consecutive_fails=0,
                                        )
                                        async with direct_reload_lock:
                                            if hasattr(backend, "apply_dpi_route_hot_reload"):
                                                backend.apply_dpi_route_hot_reload(
                                                    dom,
                                                    None,
                                                    layer="direct",
                                                    storage=st_local,
                                                    net_key=net_key,
                                                    save=False,
                                                )
                                                pre_res = {"ok": True, "deferred": False}
                                            else:
                                                st_local.save_decision(direct_dec)
                                                pre_res = _reload_winws2_now()
                                        if not pre_res.get("deferred"):
                                            await asyncio.sleep(0.25)
                                            direct_probes = (
                                                await run_domain_probes(dom, timeout=timeout)
                                                if use_patched_probes
                                                else await run_fast_triage_probes(dom, timeout=min(float(timeout), 1.5))
                                            )
                                            direct_report = classify_probes(
                                                domain=dom, probes=direct_probes, network=net, bypass_active=False
                                            )
                                            direct_blocked = any(
                                                v in direct_report.verdicts
                                                for v in (
                                                    VerdictClass.SNI_DPI,
                                                    VerdictClass.THROTTLE,
                                                    VerdictClass.IP_BLOCK,
                                                    VerdictClass.PROTOCOL_BLOCK,
                                                    VerdictClass.DNS_POISON,
                                                    VerdictClass.UNKNOWN,
                                                )
                                            )
                                            if not direct_blocked:
                                                st_local.save_decision(direct_dec)
                                                new_dec = direct_dec
                                                empirical_verdict = [VerdictClass.OK]
                                                with self._lock:
                                                    pre_excluded_for_direct.add(dom_low)
                                                action = f"Direct работает ({reason}) -> direct/—"
                                                recovered_direct = True
                                            elif hasattr(backend, "apply_dpi_route_hot_reload"):
                                                async with direct_reload_lock:
                                                    backend.apply_dpi_route_hot_reload(
                                                        dom,
                                                        existing.strategy_id,
                                                        layer=existing.layer,
                                                        storage=st_local,
                                                        net_key=net_key,
                                                        fallback_strategies=existing.fallback_strategies,
                                                        save=False,
                                                    )
                                    if not recovered_direct:
                                        fb_source = existing.model_copy(deep=True)
                                        is_throttle_case = (
                                            VerdictClass.THROTTLE in report.verdicts
                                            or is_16kb_reason
                                        )
                                        rec_strategy: str | None = None
                                        if is_throttle_case:
                                            try:
                                                v_row = st_local.get_verdict(net_key, dom, Protocol.TLS)
                                                if v_row is not None:
                                                    for act in v_row.recommended_actions:
                                                        if act.layer == "dpi" and act.action and act.action != existing.strategy_id and act.action != "strategy_family":
                                                            rec_strategy = act.action
                                                            break
                                            except Exception:
                                                rec_strategy = None
                                        if not fb_source.fallback_strategies and not has_real_vpn and ordered_tls_ids:
                                            if fb_source.strategy_id in ordered_tls_ids:
                                                idx = ordered_tls_ids.index(fb_source.strategy_id)
                                                rotated = ordered_tls_ids[idx + 1 :] + ordered_tls_ids[:idx]
                                            else:
                                                rotated = [sid for sid in ordered_tls_ids if sid != fb_source.strategy_id]
                                            if rotated:
                                                fb_source.fallback_strategies = rotated[:3]
                                        new_dec = promote_fallback_on_failure(
                                            st_local,
                                            fb_source,
                                            vpn_available=effective_vpn_avail,
                                            recommended_strategy=rec_strategy,
                                            throttle_mode=is_throttle_case,
                                        )
                                        action = f"Fallback ({reason}) -> {new_dec.layer}/{new_dec.strategy_id or '—'}"
                            elif (
                                existing is not None
                                and existing.layer == "dns"
                                and existing.strategy_id
                                and VerdictClass.DNS_POISON in report.verdicts
                                and not tls_failed
                            ):
                                with self._lock:
                                    self.fail_strikes.pop(dom_low, None)
                                _set_post_cooldown(dom, existing)
                                return
                            else:
                                # Unified strategy pipeline with `background` budget (no winws2 restart, no app VPN switch)
                                allow_dns_step = (
                                    wants_smart_dns
                                    and (existing is None or existing.layer != "dns" or not existing.strategy_id)
                                )
                                dns_tried_failed = False
                                vpn_dead = False

                                async def _bg_dns_roll(target_dom: str, target_nk: str) -> Decision | None:
                                    nonlocal dns_tried_failed
                                    supports_16kb = "min_https_bytes" in inspect.signature(DnsLayerOrchestrator.roll_dns_for_domain).parameters
                                    roll_kw: dict[str, Any] = {"network_key": target_nk, "storage": st_local, "timeout": min(timeout, 1.5)}
                                    if is_transport_stall and supports_16kb:
                                        roll_kw["min_https_bytes"] = 65536
                                    rolled_dns = await DnsLayerOrchestrator().roll_dns_for_domain(target_dom, **roll_kw)
                                    if isinstance(rolled_dns, Decision) and rolled_dns.layer == "dns" and (
                                        rolled_dns.ttfb_ms is not None or (not effective_vpn_avail and not (is_transport_stall and supports_16kb))
                                    ):
                                        return rolled_dns
                                    if is_transport_stall:
                                        dns_tried_failed = True
                                    return None

                                async def _bg_vpn_probe() -> bool:
                                    nonlocal vpn_dead
                                    if await self._probe_via_vpn(probe_host, backend, timeout=min(float(timeout), 2.5)) is False:
                                        vpn_dead = True
                                        return False
                                    return True

                                is_vpn_first_heal = bool(
                                    effective_vpn_avail and not is_dpi_only and default_policy_action != "direct"
                                )
                                dpi_ip = ip or (probes.dns.doh_ips[0] if probes.dns.doh_ips else "")
                                blocked_dpi_verdicts = (VerdictClass.IP_BLOCK, VerdictClass.GEO_BLOCK, VerdictClass.PROTOCOL_BLOCK, *(tuple() if is_transport_stall else (VerdictClass.DNS_POISON,)))
                                ip_is_closed = is_dpi_only and bool(dpi_ip) and self.unanswered_watch.is_ip_closed(dpi_ip)
                                can_try_dpi = (not is_vpn_first_heal) and (not ip_is_closed) and bool(dpi_ip and dpi_ip != "127.0.0.1" and probes.tcp.result == "ok" and not any(v in report.verdicts for v in blocked_dpi_verdicts))
                                custom_eval = live_winws2_strategy_evaluator if (can_try_dpi and winws_running_pre and _is_admin() and live_winws2_strategy_evaluator is not _ORIG_LIVE_WINWS2_EVAL) else None
                                pipe_layers = ("vpn",) if is_vpn_first_heal else (("dns", "vpn") if (allow_dns_step and not is_transport_stall) else ((("dns", "dpi", "vpn") if allow_dns_step else ("dpi", "vpn")) if can_try_dpi else (("dns", "vpn") if allow_dns_step else ("vpn",))))

                                ranked_strategy_pool = strategy_pool
                                if can_try_dpi and strategy_pool:
                                    try:
                                        from netdoctor.core.strategy_ranker import StrategyRanker

                                        pool_ids = [s.id for s in strategy_pool]
                                        ranked_ids = StrategyRanker(st_local).rank_candidates(
                                            net_key, "general", pool_ids, pool_ids
                                        )
                                        by_id = {s.id: s for s in strategy_pool}
                                        ranked_strategy_pool = [by_id[sid] for sid in ranked_ids if sid in by_id]
                                    except Exception:  # noqa: BLE001
                                        ranked_strategy_pool = strategy_pool

                                pipe_res = await run_strategy_pipeline(
                                    network_key=net_key, domain=dom, ip=dpi_ip, verdicts=report.verdicts, candidates=ranked_strategy_pool,
                                    protocol=Protocol.TLS, budget="background", storage=st_local,
                                    bin_dir=getattr(backend, "bin_dir", "bin"), configs_dir=getattr(backend, "configs_dir", "configs"),
                                    vpn_available=effective_vpn_avail, can_dns=allow_dns_step, layers=pipe_layers, timeout=timeout, probe_host=probe_host,
                                    evaluator=custom_eval, dns_roll_fn=_bg_dns_roll if allow_dns_step else None,
                                    dpi_wave_fn=evaluate_domain_parallel_waves if evaluate_domain_parallel_waves is not _ORIG_EVAL_PARALLEL_WAVES else None,
                                    vpn_probe_fn=_bg_vpn_probe if effective_vpn_avail else None,
                                    allow_live_dpi=bool(can_try_dpi and winws_running_pre and _is_admin()), skip_dpi=not can_try_dpi, fallback_to_degraded=False,
                                )
                                new_dec = pipe_res.get("decision")
                                if new_dec is not None and new_dec.layer == "dpi" and new_dec.strategy_id:
                                    try:
                                        from netdoctor.core.strategy_ranker import StrategyRanker

                                        StrategyRanker(st_local).record_outcome(
                                            net_key,
                                            "general",
                                            new_dec.strategy_id,
                                            True,
                                            ttfb_ms=new_dec.ttfb_ms,
                                        )
                                    except Exception:  # noqa: BLE001
                                        pass
                                if vpn_dead:
                                    self._record_dead_host_backoff(dom)
                                    with self._lock:
                                        self.fail_strikes.pop(dom_low, None)
                                    self.record_event(dom, proc_name, f"Хост недоступен и через VPN ({reason})", "direct", None)
                                    return

                                if new_dec is None:
                                    if (
                                        not can_try_dpi
                                        and probes.tcp.result == "ok"
                                        and probes.tls.real_sni == "ok"
                                        and probes.stall.result == "ok"
                                    ):
                                        with self._lock:
                                            self.fail_strikes.pop(dom_low, None)
                                        _set_post_cooldown(dom, existing)
                                        return
                                    # H4: NEVER silently write unverified pool[0] when 0 DPI strategies pass
                                    is_geo_fail = (
                                        (VerdictClass.GEO_BLOCK in report.verdicts)
                                        or is_geoblock_or_ai_domain(dom)
                                        or (not can_try_dpi and allow_dns_step)
                                    )
                                    if is_geo_fail and not can_try_dpi:
                                        _f_ok, _f_reason = st_local.get_foreign_vpn_status() if hasattr(st_local, "get_foreign_vpn_status") else (effective_vpn_avail, "no_vpn")
                                        if _f_reason == "no_vpn":
                                            geo_err = "SmartDNS недоступен, VPN не настроен"
                                        elif _f_reason == "only_ru_vpn":
                                            geo_err = "SmartDNS недоступен, нет зарубежных VPN-нод (только RU)"
                                        else:
                                            geo_err = "SmartDNS недоступен, нет живых зарубежных VPN-нод"
                                        st_local.save_verdict(
                                            net_key,
                                            build_empirical_verdict_report(
                                                dom,
                                                probes,
                                                empirical_verdict,
                                                recommended_layer="direct",
                                                recommended_action="no_foreign_vpn",
                                                network=net,
                                                bypass_active=bypass,
                                            ),
                                            protocol=Protocol.TLS,
                                        )
                                        try:
                                            st_local.record_domain_test(
                                                net_key,
                                                dom,
                                                ok=False,
                                                layer="direct",
                                                stage="geo_escalation",
                                                error=geo_err,
                                            )
                                        except Exception:
                                            pass
                                        self.record_event(dom, proc_name, geo_err, "direct", None)
                                        _set_post_cooldown(dom, existing)
                                        return
                                    st_local.save_verdict(
                                        net_key,
                                        build_empirical_verdict_report(
                                            dom,
                                            probes,
                                            [VerdictClass.DPI_UNBYPASSABLE] if can_try_dpi else empirical_verdict,
                                            recommended_layer="direct",
                                            recommended_action="dpi_failed",
                                            network=net,
                                            bypass_active=bypass,
                                        ),
                                        protocol=Protocol.TLS,
                                    )
                                    self.record_event(dom, proc_name, f"DPI_FAILED ({reason})", "direct", None)
                                    _set_post_cooldown(dom, existing)
                                    return

                                if new_dec.layer == "dns":
                                    empirical_verdict = (
                                        [VerdictClass.DNS_POISON]
                                        if VerdictClass.DNS_POISON in report.verdicts
                                        else [VerdictClass.GEO_BLOCK]
                                    )
                                    dns_label = "SmartDNS" if str(new_dec.strategy_id or "").startswith("smartdns") else "DNS"
                                    action = f"{dns_label} ({reason}) -> {new_dec.layer}/{new_dec.strategy_id or '—'}"
                                elif new_dec.layer == "dpi":
                                    empirical_verdict = (
                                        [VerdictClass.THROTTLE]
                                        if VerdictClass.THROTTLE in report.verdicts
                                        else [VerdictClass.SNI_DPI]
                                    )
                                    action = f"Автоподбор ({reason}) -> {new_dec.layer}/{new_dec.strategy_id or '—'}"
                                elif new_dec.layer == "vpn":
                                    empirical_verdict = (
                                        [VerdictClass.GEO_BLOCK]
                                        if is_geoblock_or_ai_domain(dom)
                                        else ([VerdictClass.IP_BLOCK] if probes.tcp.result != "ok" else [VerdictClass.DPI_UNBYPASSABLE])
                                    )
                                    action = f"VPN ({reason}) -> vpn/{new_dec.strategy_id}"
                                else:
                                    action = f"Автоподбор ({reason}) -> {new_dec.layer}/{new_dec.strategy_id or '—'}"

                                if (
                                    not preserve_sub
                                    and existing is not None
                                    and existing.status == "active"
                                    and existing.layer == "vpn"
                                    and has_real_vpn
                                    and new_dec.layer in ("direct", "dns")
                                ):
                                    _set_post_cooldown(dom, existing)
                                    return
                                if (
                                    not preserve_sub
                                    and bypass
                                    and new_dec.layer == "direct"
                                    and existing is not None
                                    and existing.status == "active"
                                    and (
                                        existing.layer in ("dpi", "dns")
                                        or (
                                            existing.layer == "vpn"
                                            and (has_real_vpn or getattr(existing, "pinned", False))
                                        )
                                    )
                                ):
                                    _set_post_cooldown(dom, existing)
                                    return
                                if preserve_sub:
                                    new_dec.domain = dom_low
                                st_local.save_decision(new_dec, preserve_subdomain=preserve_sub)

                            st_local.save_verdict(
                                net_key,
                                build_empirical_verdict_report(
                                    dom,
                                    probes,
                                    empirical_verdict,
                                    recommended_layer=new_dec.layer,
                                    recommended_action=str(new_dec.strategy_id or "pass"),
                                    network=net,
                                    bypass_active=bypass,
                                ),
                                protocol=Protocol.TLS,
                            )

                            hot_reloaded_dpi = False
                            if new_dec.layer in ("dpi", "direct", "dns", "vpn") and hasattr(backend, "apply_dpi_route_hot_reload"):
                                async with direct_reload_lock:
                                    backend.apply_dpi_route_hot_reload(
                                        dom,
                                        new_dec.strategy_id if new_dec.layer in ("dpi", "dns") else None,
                                        layer=new_dec.layer,
                                        storage=st_local,
                                        net_key=net_key,
                                        fallback_strategies=new_dec.fallback_strategies if new_dec.layer == "dpi" else None,
                                        save=False,
                                    )
                                hot_reloaded_dpi = True

                            with self._lock:
                                self.fail_strikes.pop(dom_low, None)
                                self.domain_fail_counts.pop(dom_low, None)
                                any_saved = True
                                decision_changed = (
                                    existing is None
                                    or existing.layer != new_dec.layer
                                    or existing.strategy_id != new_dec.strategy_id
                                    or existing.status != new_dec.status
                                )
                                if decision_changed:
                                    if existing is None:
                                        has_new_domain = True
                                    elif existing.layer == "dpi" and bypass and tls_broken:
                                        bypass_fell = True
                                    if new_dec.layer in ("dpi", "vpn", "dns"):
                                        dpi_or_vpn_changed = True
                                    if not is_game_origin:
                                        if new_dec.layer == "direct":
                                            if not hot_reloaded_dpi and dom_low not in pre_excluded_for_direct:
                                                winws2_changed = True
                                        elif new_dec.layer == "dpi":
                                            if not hot_reloaded_dpi:
                                                winws2_changed = True
                                        elif existing is not None and existing.layer == "dpi" and new_dec.layer != "dpi":
                                            if not hot_reloaded_dpi:
                                                winws2_changed = True
                                        if new_dec.layer in ("vpn", "dns") or (
                                            existing is not None and existing.layer in ("vpn", "dns") and new_dec.layer != existing.layer
                                        ):
                                            singbox_changed = True
                                self.auto_healed_count += 1
                                healed.append(
                                    {
                                        "domain": dom,
                                        "process": proc_name,
                                        "layer": new_dec.layer,
                                        "strategy_id": new_dec.strategy_id,
                                        "reason": reason,
                                    }
                                )
                            logger.info(
                                "auto_heal applied: domain=%s reason=%s reaction=%.2fs result=%s/%s",
                                dom,
                                reason_tag,
                                max(0.0, float(self._clock_fn()) - (first_ts if first_ts is not None else now_trig)),
                                new_dec.layer,
                                new_dec.strategy_id or "direct",
                            )
                            self.record_event(dom, proc_name, action, new_dec.layer, new_dec.strategy_id)
                            _set_post_cooldown(dom, existing)
                        finally:
                            st_local.close()

                heal_results = await asyncio.gather(
                    *(_heal_one(dom, proc_name, reason, existing) for dom, proc_name, reason, existing in eligible),
                    return_exceptions=True,
                )
                for (dom_h, _pn, _rsn, _ex), h_res in zip(eligible, heal_results):
                    if isinstance(h_res, BaseException):
                        logger.warning("auto_heal failed for %s: %s", dom_h, h_res, exc_info=h_res)

        if any_saved:
            self.invalidate_scan_cache()

        reload_deferred: list[str] = []
        if any_saved and (dpi_or_vpn_changed or winws2_changed or singbox_changed):
            procs = backend._collect_processes_state()
            is_adm = _is_admin()
            urgent_reload = bool(has_new_domain or bypass_fell)
            has_game_or_voice = any(
                c.get("active_healthy")
                and (
                    is_game_process(str(c.get("process") or ""))
                    or (str(c.get("protocol") or "").lower() == "udp" and "discord" in str(c.get("process") or "").lower())
                )
                for c in connections
            )
            defer_active = bool(bypass or has_game_or_voice)
            reloaded_any = False
            winws_running_post = bool(
                (procs.get("winws2-tcp") or {}).get("running")
                or (procs.get("winws2-udp") or {}).get("running")
                or (procs.get("winws2") or {}).get("running")
            )
            if winws2_changed and winws_running_post and is_adm:
                reloaded_any = True
                if hasattr(backend, "reload_winws2_if_changed"):
                    w_res = backend.reload_winws2_if_changed(
                        min_interval_sec=0.0 if urgent_reload else 20.0,
                        defer_if_active=defer_active,
                    )
                    if isinstance(w_res, dict) and w_res.get("deferred"):
                        reload_deferred.append("winws2")
                else:
                    backend.reload_winws2()

            if singbox_changed and ((procs.get("sing-box") or {}).get("running")) and is_adm:
                reloaded_any = True
                if hasattr(backend, "sync_rulesets_live"):
                    backend.sync_rulesets_live()
                elif hasattr(backend, "reload_singbox_if_changed"):
                    sb_res = backend.reload_singbox_if_changed(
                        min_interval_sec=0.0 if urgent_reload else 15.0,
                        defer_if_active=defer_active,
                    )
                    if isinstance(sb_res, dict) and sb_res.get("deferred"):
                        reload_deferred.append("sing-box")
                else:
                    backend.reload_singbox()

            if not reloaded_any and (winws2_changed or singbox_changed):
                backend.trigger_apply_configs()

        if any_saved:
            # Re-scan after healing using the tick's shared Clash snapshot (single GET /connections per tick).
            storage = Storage(backend.db_path)
            try:
                connections = self.scan_active_connections(
                    storage,
                    logs_dir,
                    net_key=net_key,
                    hosts_path=hosts_path,
                    clash_client=None,
                    clash_connections=shared_clash_conns if shared_clash_conns is not None else [],
                )
            finally:
                storage.close()

        with self._lock:
            events = list(self.recent_events)
        return {"connections": connections, "healed": healed, "events": events, "reload_deferred": reload_deferred}


class MasterRoutingOrchestrator:
    """Top-level coordinator combining DNS, DPI, VPN layer orchestrators and the Live Connection Radar."""

    def __init__(self) -> None:
        self.dns = DnsLayerOrchestrator()
        self.dpi = DpiLayerOrchestrator()
        self.vpn = VpnLayerOrchestrator()
        self.monitor = RealtimeConnectionMonitor()

    async def get_full_orchestrator_report(
        self,
        storage: Storage,
        logs_dir: Path,
        network_key: str,
        processes: dict[str, Any] | None = None,
        probe_live: bool = False,
        connections: list[dict[str, Any]] | None = None,
        hosts_path: str | Path | None = None,
        clash_client: ClashApiClient | None = None,
    ) -> dict[str, Any]:
        """Collect structured telemetry for all 4 orchestration layers (optionally probing live RTT/pings)."""
        decisions = storage.get_decisions(network_key, active_only=False)
        nodes = storage.get_all_subscription_nodes()
        verdict_rows_raw = storage.list_verdict_jsons(network_key)
        import json

        verdict_rows = [
            {"verdicts": json.loads(vj or "[]")} for vj in verdict_rows_raw
        ]

        active_dns = self.dns.get_active_dns(storage)
        dns_summary = self.dns.inspect_status(decisions, verdict_rows, active_dns=active_dns)
        dpi_summary = self.dpi.inspect_status(decisions, resolve_winws2_log_path(logs_dir), processes=processes)
        vpn_summary = self.vpn.inspect_status(
            decisions,
            nodes,
            processes=processes,
            clash_client=clash_client,
            storage=storage,
        )

        if probe_live:
            dns_live, vpn_live = await asyncio.gather(
                self.dns.check_health(),
                self.vpn.check_health(nodes, clash_client=clash_client, storage=storage),
            )
            dns_summary.update(dns_live)
            vpn_summary.update(
                {
                    "status": vpn_live["status"] if not vpn_summary["running"] else "running",
                    "alive_count": vpn_live["alive_count"],
                    "best_node": vpn_live["best_node"],
                    "best_ping_ms": vpn_live["best_ping_ms"],
                    "tg_proxy_alive": vpn_live["tg_proxy_alive"],
                    "nodes": vpn_live["nodes"],
                }
            )

        conns = (
            connections
            if connections is not None
            else self.monitor.scan_active_connections(
                storage, logs_dir, net_key=network_key, hosts_path=hosts_path, clash_client=clash_client
            )
        )
        apps = sorted({str(c.get("process") or "") for c in conns if c.get("process")})
        needs_fix_count = sum(1 for c in conns if c.get("health") == "needs_fix")
        with self.monitor._lock:
            auto_healed = self.monitor.auto_healed_count
            events_count = len(self.monitor.recent_events)

        realtime_summary = {
            "layer": "realtime",
            "active_connections": len(conns),
            "needs_fix_count": needs_fix_count,
            "apps_count": len(apps),
            "auto_healed_count": auto_healed,
            "events_count": events_count,
        }

        return {
            "dns": dns_summary,
            "dpi": dpi_summary,
            "vpn": vpn_summary,
            "realtime": realtime_summary,
        }
