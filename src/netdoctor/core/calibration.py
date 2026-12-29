"""Clean-network startup calibration for selecting live base DNS and ISP TSPU profile."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from netdoctor.classifier import classify_probes
from netdoctor.core.services import (
    get_companion_domains,
    get_geo_seed_domains,
    get_geo_sensitive_domains,
    get_strategy_family,
    load_service_catalog,
)
from netdoctor.models import (
    Decision,
    DiagnosticReport,
    NetworkFingerprint,
    Protocol,
    VerdictClass,
)
from netdoctor.orchestrators import DnsLayerOrchestrator
from netdoctor.probes import (
    detect_bypass_active,
    detect_network_fingerprint,
    run_fast_triage_probes,
)
from netdoctor.selector import (
    _diverse_fallbacks,
    _is_admin,
    _ordered_pool,
    evaluate_domains_live_batch,
)
from netdoctor.storage import Storage

CALIBRATION_BEACONS: tuple[dict[str, str], ...] = (
    {"id": "clean", "domain": "example.com", "kind": "clean"},
    {"id": "sni_dpi", "domain": "discord.com", "kind": "sni_dpi"},
    {"id": "throttle", "domain": "googlevideo.com", "kind": "throttle"},
    {"id": "quic", "domain": "youtube.com", "kind": "quic"},
    {"id": "geoblock", "domain": "chatgpt.com", "kind": "geoblock"},
    {"id": "cloud_cf", "domain": "cloudflare.com", "kind": "cloud"},
    {"id": "game_ubisoft", "domain": "ubisoft.com", "kind": "game"},
)


def _emit_progress(cb: Callable[[str, str], None] | None, step: str, detail: str) -> None:
    if cb is not None:
        try:
            cb(step, detail)
        except Exception:
            pass


async def calibrate_network(
    storage: Storage,
    *,
    dns_orch: DnsLayerOrchestrator | None = None,
    bin_dir: str | Path = "bin",
    timeout: float = 2.5,
    progress_cb: Callable[[str, str], None] | None = None,
    probe_fn: Callable[[str, float], Awaitable[Any]] | None = None,
    base_dns_probe_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
    strategy_eval_fn: Callable[..., Awaitable[dict[str, Decision]]] | None = None,
) -> dict[str, Any]:
    """Run clean-network calibration: pick live base DNS, probe ISP beacons, and save profile + priors."""
    dns_orchestrator = dns_orch or DnsLayerOrchestrator()
    _emit_progress(progress_cb, "dns", "Подбираем быстрый рабочий DNS…")

    net: NetworkFingerprint = await detect_network_fingerprint(timeout=min(timeout, 2.5))
    net_key = storage.upsert_network(net)

    # Step 1: Select a live non-SmartDNS base resolver (refusing hardcoded 1.1.1.1 fallback when another works)
    base_roll = await dns_orchestrator.roll_base_dns(
        storage,
        probe_fn=base_dns_probe_fn,
        timeout=min(timeout, 2.0),
    )
    selected_dns = dict(base_roll.get("selected") or {})
    base_dns_id = str(selected_dns.get("id") or "").strip()
    dns_mode = storage.get_setting("dns_selection_mode", "auto").strip().lower() or "auto"
    if base_dns_id and dns_mode != "manual":
        storage.set_setting(f"base_dns_id:{net_key}", base_dns_id)
        storage.set_setting("dns_selection_mode", "auto")
        storage.set_setting("active_dns_id", base_dns_id)

    # Step 2: Run beacon probes concurrently on clean network
    _emit_progress(progress_cb, "beacons", "Проверяем профиль блокировок провайдера…")
    doh_url = str(selected_dns.get("doh_url") or "https://dns.quad9.net/dns-query")

    async def _probe_beacon(dom: str) -> Any:
        if probe_fn is not None:
            return await probe_fn(dom, timeout)
        return await run_fast_triage_probes(dom, doh_url=doh_url, timeout=min(timeout, 1.5))

    beacon_domains = [b["domain"] for b in CALIBRATION_BEACONS]
    probe_results = await asyncio.gather(*(_probe_beacon(d) for d in beacon_domains), return_exceptions=True)

    bypass = detect_bypass_active()
    reports: dict[str, DiagnosticReport] = {}
    quic_blocked = False
    sni_dpi_detected = False
    throttle_detected = False
    geo_block_detected = False
    dpi_targets: list[tuple[str, str, list[VerdictClass]]] = []

    for b, pr in zip(CALIBRATION_BEACONS, probe_results):
        dom = b["domain"]
        if isinstance(pr, Exception):
            continue
        rep = classify_probes(domain=dom, probes=pr, network=net, bypass_active=bypass)
        reports[dom] = rep
        storage.save_verdict(net_key, rep, protocol=Protocol.TLS)
        if VerdictClass.QUIC_BLOCK in rep.verdicts:
            quic_blocked = True
        if VerdictClass.SNI_DPI in rep.verdicts:
            sni_dpi_detected = True
        if VerdictClass.THROTTLE in rep.verdicts:
            throttle_detected = True
        if VerdictClass.GEO_BLOCK in rep.verdicts:
            geo_block_detected = True
        if any(v in rep.verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE)):
            ip = pr.tcp.target_ip or (pr.dns.doh_ips[0] if pr.dns.doh_ips else "1.1.1.1")
            dpi_targets.append((dom, ip, rep.verdicts))

    if probe_fn is None and (sni_dpi_detected or throttle_detected):
        quic_blocked = True

    # Step 3: Pick isp_best_tls
    _emit_progress(progress_cb, "strategy", "Подбираем оптимальную стратегию обхода…")
    strategies = storage.get_strategies()
    tls_pool = [s for s in _ordered_pool(strategies, Protocol.TLS) if s.args_template]
    best_tls_id = tls_pool[0].id if tls_pool else "tls_alt1_199_fake_fakedsplit"

    eval_decs: dict[str, Decision] = {}
    best_tls_by_family: dict[str, str] = {}
    if dpi_targets:
        has_vpn = storage.has_usable_vpn()
        if strategy_eval_fn is not None:
            eval_decs = await strategy_eval_fn(
                dpi_targets,
                net_key,
                candidates=tls_pool,
                bin_dir=bin_dir,
                use_live_eval=True,
                vpn_available=has_vpn,
            )
        else:
            can_live = _is_admin() and not bypass and (Path(bin_dir).resolve() / "winws2.exe").is_file()
            eval_targets = dpi_targets
            if len(eval_targets) > 2:
                rep_targets: list[tuple[str, str, list[VerdictClass]]] = []
                for wanted in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE):
                    match = next((t for t in eval_targets if wanted in t[2] and t not in rep_targets), None)
                    if match is not None:
                        rep_targets.append(match)
                eval_targets = rep_targets or eval_targets[:1]
            eval_decs = await evaluate_domains_live_batch(
                eval_targets,
                net_key,
                candidates=tls_pool,
                storage=storage,
                bin_dir=bin_dir,
                use_live_eval=can_live,
                vpn_available=has_vpn,
                budget="calibration",
            )
        best_tls_by_family_local: dict[str, str] = {}
        fam_scores: dict[str, tuple[float, float]] = {}
        for dom, dec in eval_decs.items():
            if dec.layer == "dpi" and dec.strategy_id:
                fam = get_strategy_family(dom)
                tp = float(dec.throughput_kbps or 0.0)
                ttfb = float(dec.ttfb_ms) if isinstance(dec.ttfb_ms, (int, float)) else 9999.0
                cand_score = (round(tp // 100.0, 0), -ttfb)
                if fam not in fam_scores or cand_score > fam_scores[fam]:
                    fam_scores[fam] = cand_score
                    best_tls_by_family_local[fam] = str(dec.strategy_id)
        if best_tls_by_family_local:
            best_tls_by_family = best_tls_by_family_local
            best_tls_id = best_tls_by_family.get("general") or next(iter(best_tls_by_family.values()))

    existing_decisions_list = storage.get_decisions(net_key, active_only=False)
    existing_pinned = {
        (d.domain.lower(), d.protocol)
        for d in existing_decisions_list
        if getattr(d, "pinned", False)
    }
    existing_working_tls = {
        d.domain.lower(): d
        for d in existing_decisions_list
        if d.protocol == Protocol.TLS
        and getattr(d, "status", "") == "active"
        and getattr(d, "layer", "") == "dpi"
        and bool(getattr(d, "strategy_id", ""))
        and int(getattr(d, "consecutive_fails", 0) or 0) == 0
    }
    existing_prof_cal = storage.get_network_profile(net_key) or {}
    existing_prof_by_fam = dict(existing_prof_cal.get("best_tls_by_family") or {})
    video_tp_verified = any(
        get_strategy_family(d_dom) == "video"
        and d_dec.layer == "dpi"
        and bool(d_dec.strategy_id)
        and float(d_dec.throughput_kbps or 0.0) > 0.0
        for d_dom, d_dec in eval_decs.items()
    )
    existing_video_sid = str(
        (existing_working_tls.get("googlevideo.com").strategy_id if "googlevideo.com" in existing_working_tls else "")
        or existing_prof_by_fam.get("video")
        or ""
    ).strip()
    video_failed_under_bypass = bool(
        bypass
        and any(
            get_strategy_family(d) == "video"
            and any(v in r.verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE))
            for d, r in reports.items()
        )
    )
    preserve_existing_video = (not video_tp_verified) and bool(existing_video_sid) and (not video_failed_under_bypass)
    if preserve_existing_video:
        best_tls_by_family["video"] = existing_video_sid

    geo_sensitive_set = set(get_geo_sensitive_domains())
    # Seed priors for beacon outcomes and cluster companions (no hardcoded service-specific lists)
    for dom, rep in reports.items():
        dom_win = eval_decs.get(dom)
        dom_fam = get_strategy_family(dom)
        dom_win_verified = (
            dom_win is not None
            and dom_win.layer == "dpi"
            and bool(dom_win.strategy_id)
            and float(dom_win.throughput_kbps or 0.0) > 0.0
        )
        dom_tls_id = (
            dom_win.strategy_id
            if dom_win is not None and dom_win.layer == "dpi" and dom_win.strategy_id
            else best_tls_by_family.get(dom_fam, best_tls_id)
        )
        dom_fallbacks = _diverse_fallbacks(
            tls_pool,
            dom_tls_id,
            next((s.family for s in tls_pool if s.id == dom_tls_id), ""),
        )
        if (dom.lower(), Protocol.TLS) not in existing_pinned:
            if any(v in rep.verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE)):
                skip_video_overwrite = (
                    dom_fam == "video"
                    and preserve_existing_video
                    and dom.lower() in existing_working_tls
                )
                if not skip_video_overwrite:
                    storage.save_decision(
                        Decision(
                            network_key=net_key,
                            domain=dom,
                            protocol=Protocol.TLS,
                            layer="dpi",
                            strategy_id=dom_tls_id,
                            fallback_strategies=dom_fallbacks,
                            source="calibration",
                        ),
                        preserve_subdomain=True,
                        source="calibration",
                    )
            elif VerdictClass.DNS_POISON in rep.verdicts:
                storage.save_decision(
                    Decision(
                        network_key=net_key,
                        domain=dom,
                        protocol=Protocol.TLS,
                        layer="dns",
                        strategy_id="doh",
                        source="calibration",
                    ),
                    preserve_subdomain=True,
                    source="calibration",
                )
            elif VerdictClass.GEO_BLOCK in rep.verdicts and dom.lower() not in geo_sensitive_set:
                storage.save_decision(
                    Decision(
                        network_key=net_key,
                        domain=dom,
                        protocol=Protocol.TLS,
                        layer="dns",
                        strategy_id="smartdns",
                        source="calibration",
                    ),
                    preserve_subdomain=True,
                    source="calibration",
                )
        if quic_blocked and VerdictClass.QUIC_BLOCK in rep.verdicts and (dom.lower(), Protocol.QUIC) not in existing_pinned:
            storage.save_decision(
                Decision(
                    network_key=net_key,
                    domain=dom,
                    protocol=Protocol.QUIC,
                    layer="dpi",
                    strategy_id="quic_fallback_tcp",
                    source="calibration",
                ),
                preserve_subdomain=True,
                source="calibration",
            )
        if any(v in rep.verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE)):
            for comp_dom in get_companion_domains(dom):
                if (comp_dom, Protocol.TLS) not in existing_pinned:
                    comp_fam = get_strategy_family(comp_dom)
                    skip_comp_overwrite = (
                        (dom_fam == "video" or comp_fam == "video")
                        and preserve_existing_video
                        and comp_dom.lower() in existing_working_tls
                    )
                    if not skip_comp_overwrite:
                        storage.save_decision(
                            Decision(
                                network_key=net_key,
                                domain=comp_dom,
                                protocol=Protocol.TLS,
                                layer="dpi",
                                strategy_id=dom_tls_id,
                                fallback_strategies=dom_fallbacks,
                                source="calibration",
                            ),
                            preserve_subdomain=True,
                            source="calibration",
                        )
                if quic_blocked and (comp_dom, Protocol.QUIC) not in existing_pinned:
                    storage.save_decision(
                        Decision(
                            network_key=net_key,
                            domain=comp_dom,
                            protocol=Protocol.QUIC,
                            layer="dpi",
                            strategy_id="quic_fallback_tcp",
                            source="calibration",
                        ),
                        preserve_subdomain=True,
                        source="calibration",
                    )

    stack_mode = storage.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
    has_vpn_geo = storage.has_usable_vpn()
    is_vpn_first = stack_mode not in ("dpi_only", "no_vpn") and has_vpn_geo
    # In vpn_first mode, _collect_singbox_domain_buckets() reads geo_vpn/ai clusters directly
    # from services.yaml, so we do NOT seed geo_sensitive/geo_vendors into `decisions`.
    if geo_block_detected and not is_vpn_first:
        geo_clusters = [
            cl for cl in (load_service_catalog().get("clusters") or ())
            if cl.get("geo_sensitive") and cl.get("domains")
        ]
        cluster_decisions: dict[str, tuple[str, str]] = {}
        if probe_fn is None and storage.get_setting("smartdns_enabled", "1") == "1" and geo_clusters:
            async def _probe_geo_cluster(cl: dict[str, Any]) -> tuple[str, tuple[str, str]]:
                cid = str(cl.get("id") or "")
                lead_dom = str(cl["domains"][0])
                try:
                    rolled = await dns_orchestrator.roll_dns_for_domain(
                        lead_dom,
                        net_key,
                        storage=storage,
                        timeout=min(timeout, 2.0),
                    )
                    if isinstance(rolled, Decision) and rolled.layer == "dns" and rolled.strategy_id and rolled.ttfb_ms is not None:
                        return cid, ("dns", rolled.strategy_id)
                except Exception:
                    pass
                if has_vpn_geo:
                    return cid, ("vpn", "vpn-select")
                return cid, ("dns", "smartdns")

            results_geo = await asyncio.gather(*(_probe_geo_cluster(cl) for cl in geo_clusters))
            cluster_decisions = dict(results_geo)

        seeded_geo: set[str] = set()
        for cl in geo_clusters:
            cid = str(cl.get("id") or "")
            eff_layer, eff_strat = cluster_decisions.get(cid, ("dns", "smartdns"))
            for ai_dom in cl["domains"]:
                if ai_dom in seeded_geo:
                    continue
                seeded_geo.add(ai_dom)
                if (ai_dom, Protocol.TLS) not in existing_pinned:
                    existing_ai = [
                        d for d in storage.get_decisions(net_key, active_only=False)
                        if d.domain == ai_dom and d.protocol == Protocol.TLS
                    ]
                    if not existing_ai:
                        storage.save_decision(
                            Decision(
                                network_key=net_key,
                                domain=ai_dom,
                                protocol=Protocol.TLS,
                                layer=eff_layer,
                                strategy_id=eff_strat,
                                source="calibration",
                            ),
                            preserve_subdomain=True,
                            source="calibration",
                        )
        for ai_dom in get_geo_seed_domains():
            if ai_dom not in seeded_geo and (ai_dom, Protocol.TLS) not in existing_pinned:
                existing_ai = [
                    d for d in storage.get_decisions(net_key, active_only=False)
                    if d.domain == ai_dom and d.protocol == Protocol.TLS
                ]
                if not existing_ai:
                    storage.save_decision(
                        Decision(
                            network_key=net_key,
                            domain=ai_dom,
                            protocol=Protocol.TLS,
                            layer="dns",
                            strategy_id="smartdns",
                            source="calibration",
                        ),
                        preserve_subdomain=True,
                        source="calibration",
                    )

    # A1: Do not auto-assign static bundles.yaml modes during calibration;
    # 100% of applications default to 'auto' (pure per-domain ladder direct -> dns -> dpi -> vpn).
    # Existing pinned user overrides in bundle_modes remain untouched.

    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    meta = {
        "sni_dpi_detected": sni_dpi_detected,
        "throttle_detected": throttle_detected,
        "geo_block_detected": geo_block_detected,
        "quic_blocked": quic_blocked,
        "base_dns_server": selected_dns.get("ip", ""),
        "base_dns_name": selected_dns.get("name", ""),
        "calibrated_at": now_iso,
    }
    storage.save_network_profile(
        net_key,
        base_dns_id=base_dns_id,
        best_tls_strategy=best_tls_id,
        best_tls_by_family=best_tls_by_family,
        quic_blocked=quic_blocked,
        calibrated_at=now_iso,
        meta=meta,
    )
    _emit_progress(progress_cb, "done", "Калибровка сети завершена")
    return {
        "ok": True,
        "network_key": net_key,
        "base_dns_id": base_dns_id,
        "base_dns": selected_dns,
        "best_tls_strategy": best_tls_id,
        "best_tls_by_family": best_tls_by_family,
        "quic_blocked": quic_blocked,
        "sni_dpi_detected": sni_dpi_detected,
        "throttle_detected": throttle_detected,
        "geo_block_detected": geo_block_detected,
        "calibrated_at": now_iso,
    }
