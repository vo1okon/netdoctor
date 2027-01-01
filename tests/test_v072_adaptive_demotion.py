"""Unit tests for v0.7.2: Fast VPN probing, clean-start AI routing, and Adaptive Demotion."""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import time
from pathlib import Path

import pytest

from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.demotion import (
    BYTES_THRESHOLD,
    COOLDOWN_SEC,
    DEMOTION_SOURCE,
    MIN_VISIT_BYTES,
    VISIT_DEBOUNCE_SEC,
    AdaptiveDemotionManager,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import get_ai_cluster_domains
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.storage import Storage

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"


def test_fast_vpn_probe_50_nodes_under_2s_and_logs_breakdown(caplog: pytest.LogCaptureFixture) -> None:
    """50 nodes (30 dead + 20 alive with 150ms mock delay) finish < 2.0s and emit breakdown log."""
    orch = VpnLayerOrchestrator()
    nodes = [
        {
            "tag": f"node-{i:02d}",
            "server": f"198.51.100.{i + 1}",
            "server_port": 443,
            "protocol": "vless",
            "enabled": True,
        }
        for i in range(50)
    ]

    async def _fake_tcp(node: dict) -> tuple[bool, float | None, str]:
        idx = int(str(node["tag"]).split("-")[1])
        await asyncio.sleep(0.15)
        if idx < 20:
            return True, 150.0, "ok"
        return False, None, "tcp_timeout"

    async def _fake_e2e(node: dict) -> dict:
        await asyncio.sleep(0.15)
        return {"ok": True, "latency_ms": 150.0, "country": "NL", "clean_egress": True}

    caplog.set_level(logging.INFO, logger="netdoctor.orchestrators")
    t0 = time.perf_counter()
    results = asyncio.run(
        orch.probe_vpn_nodes(
            nodes,
            timeout=3.0,
            tcp_probe_fn=_fake_tcp,
            e2e_probe_fn=_fake_e2e,
        )
    )
    elapsed = time.perf_counter() - t0

    assert len(results) == 50
    alive = [r for r in results if r.get("alive")]
    assert len(alive) == 20
    assert elapsed < 2.0, f"50-node probe took too long: {elapsed:.2f}s"
    assert any("VPN test breakdown:" in rec.message for rec in caplog.records), (
        f"Missing breakdown log in {[r.message for r in caplog.records]}"
    )


def test_clean_start_ai_routing_generates_rs_ai_and_vpn_ai(tmp_path: Path) -> None:
    """Fresh DB (vpn_ai_node=None, empty decisions) still emits vpn-ai outbound and rs-ai -> vpn-ai rule."""
    db_path = tmp_path / "netdoctor.db"
    cfg_dir = tmp_path / "configs"
    logs_dir = tmp_path / "logs"
    lists_dir = tmp_path / "lists"
    rules_dir = cfg_dir / "rules"

    st = Storage(str(db_path))
    try:
        st.set_setting("unlocker_guard", "0")
        st.save_subscription(
            sub_id="sub1",
            url_or_uri="https://example.com/sub",
            nodes=[
                VpnNode(
                    tag="nl-fast",
                    protocol="vless",
                    server="198.51.100.10",
                    server_port=443,
                    raw_outbound={
                        "type": "vless",
                        "tag": "nl-fast",
                        "server": "198.51.100.10",
                        "server_port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                        "tls": {"enabled": True, "server_name": "example.com"},
                    },
                    region="eu",
                ).model_dump(mode="json")
            ],
            name="TestSub",
        )
        policy = st.get_vpn_selection_policy()
        assert not policy.get("ai_node")
    finally:
        st.close()

    engine = NetdoctorEngine(
        db_path=str(db_path),
        configs_dir=cfg_dir,
        logs_dir=logs_dir,
        lists_dir=lists_dir,
        bin_dir=BIN_DIR,
    )
    res = engine.trigger_apply_configs()
    assert res["singbox_valid"] is True, f"sing-box check failed: {res.get('singbox_check_error')}"

    sb_cfg = json.loads((cfg_dir / "sing-box.json").read_text(encoding="utf-8"))
    outbound_tags = {o.get("tag") for o in sb_cfg.get("outbounds", [])}
    assert "vpn-select" in outbound_tags
    assert "vpn-ai" not in outbound_tags

    route_rules = sb_cfg.get("route", {}).get("rules", [])
    rs_ai_idx = next(
        (i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-ai"] and r.get("outbound") == "vpn-select"),
        -1,
    )
    rs_vpn_idx = next(
        (i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-vpn"]),
        len(route_rules),
    )
    assert rs_ai_idx >= 0, "Missing rs-ai -> vpn-select rule"
    assert rs_ai_idx < rs_vpn_idx, "rs-ai rule must come before rs-vpn"

    dns_rules = sb_cfg.get("dns", {}).get("rules", [])
    assert any(r.get("rule_set") == ["rs-ai"] and r.get("server") == "dns-vpn" for r in dns_rules)

    rs_ai_file = rules_dir / "rs-ai.json"
    assert rs_ai_file.is_file()
    rs_ai_data = json.loads(rs_ai_file.read_text(encoding="utf-8"))
    ai_doms = set(rs_ai_data["rules"][0]["domain_suffix"])
    for required in (
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "anthropic.com",
        "claude.ai",
        "gemini.google.com",
        "aistudio.google.com",
        "generativelanguage.googleapis.com",
        "perplexity.ai",
        "copilot.microsoft.com",
        "grok.com",
        "x.ai",
        "deepseek.com",
    ):
        assert required in ai_doms, f"Missing AI domain in rs-ai: {required}"

    sb_exe = BIN_DIR / "sing-box.exe"
    if sb_exe.is_file():
        chk = subprocess.run(
            [str(sb_exe), "check", "-c", str(cfg_dir / "sing-box.json")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert chk.returncode == 0, chk.stderr


def test_clean_start_ai_routing_respects_manual_pinned_override(tmp_path: Path) -> None:
    """Manual pinned=1 domain rule overrides rs-ai without moving other AI domains."""
    dec = Decision(
        network_key="AS1:home",
        domain="deepseek.com",
        protocol=Protocol.TLS,
        layer="direct",
        strategy_id=None,
        pinned=True,
        status="active",
    )
    payload = build_singbox_rulesets_payload(
        [dec],
        has_usable_vpn=True,
        routing_mode="vpn_first",
    )
    ai_doms = set(payload["rs-ai"][0]["domain_suffix"])
    direct_doms = set(payload["rs-direct"][0]["domain_suffix"])
    assert "deepseek.com" not in ai_doms
    assert "deepseek.com" in direct_doms
    assert "openai.com" in ai_doms


def test_adaptive_demotion_tracking_debounce_and_threshold(tmp_path: Path) -> None:
    """Burst of 10 sockets in 1s increments visits by 1; 2KB trackers stay below threshold."""
    db_path = str(tmp_path / "demotion.db")
    mgr = AdaptiveDemotionManager(db_path=db_path, visit_debounce_sec=VISIT_DEBOUNCE_SEC)

    t0 = 1_700_000_000.0
    conns_burst = [
        {
            "id": f"c-{i}",
            "upload": 100,
            "download": 100,
            "chains": ["nl-1", "vpn-select"],
            "metadata": {"host": "tracker.example.com"},
        }
        for i in range(10)
    ]
    mgr.record_clash_connections(conns_burst, now=t0)
    # 2nd burst 60s later -> still debounced (visit stays 1)
    mgr.record_clash_connections(conns_burst[:2], now=t0 + 60.0)
    # AI & direct & DPI connections must be ignored
    mgr.record_clash_connections(
        [
            {
                "id": "ai-1",
                "upload": 1000,
                "download": 10_000_000,
                "chains": ["nl-ai", "vpn-ai"],
                "metadata": {"host": "chatgpt.com"},
            },
            {
                "id": "dir-1",
                "upload": 1000,
                "download": 10_000_000,
                "chains": ["direct"],
                "metadata": {"host": "ya.ru"},
            },
        ],
        now=t0 + 61.0,
    )
    mgr.flush_to_storage(force=True, now=t0 + 61.0)

    st = Storage(db_path)
    try:
        row = st.get_vpn_usage("tracker.example.com")
        assert row is not None
        assert row["vpn_visits"] == 1
        assert row["vpn_bytes_total"] == 2000
        assert st.get_vpn_usage("chatgpt.com") is None
        assert st.get_vpn_usage("ya.ru") is None

        # Below 256 KB threshold even after 3 visits -> not eligible
        mgr.record_clash_connections(
            [{"id": "c-v2", "upload": 0, "download": 500, "chains": ["vpn-select"], "metadata": {"host": "tracker.example.com"}}],
            now=t0 + 301.0,
        )
        mgr.record_clash_connections(
            [{"id": "c-v3", "upload": 0, "download": 500, "chains": ["vpn-select"], "metadata": {"host": "tracker.example.com"}}],
            now=t0 + 602.0,
        )
        mgr.flush_to_storage(st, force=True, now=t0 + 602.0)
        ok, reason = mgr.is_eligible_for_demotion("tracker.example.com", st, "AS1:home", now=t0 + 602.0)
        assert ok is False and reason == "below_threshold"

        # Add >= 256 KB -> eligible!
        st.upsert_vpn_usage_batch(
            [{"host": "tracker.example.com", "bytes_delta": MIN_VISIT_BYTES, "visits_delta": 0, "updated_at": t0 + 603.0}]
        )
        ok2, _ = mgr.is_eligible_for_demotion("tracker.example.com", st, "AS1:home", now=t0 + 603.0)
        assert ok2 is True
    finally:
        st.close()


def test_adaptive_demotion_exact_fqdn_isolation_and_safety_filters(tmp_path: Path) -> None:
    """Demoting cdn.example.com never touches api.example.com or shared clouds; ignores rs-ai, geo_vpn, pinned=1."""
    db_path = str(tmp_path / "demotion_iso.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        for h in ("cdn.example.com", "api.example.com", "openai.com", "spotify.com", "pinned.example.org", "d123.cloudfront.net"):
            st.upsert_vpn_usage_batch([{"host": h, "bytes_delta": BYTES_THRESHOLD + 1024, "visits_delta": 5, "updated_at": t0}])

        # Shared cloud keeps exact FQDN as root_domain
        cf_row = st.get_vpn_usage("d123.cloudfront.net")
        assert cf_row is not None and cf_row["root_domain"] == "d123.cloudfront.net"

        st.save_decision(
            Decision(network_key=nk, domain="pinned.example.org", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True),
            preserve_subdomain=True,
        )

        assert mgr.is_eligible_for_demotion("openai.com", st, nk, now=t0) == (False, "rs_ai")
        assert mgr.is_eligible_for_demotion("spotify.com", st, nk, now=t0) == (False, "geo_vpn")
        assert mgr.is_eligible_for_demotion("pinned.example.org", st, nk, now=t0) == (False, "pinned")

        res = mgr.probe_and_demote_host(
            "cdn.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": True, "status_code": 200, "latency_ms": 120.0},
            now=t0,
        )
        assert res["action"] == "demoted_direct"
        assert st.get_vpn_usage("cdn.example.com")["status"] == "demoted_direct"
        assert st.get_vpn_usage("api.example.com")["status"] == "tracking"
        decs = {d.domain: d for d in st.get_decisions(nk, active_only=False)}
        assert decs["cdn.example.com"].layer == "direct"
        assert decs["cdn.example.com"].strategy_id == DEMOTION_SOURCE
        assert "api.example.com" not in decs
        assert st.count_demoted_hosts() == 1
    finally:
        st.close()


def test_adaptive_demotion_dpi_fallback_verified_and_rollback(tmp_path: Path) -> None:
    """Rejects WAF 403 / slow Direct -> demotes to DPI; marks vpn_verified on both fail; rolls back on 2 fails."""
    from netdoctor.models import Strategy

    db_path = str(tmp_path / "demotion_flow.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path, cooldown_sec=COOLDOWN_SEC)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        st.upsert_strategies(
            [
                Strategy(id="strat_fast", family="general", protocol=Protocol.TLS, args_template=[]),
                Strategy(id="strat_alt", family="general", protocol=Protocol.TLS, args_template=[]),
            ]
        )
        for h in ("waf.example.com", "slow.example.com", "hardblock.example.com"):
            st.upsert_vpn_usage_batch([{"host": h, "bytes_delta": BYTES_THRESHOLD + 100, "visits_delta": 3, "updated_at": t0}])

        # 1) Akamai/WAF 403 on Direct -> falls back to DPI
        r1 = mgr.probe_and_demote_host(
            "waf.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 100.0, "body": "Access Denied Akamai"},
            dpi_probe_fn=lambda _h, sid: {"ok": True, "status_code": 200, "latency_ms": 240.0} if sid == "strat_fast" else {"ok": False},
            now=t0,
        )
        assert r1["action"] == "demoted_dpi"
        assert r1["strategy_id"] == "strat_fast"
        assert st.get_vpn_usage("waf.example.com")["status"] == "demoted_dpi"

        # 2) Slow Direct (> 1800ms) -> falls back to DPI
        r2 = mgr.probe_and_demote_host(
            "slow.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": True, "status_code": 200, "latency_ms": 2500.0},
            dpi_probe_fn=lambda _h, _sid: {"ok": True, "status_code": 200, "latency_ms": 300.0},
            now=t0,
        )
        assert r2["action"] == "demoted_dpi"

        # 3) Both Direct and DPI fail -> vpn_verified for 7 days
        r3 = mgr.probe_and_demote_host(
            "hardblock.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": None, "timeout": True},
            dpi_probe_fn=lambda _h, _sid: {"ok": False, "status_code": None, "timeout": True},
            now=t0,
        )
        assert r3["action"] == "vpn_verified"
        hb = st.get_vpn_usage("hardblock.example.com")
        assert hb["status"] == "vpn_verified"
        assert hb["cooldown_until"] >= t0 + COOLDOWN_SEC - 1.0
        assert mgr.is_eligible_for_demotion("hardblock.example.com", st, nk, now=t0 + 60.0) == (False, "vpn_verified_cooldown")

        # 4) Instant rollback on consecutive_fails >= 2 -> VPN + 7d cooldown
        rb_noop = mgr.handle_host_failure("waf.example.com", 1, storage=st, network_key=nk, now=t0 + 10.0)
        assert rb_noop["rolled_back"] is False

        rb = mgr.handle_host_failure("waf.example.com", 2, storage=st, network_key=nk, now=t0 + 10.0)
        assert rb["rolled_back"] is True
        waf_row = st.get_vpn_usage("waf.example.com")
        assert waf_row["status"] == "cooldown"
        assert waf_row["cooldown_until"] >= t0 + 10.0 + COOLDOWN_SEC - 1.0
        decs = {d.domain: d for d in st.get_decisions(nk, active_only=False)}
        dec = decs.get("waf.example.com")
        assert dec is not None and dec.layer == "vpn" and dec.strategy_id == "vpn-select"
    finally:
        st.close()


def test_classify_clash_connection_vpn_node_and_dpi_and_ai() -> None:
    """Real VPN node chains are NEVER classified as direct; DPI hosts on direct outbound become dpi."""
    from netdoctor.clash_api import classify_clash_connection

    # VPN node chain with protocol=[tls http] => vpn-select rule -> MUST be "vpn"
    layer, out = classify_clash_connection(
        {
            "chains": ["FIхельс...", "vpn-select"],
            "rule": "protocol=[tls http] => vpn-select",
            "metadata": {"host": "v.redd.it"},
        }
    )
    assert layer == "vpn"
    assert out == "FIхельс..."

    # Direct outbound whose host is in active dpi_domains -> "dpi"
    layer_dpi, out_dpi = classify_clash_connection(
        {
            "chains": ["direct"],
            "rule": "final",
            "metadata": {"host": "rr1.googlevideo.com"},
        },
        dpi_domains={"googlevideo.com"},
    )
    assert layer_dpi == "dpi"
    assert out_dpi == "direct"

    # Legacy AI chain / rs-ai rule -> unified "vpn" (v0.7.10)
    layer_ai, _ = classify_clash_connection(
        {
            "chains": ["FIхельс...", "vpn-ai"],
            "rule": "rule_set=[rs-ai] => vpn-ai",
            "metadata": {"host": "chatgpt.com"},
        }
    )
    assert layer_ai == "vpn"

    layer_ai2, _ = classify_clash_connection(
        {
            "chains": ["direct"],
            "rule": "rule_set",
            "rulePayload": "rs-ai",
            "metadata": {"host": "claude.ai"},
        }
    )
    assert layer_ai2 == "vpn"

    # Plain direct non-DPI -> "direct"
    layer_dir, out_dir = classify_clash_connection(
        {
            "chains": ["direct"],
            "rule": "rule_set=[geosite-ru] => direct",
            "metadata": {"host": "ya.ru"},
        },
        dpi_domains={"googlevideo.com"},
    )
    assert layer_dir == "direct"
    assert out_dir == "direct"


def test_adaptive_demotion_media_cdn_differential_probe(tmp_path: Path) -> None:
    """v.redd.it: Direct 404 (120ms) + VPN 404 -> demoted_direct; Direct 403 + VPN 200 -> vpn_verified."""
    db_path = str(tmp_path / "demotion_cdn.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        for h in ("d123.cloudfront.net", "blocked.example.com", "akamai.example.com"):
            st.upsert_vpn_usage_batch(
                [{"host": h, "bytes_delta": BYTES_THRESHOLD + 1024, "visits_delta": 3, "updated_at": t0}]
            )

        # 1) Media CDN root returns 404 both Direct and VPN -> safe to demote to direct
        r_cdn = mgr.probe_and_demote_host(
            "d123.cloudfront.net",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": 404, "latency_ms": 120.0, "bytes_read": 65536},
            vpn_probe_fn=lambda _h: {"ok": False, "status_code": 404, "latency_ms": 200.0, "bytes_read": 65536},
            now=t0,
        )
        assert r_cdn["action"] == "demoted_direct"
        assert r_cdn["vpn_ref_status"] == 404
        assert st.get_vpn_usage("d123.cloudfront.net")["status"] == "demoted_direct"

        # 2) Geo-blocked host: Direct returns 403, VPN returns 200 -> DO NOT demote
        r_geo = mgr.probe_and_demote_host(
            "blocked.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 100.0, "bytes_read": 65536},
            vpn_probe_fn=lambda _h: {"ok": True, "status_code": 200, "latency_ms": 180.0, "bytes_read": 65536},
            now=t0,
        )
        assert r_geo["action"] == "vpn_verified"
        assert r_geo["vpn_ref_status"] == 200

        # 3) Akamai WAF 403 Reference # -> never demote even if VPN probe returned 403
        r_waf = mgr.probe_and_demote_host(
            "akamai.example.com",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {
                "ok": False,
                "status_code": 403,
                "latency_ms": 90.0,
                "bytes_read": 65536,
                "body": "Access Denied Reference #18.abc",
            },
            vpn_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 180.0, "bytes_read": 65536},
            now=t0,
        )
        assert r_waf["action"] == "vpn_verified"
    finally:
        st.close()


def test_demoted_hosts_priority_above_tls_http_in_singbox_and_check(tmp_path: Path) -> None:
    """Demoted direct and DPI hosts emit exact domain -> direct strictly ABOVE protocol=[tls, http] => vpn-select."""
    cfg_path = tmp_path / "sing-box.json"
    rules_dir = tmp_path / "rules"
    decisions = [
        Decision(
            network_key="AS1:home",
            domain="v.redd.it",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=DEMOTION_SOURCE,
            status="active",
            pinned=True,
        ),
        Decision(
            network_key="AS1:home",
            domain="media.example.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_syndata_multisplit_seqovl",
            status="offloaded",
            pinned=False,
        ),
    ]
    vpn_node = VpnNode(
        tag="fi-helsinki",
        protocol="vless",
        server="198.51.100.20",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "fi-helsinki",
            "server": "198.51.100.20",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
        region="eu",
    )
    sb_cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[vpn_node],
        output_path=cfg_path,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        offload_enabled=True,
    )
    route_rules = sb_cfg["route"]["rules"]
    inline_demoted_idx = next(
        (
            i
            for i, r in enumerate(route_rules)
            if r.get("outbound") == "direct"
            and set(r.get("domain") or []) & {"v.redd.it", "media.example.com"}
        ),
        -1,
    )
    assert inline_demoted_idx == -1, f"Demoted hosts must not be duplicated inline in sing-box.json: {route_rules}"
    direct_rs_idx = next(
        (
            i
            for i, r in enumerate(route_rules)
            if r.get("outbound") == "direct" and "rs-direct" in (r.get("rule_set") or [])
        ),
        -1,
    )
    tls_http_idx = next(
        (
            i
            for i, r in enumerate(route_rules)
            if r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select"
        ),
        -1,
    )
    assert direct_rs_idx >= 0, f"Missing rs-direct => direct rule in {route_rules}"
    assert tls_http_idx >= 0, "Missing protocol=[tls, http] => vpn-select rule"
    assert direct_rs_idx < tls_http_idx

    rs_direct = json.loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    rs_direct_doms = set(rs_direct["rules"][0]["domain_suffix"])
    assert "v.redd.it" in rs_direct_doms
    assert "media.example.com" in rs_direct_doms

    # Adding another demoted host (e.g. lrclib.net) must update rs-direct.json without changing sing-box.json bytes
    cfg_bytes_before = cfg_path.read_bytes()
    decisions_with_lrclib = [
        *decisions,
        Decision(
            network_key="AS1:home",
            domain="lrclib.net",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=DEMOTION_SOURCE,
            status="active",
            pinned=False,
        ),
    ]
    generate_singbox_config(
        decisions=decisions_with_lrclib,
        vpn_nodes=[vpn_node],
        output_path=cfg_path,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        offload_enabled=True,
    )
    assert cfg_path.read_bytes() == cfg_bytes_before, "sing-box.json hash changed when adding demoted domain"
    rs_direct_after = json.loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    assert "lrclib.net" in set(rs_direct_after["rules"][0]["domain_suffix"])

    sb_exe = BIN_DIR / "sing-box.exe"
    if sb_exe.is_file():
        chk = subprocess.run(
            [str(sb_exe), "check", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert chk.returncode == 0, chk.stderr


def test_demotion_calls_apply_configs_cb_and_resets_legacy_vpn_verified_once(tmp_path: Path) -> None:
    """AdaptiveDemotion invokes apply_configs_cb/post_demote_cb and resets legacy vpn_verified rows once."""
    db_path = str(tmp_path / "demotion_cb.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    applied_calls: list[str] = []
    post_calls: list[tuple[str, str, str]] = []
    try:
        st.upsert_vpn_usage_batch(
            [{"host": "d123.cloudfront.net", "bytes_delta": BYTES_THRESHOLD + 500, "visits_delta": 3, "updated_at": t0}]
        )
        st.update_vpn_usage_status("d123.cloudfront.net", "vpn_verified", cooldown_until=t0 + COOLDOWN_SEC, updated_at=t0)

        assert mgr.reset_legacy_vpn_verified_once(st) == 1
        assert st.get_vpn_usage("d123.cloudfront.net")["status"] == "tracking"
        assert st.get_vpn_usage("d123.cloudfront.net")["cooldown_until"] == 0.0
        # Calling again is a no-op because flag is persisted
        st.update_vpn_usage_status("d123.cloudfront.net", "vpn_verified", cooldown_until=t0 + COOLDOWN_SEC, updated_at=t0)
        assert mgr.reset_legacy_vpn_verified_once(st) == 0

        # Manually re-open for demotion callback test
        st.update_vpn_usage_status("d123.cloudfront.net", "tracking", cooldown_until=0.0, updated_at=t0)
        res = mgr.probe_and_demote_host(
            "d123.cloudfront.net",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": True, "status_code": 200, "latency_ms": 95.0},
            apply_configs_cb=lambda: applied_calls.append("reloaded"),
            post_demote_cb=lambda h, l, s: post_calls.append((h, l, s)),
            now=t0,
        )
        assert res["action"] == "demoted_direct"
        assert applied_calls == ["reloaded"]
        assert post_calls == [("d123.cloudfront.net", "direct", DEMOTION_SOURCE)]
    finally:
        st.close()


def test_v074_vpn_ref_none_sets_short_retry_cooldown_instead_of_vpn_verified(tmp_path: Path) -> None:
    """When vpn_ref returns None/timeout on a 403 host like v.redd.it, stay in tracking with ~10m cooldown."""
    from netdoctor.core.demotion import VPN_REF_RETRY_COOLDOWN_SEC

    db_path = str(tmp_path / "demotion_v074.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        st.upsert_vpn_usage_batch(
            [{"host": "d123.cloudfront.net", "bytes_delta": BYTES_THRESHOLD + 500, "visits_delta": 3, "updated_at": t0}]
        )
        res = mgr.probe_and_demote_host(
            "d123.cloudfront.net",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 671.0, "bytes_read": 65536, "body_head": "forbidden"},
            dpi_probe_fn=lambda _h, _s: {"ok": False, "status_code": 403, "latency_ms": 1632.0, "bytes_read": 65536, "body_head": "forbidden"},
            vpn_probe_fn=lambda _h: None,  # type: ignore[return-value]
            now=t0,
        )
        assert res["action"] == "retry_later"
        assert res["reason"] == "vpn_ref_unavailable"
        assert res["cooldown_until"] == pytest.approx(t0 + VPN_REF_RETRY_COOLDOWN_SEC)

        row = st.get_vpn_usage("d123.cloudfront.net")
        assert row is not None
        assert row["status"] == "tracking"
        assert row["status"] != "vpn_verified"
        assert row["cooldown_until"] == pytest.approx(t0 + 600.0)

        # Also test timeout dict from vpn_ref
        st.update_vpn_usage_status("d123.cloudfront.net", "tracking", cooldown_until=0.0, updated_at=t0)
        res_to = mgr.probe_and_demote_host(
            "d123.cloudfront.net",
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 500.0, "bytes_read": 65536, "body_head": "forbidden"},
            dpi_probe_fn=lambda _h, _s: {"ok": False, "status_code": 403, "latency_ms": 900.0, "bytes_read": 65536, "body_head": "forbidden"},
            vpn_probe_fn=lambda _h: {"ok": False, "status_code": None, "timeout": True},
            now=t0,
        )
        assert res_to["action"] == "retry_later"
        assert st.get_vpn_usage("d123.cloudfront.net")["status"] == "tracking"

        # One-time v0.7.4 reset unlocks vpn_verified rows and persists flag
        st.update_vpn_usage_status("d123.cloudfront.net", "vpn_verified", cooldown_until=t0 + COOLDOWN_SEC, updated_at=t0)
        assert mgr.reset_vpn_ref_bug_v074_once(st) == 1
        assert st.get_setting("demotion_vpn_ref_fix_v074", "") == "1"
        assert st.get_vpn_usage("d123.cloudfront.net")["status"] == "tracking"
        assert st.get_vpn_usage("d123.cloudfront.net")["cooldown_until"] == 0.0
        st.update_vpn_usage_status("d123.cloudfront.net", "vpn_verified", cooldown_until=t0 + COOLDOWN_SEC, updated_at=t0)
        assert mgr.reset_vpn_ref_bug_v074_once(st) == 0
    finally:
        st.close()


def test_v074_microsoft_vs_cdn_in_direct_cdn_and_traffic_preserved_across_reload(tmp_path: Path) -> None:
    """download.visualstudio.microsoft.com matches direct_cdn; ApiContext preserves started_at & layer_bytes."""
    from unittest.mock import MagicMock

    from netdoctor.api.server import ApiContext
    from netdoctor.core.services import get_direct_cdn_domains

    direct_cdn = set(get_direct_cdn_domains(country_cc="ru"))
    for host in (
        "visualstudio.com",
        "download.visualstudio.microsoft.com",
        "download.microsoft.com",
        "msedge.net",
    ):
        assert any(host == d or host.endswith("." + d) for d in direct_cdn), f"{host} missing from direct_cdn"

    # ApiContext preserves started_at and session_layer_bytes while sing-box reloads (running=True)
    fake_engine = MagicMock()
    fake_engine.db_path = None
    fake_engine.clash_api.get_connections_sync.return_value = {
        "uploadTotal": 1000,
        "downloadTotal": 5000,
        "connections": [
            {
                "id": "conn-1",
                "upload": 1000,
                "download": 5000,
                "chains": ["direct"],
                "metadata": {"host": "download.visualstudio.microsoft.com"},
            }
        ],
    }
    fake_engine._dpi_routes_cache = {}
    ctx = ApiContext(fake_engine)
    s1 = ctx.sample_traffic(running=True, snap={"stack_mode": "hybrid", "processes": {}})
    orig_started_at = s1["started_at"]
    assert orig_started_at is not None
    assert s1["layer_bytes"]["direct"] == 6000

    # Simulate sing-box PID restart while running remains True
    ctx._traffic_cache_ts = 0.0
    fake_engine.clash_api.get_connections_sync.return_value = {
        "uploadTotal": 1500,
        "downloadTotal": 6000,
        "connections": [
            {
                "id": "conn-2",
                "upload": 500,
                "download": 1000,
                "chains": ["direct"],
                "metadata": {"host": "www.google.com"},
            }
        ],
    }
    s2 = ctx.sample_traffic(running=True, snap={"stack_mode": "hybrid", "processes": {"sing-box": {"pid": 99999}}})
    assert s2["started_at"] == orig_started_at
    assert s2["layer_bytes"]["direct"] == 7500


def test_v075_demotion_single_apply_and_probe_budget(tmp_path: Path) -> None:
    """reload_singbox_if_changed calls trigger_apply_configs once; demotion respects probe budget."""
    from unittest.mock import patch

    from netdoctor.core.demotion import CANDIDATE_PROBE_BUDGET_SEC
    from netdoctor.models import Strategy

    db_path = str(tmp_path / "demotion_v075.db")
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    sb_cfg = cfg_dir / "sing-box.json"
    sb_cfg.write_text("{}", encoding="utf-8")

    # 1. Verify single trigger_apply_configs call inside reload_singbox_if_changed -> reload_singbox
    engine = NetdoctorEngine(
        db_path=db_path,
        configs_dir=cfg_dir,
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=BIN_DIR,
    )
    apply_calls = 0

    def _fake_apply(iface=None, allow_live_xray_port_change=True):
        nonlocal apply_calls
        apply_calls += 1
        return {
            "singbox_config": str(sb_cfg),
            "singbox_valid": True,
            "xray_config": "",
            "xray_bridge_count": 0,
        }

    with patch.object(engine, "trigger_apply_configs", side_effect=_fake_apply), patch(
        "netdoctor.core.engine._is_admin", return_value=False
    ):
        engine.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=False)
    assert apply_calls == 1, f"Expected 1 trigger_apply_configs call, got {apply_calls}"

    # 2. Verify 265 KB with 8 visits is skipped, and probe budget halts excessive DPI retries
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        assert MIN_VISIT_BYTES == 1024 * 1024
        st.upsert_vpn_usage_batch(
            [{"host": "tr6.snapchat.com", "bytes_delta": 265_850, "visits_delta": 8, "updated_at": t0}]
        )
        assert mgr.is_eligible_for_demotion("tr6.snapchat.com", st, nk, now=t0) == (False, "below_threshold")

        # Probe budget test: mock monotonic jump past CANDIDATE_PROBE_BUDGET_SEC
        st.upsert_strategies(
            [
                Strategy(id="s1", name="s1", protocol=Protocol.TLS, family="general", args_template=[]),
                Strategy(id="s2", name="s2", protocol=Protocol.TLS, family="general", args_template=[]),
                Strategy(id="s3", name="s3", protocol=Protocol.TLS, family="general", args_template=[]),
            ]
        )
        st.upsert_vpn_usage_batch(
            [{"host": "slow.example.com", "bytes_delta": BYTES_THRESHOLD + 100, "visits_delta": 3, "updated_at": t0}]
        )
        dpi_attempts = []
        clock = {"now": 100.0}

        def _fake_monotonic():
            return clock["now"]

        def _slow_direct(_h):
            clock["now"] += CANDIDATE_PROBE_BUDGET_SEC + 1.0
            return {"ok": False, "timeout": True}

        def _dpi_fn(_h, sid):
            dpi_attempts.append(sid)
            return {"ok": False, "timeout": True}

        with patch("netdoctor.core.demotion.time.monotonic", side_effect=_fake_monotonic):
            res = mgr.probe_and_demote_host(
                "slow.example.com",
                storage=st,
                network_key=nk,
                direct_probe_fn=_slow_direct,
                dpi_probe_fn=_dpi_fn,
                now=t0,
            )
        assert res["action"] == "vpn_verified"
        assert dpi_attempts == [], f"Expected DPI retries halted by budget, got {dpi_attempts}"
    finally:
        st.close()


def test_v076_session_root_lock_and_cleanup_migration(tmp_path: Path) -> None:
    """AdaptiveDemotion blocks all subdomains of locked session roots and cleans legacy auto_demotion rows."""
    db_path = str(tmp_path / "demotion_v076.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    try:
        st.set_setting("routing_ai_route", "vpn_ai")
        for h in ("accounts.google.com", "www.google.com", "play.google.com", "www.reddit.com"):
            st.upsert_vpn_usage_batch(
                [{"host": h, "bytes_delta": BYTES_THRESHOLD + 1000, "visits_delta": 5, "updated_at": t0}]
            )

        ok, reason = mgr.is_eligible_for_demotion("accounts.google.com", st, nk, now=t0)
        assert ok is False, "accounts.google.com must be locked"
        assert reason == "rs_ai"
        for g_host in ("www.google.com", "play.google.com"):
            ok, reason = mgr.is_eligible_for_demotion(g_host, st, nk, now=t0)
            assert ok is False, f"{g_host} must be locked"
            assert reason == "session_root_lock:ai"

        # Neutral host remains eligible
        assert mgr.is_eligible_for_demotion("www.reddit.com", st, nk, now=t0) == (True, "eligible")

        # Seed legacy auto_demotion rows for locked roots + a manual pinned=1 row + unrelated reddit row
        for h, pinned, strat in (
            ("www.google.com", False, DEMOTION_SOURCE),
            ("accounts.google.com", False, DEMOTION_SOURCE),
            ("play.google.com", False, DEMOTION_SOURCE),
            ("docs.google.com", True, "direct"),
            ("www.reddit.com", False, DEMOTION_SOURCE),
        ):
            st.save_decision(
                Decision(
                    network_key=nk,
                    domain=h,
                    protocol=Protocol.TLS,
                    layer="direct",
                    strategy_id=strat,
                    status="active",
                    pinned=pinned,
                ),
                preserve_subdomain=True,
            )

        cleaned = mgr.cleanup_locked_roots_v076_once(st)
        assert cleaned >= 6
        assert st.get_setting("demotion_root_lock_cleanup_v076", "") == "1"

        # Calling again is a no-op
        assert mgr.cleanup_locked_roots_v076_once(st) == 0

        decs = {d.domain: d for d in st.get_decisions(nk)}
        for removed in ("www.google.com", "accounts.google.com", "play.google.com"):
            assert removed not in decs, f"{removed} should have been cleaned"
            assert st.get_vpn_usage(removed) is None

        # Pinned row and unrelated reddit row are preserved
        assert "docs.google.com" in decs and decs["docs.google.com"].pinned is True
        assert "www.reddit.com" in decs
        assert st.get_vpn_usage("www.reddit.com") is not None
    finally:
        st.close()


def test_v076_bundle_affinity_priority_and_quic_reject(tmp_path: Path) -> None:
    """In hybrid vpn_ai mode, AI roots go to rs-ai + QUIC reject while DPI YouTube and dl.google.com stay prioritized."""
    from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config

    decisions = [
        # Tier 3 DPI YouTube cluster (offloaded to winws2)
        Decision(network_key="k", domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="offloaded"),
        Decision(network_key="k", domain="youtubei.googleapis.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="offloaded"),
        # Stale conflicting vpn decision under AI root
        Decision(network_key="k", domain="signaler-pa.clients6.google.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", status="active"),
        # Manual pinned=1 override for a specific Google host
        Decision(network_key="k", domain="manual.google.com", protocol=Protocol.TLS, layer="direct", strategy_id="manual", status="active", pinned=True),
    ]
    payload = build_singbox_rulesets_payload(
        decisions,
        has_usable_vpn=True,
        routing_mode="vpn_first",
        country_cc="ru",
        ai_route="vpn_ai",
        cdn_games_direct=True,
        quic_policy="reject",
    )
    rs_ai = set(payload["rs-ai"][0]["domain_suffix"])
    rs_direct = set(payload["rs-direct"][0]["domain_suffix"])
    rs_vpn = set(payload["rs-vpn"][0]["domain_suffix"]) if payload["rs-vpn"] and "domain_suffix" in payload["rs-vpn"][0] else set()
    rs_quic = set(payload["rs-quic-reject"][0]["domain_suffix"])

    assert "google.com" in rs_ai
    assert "openai.com" in rs_ai
    assert "google.com" in rs_quic
    assert "openai.com" in rs_quic
    assert "signaler-pa.clients6.google.com" not in rs_vpn

    # Tier 1 pinned, Tier 2 direct_cdn, Tier 3 DPI preserved in rs-direct
    assert "manual.google.com" in rs_direct
    assert "dl.google.com" in rs_direct
    assert "youtube.com" in rs_direct
    assert "youtubei.googleapis.com" in rs_direct

    rules_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    node = VpnNode(
        tag="nl-1",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={"type": "vless", "tag": "nl-1", "server": "198.51.100.10", "server_port": 443},
    )
    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[node],
        output_path=cfg_path,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        country_cc="ru",
        ai_route="vpn_ai",
        cdn_games_direct=True,
        quic_policy="reject",
    )
    route_rules = cfg["route"]["rules"]
    i_direct = next(i for i, r in enumerate(route_rules) if r.get("outbound") == "direct" and "rs-direct" in (r.get("rule_set") or []))
    i_ai = next(i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-ai"] and r.get("outbound") == "vpn-select")
    i_vpn = next(i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-vpn"] and r.get("outbound") == "vpn-select")
    assert i_direct < i_ai < i_vpn
    assert any(r.get("rule_set") == ["rs-quic-reject"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" for r in route_rules)

    # DNS order: rs-doh -> rs-direct -> rs-ai -> rs-vpn
    dns_rules = cfg["dns"]["rules"]
    d_doh = next(i for i, r in enumerate(dns_rules) if r.get("rule_set") == ["rs-doh"])
    d_dir = next(i for i, r in enumerate(dns_rules) if "rs-direct" in (r.get("rule_set") or []))
    d_ai = next(i for i, r in enumerate(dns_rules) if r.get("rule_set") == ["rs-ai"])
    d_vpn = next(i for i, r in enumerate(dns_rules) if "rs-vpn" in (r.get("rule_set") or []))
    assert d_doh < d_dir < d_ai < d_vpn


def test_adaptive_demotion_never_restarts_singbox_during_active_game_or_connections(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AdaptiveDemotion defers sing-box restart when a game (e.g. PathOfExileSteam.exe) is running."""
    from types import SimpleNamespace
    from unittest.mock import patch

    db_path = tmp_path / "demotion_game_guard.db"
    cfg_dir = tmp_path / "configs"
    logs_dir = tmp_path / "logs"
    lists_dir = tmp_path / "lists"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    rules_dir = cfg_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    sb_cfg = cfg_dir / "sing-box.json"
    sb_cfg.write_text('{"route":{"rules":[]}}', encoding="utf-8")

    st = Storage(str(db_path))
    st.set_setting("stack_mode", "hybrid")
    st.set_setting("vpn_to_dpi_offload", "1")
    st.close()

    engine = NetdoctorEngine(
        db_path=str(db_path),
        configs_dir=cfg_dir,
        logs_dir=logs_dir,
        lists_dir=lists_dir,
        bin_dir=BIN_DIR,
    )
    engine._last_singbox_hash = "old-hash-forcing-reload"
    engine._last_singbox_reload_ts = 0.0

    monkeypatch.setattr(
        engine,
        "_collect_processes_state",
        lambda: {"sing-box": {"running": True, "pid": 4242}},
    )
    monkeypatch.setattr(engine.clash_api, "get_connections_sync", lambda: {"connections": []})

    reloaded_calls: list[str] = []

    def _fake_reload_singbox(iface=None, *, pre_applied=None):
        reloaded_calls.append("reloaded")
        return {"ok": True, "reloaded": True}

    def _fake_apply(iface=None, allow_live_xray_port_change=True):
        # Simulate rs-direct.json being updated while sing-box.json hash differs from _last_singbox_hash
        (rules_dir / "rs-direct.json").write_text(
            json.dumps({"version": 3, "rules": [{"domain_suffix": ["lrclib.net"]}]}),
            encoding="utf-8",
        )
        return {
            "singbox_config": str(sb_cfg),
            "singbox_valid": True,
            "xray_config": "",
            "xray_bridge_count": 0,
        }

    monkeypatch.setattr(engine, "reload_singbox", _fake_reload_singbox)
    monkeypatch.setattr(engine, "trigger_apply_configs", _fake_apply)

    fake_proc = SimpleNamespace(info={"name": "PathOfExileSteam.exe"})
    captured_cb: dict[str, object] = {}

    def _capture_schedule(**kwargs):
        captured_cb["apply_configs_cb"] = kwargs["apply_configs_cb"]
        return True

    monkeypatch.setattr(engine.demotion, "schedule_tick_if_due", _capture_schedule)

    with patch("netdoctor.core.engine.psutil.process_iter", return_value=[fake_proc]):
        assert engine.schedule_demotion_tick_if_due() is True
        apply_cb = captured_cb["apply_configs_cb"]
        assert callable(apply_cb)
        apply_cb()

    assert reloaded_calls == [], "AdaptiveDemotion must NEVER restart sing-box while PoE is running"
    assert engine._pending_singbox_reload is True
    rs_direct = json.loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    assert "lrclib.net" in rs_direct["rules"][0]["domain_suffix"]


