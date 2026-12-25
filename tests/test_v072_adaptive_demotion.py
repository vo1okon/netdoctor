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
    assert "vpn-ai" in outbound_tags

    route_rules = sb_cfg.get("route", {}).get("rules", [])
    rs_ai_idx = next(
        (i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-ai"] and r.get("outbound") == "vpn-ai"),
        -1,
    )
    rs_vpn_idx = next(
        (i for i, r in enumerate(route_rules) if r.get("rule_set") == ["rs-vpn"]),
        len(route_rules),
    )
    assert rs_ai_idx >= 0, "Missing rs-ai -> vpn-ai rule"
    assert rs_ai_idx < rs_vpn_idx, "rs-ai rule must come before rs-vpn"

    dns_rules = sb_cfg.get("dns", {}).get("rules", [])
    assert any(r.get("rule_set") == ["rs-ai"] and r.get("server") == "dns-ai" for r in dns_rules)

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
