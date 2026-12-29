"""Tests for v0.7.10: Unified VPN tunnel, Top-5 HTTPS verification, Sticky IP & AI Fail-Closed."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from netdoctor.api.server import create_app
from netdoctor.clash_api import classify_clash_connection
from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.domain_utils import LAYER_RU_MAP
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.policy_engine import PolicyEngine, _action_to_layer
from netdoctor.core.services import get_locked_session_roots, load_service_catalog
from netdoctor.models import VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.storage import Storage
from netdoctor.vpn import (
    is_egress_ru_tainted,
    is_obvious_ru_node,
    parse_cloudflare_trace,
    probe_https_trace_via_proxy,
)


def _make_node(tag: str, *, server: str = "1.2.3.4", port: int = 443, region: str = "eu") -> VpnNode:
    return VpnNode(
        tag=tag,
        display_name=tag,
        protocol="vless",
        server=server,
        server_port=port,
        region=region,
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    )


def _make_node_dict(tag: str, *, server: str = "1.2.3.4", port: int = 443, region: str = "eu") -> dict:
    return {
        "tag": tag,
        "display_name": tag,
        "protocol": "vless",
        "server": server,
        "server_port": port,
        "region": region,
        "enabled": True,
        "priority": 100,
        "subscription_id": "sub1",
        "raw_outbound": {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    }


def test_unified_vpn_tunnel_no_vpn_ai_outbound_and_keeps_quic_and_locks(tmp_path: Path) -> None:
    nodes = [_make_node("FI-1", region="eu"), _make_node("DE-2", region="eu")]
    rs_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        ruleset_dir=rs_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",  # legacy setting must normalize to unified vpn-select
    )
    out_tags = {o["tag"] for o in cfg["outbounds"]}
    assert "vpn-select" in out_tags
    assert "vpn-ai" not in out_tags

    dns_tags = {s["tag"] for s in cfg["dns"]["servers"]}
    assert "dns-vpn" in dns_tags
    assert "dns-ai" not in dns_tags

    # rs-ai routes to unified vpn-select (never vpn-ai)
    rs_ai_rules = [r for r in cfg["route"]["rules"] if r.get("rule_set") == ["rs-ai"]]
    assert rs_ai_rules and rs_ai_rules[0].get("outbound") == "vpn-select"

    # rs-ai DNS routes to dns-vpn
    rs_ai_dns = [r for r in cfg["dns"]["rules"] if r.get("rule_set") == ["rs-ai"]]
    assert rs_ai_dns and rs_ai_dns[0].get("server") == "dns-vpn"

    # QUIC reject rule for rs-quic-reject remains active and includes AI domains
    quic_rules = [
        r for r in cfg["route"]["rules"]
        if r.get("rule_set") == ["rs-quic-reject"] and r.get("network") == "udp" and r.get("port") == 443
    ]
    assert quic_rules and quic_rules[0].get("action") == "reject"

    # Session Root Lock stays intact in services.py (used by AdaptiveDemotion)
    locked = get_locked_session_roots(load_service_catalog(), ai_route_active=True)
    assert locked.get("anthropic.com") == "ai"
    assert locked.get("openai.com") == "ai"

    # Legacy layer="ai" normalizes cleanly to "vpn"
    assert _action_to_layer("ai") == "vpn"
    assert LAYER_RU_MAP["ai"] == "VPN"
    layer, _ = classify_clash_connection({"chains": ["vpn-ai", "FI-1"], "rule": "RuleSet", "rulePayload": "rs-ai"})
    assert layer == "vpn"
    layer2, _ = classify_clash_connection(
        {"chains": ["vpn-select", "FI-1"], "metadata": {"host": "chatgpt.com"}},
        ai_domains={"chatgpt.com"},
    )
    assert layer2 == "vpn"


def test_parse_cloudflare_trace_and_obvious_ru_node() -> None:
    sample = "fl=123f\nh=cloudflare.com\nip=1.2.3.4\nloc=FI\ntls=TLSv1.3\n"
    parsed = parse_cloudflare_trace(sample)
    assert parsed["loc"] == "FI"
    assert parsed["ip"] == "1.2.3.4"

    bad = "fl=123f\nloc=123\n"
    assert "loc" not in parse_cloudflare_trace(bad)

    assert is_obvious_ru_node({"tag": "RU Moscow", "display_name": "🇷🇺 Россия", "region": "other"})
    assert is_obvious_ru_node({"tag": "node-1", "display_name": "Белые списки #1", "region": "eu"})
    assert is_obvious_ru_node({"tag": "wl-2", "display_name": "DE White List", "region": "eu"})
    assert not is_obvious_ru_node({"tag": "FI-Fast", "display_name": "🇫🇮 Finland #1", "region": "eu"})


def test_probe_https_trace_via_proxy_parses_loc_and_fallback() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "cloudflare.com" in str(request.url):
            raise httpx.ConnectTimeout("primary timed out")
        return httpx.Response(200, text="fl=1\nip=5.6.7.8\nloc=NL\n")

    transport = httpx.MockTransport(handler)

    async def _run():
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            return await probe_https_trace_via_proxy("http://127.0.0.1:2081", timeout=3.5, client=client)

    res = asyncio.run(_run())
    assert res["https_verified"] is True
    assert res["verified_country"] == "NL"
    assert res["ru_egress"] is False
    assert isinstance(res["http_ttfb_ms"], int)
    assert len(calls) == 2


def test_top5_trace_verification_persists_and_excludes_ru_and_dead(tmp_path: Path) -> None:
    db = Storage(tmp_path / "test.db")
    # Re-opening DB must keep _ensure_column idempotent
    db.close()
    db = Storage(tmp_path / "test.db")
    try:
        orch = VpnLayerOrchestrator()
        nodes = [
            _make_node_dict("RU-Bypass", region="ru"),
            _make_node_dict("FI-FakeRU", region="eu"),
            _make_node_dict("DE-Zombie", region="eu"),
            _make_node_dict("NL-Real", region="eu"),
            _make_node_dict("SE-Real", region="eu"),
        ]

        async def tcp_ok(node: dict) -> tuple[bool, float | None, str]:
            rtts = {"RU-Bypass": 10.0, "FI-FakeRU": 20.0, "DE-Zombie": 25.0, "NL-Real": 40.0, "SE-Real": 50.0}
            return True, rtts[node["tag"]], "ok"

        async def trace_fn(node: dict) -> dict:
            t = node["tag"]
            if t == "FI-FakeRU":
                return {"https_verified": True, "verified_country": "RU", "http_ttfb_ms": 80, "ru_egress": True, "error": ""}
            if t == "DE-Zombie":
                return {"https_verified": False, "verified_country": None, "http_ttfb_ms": None, "ru_egress": False, "error": "timeout"}
            if t == "NL-Real":
                return {"https_verified": True, "verified_country": "NL", "http_ttfb_ms": 110, "ru_egress": False, "error": ""}
            if t == "SE-Real":
                return {"https_verified": True, "verified_country": "SE", "http_ttfb_ms": 120, "ru_egress": False, "error": ""}
            raise AssertionError(f"RU node should not be trace-probed: {t}")

        probed = asyncio.run(
            orch.probe_vpn_nodes(
                nodes,
                storage=db,
                tcp_probe_fn=tcp_ok,
                trace_probe_fn=trace_fn,
            )
        )
        by_tag = {n["tag"]: n for n in probed}
        assert by_tag["NL-Real"]["https_verified"] is True
        assert by_tag["NL-Real"]["verified_country"] == "NL"
        assert by_tag["NL-Real"]["ru_egress"] is False
        assert by_tag["FI-FakeRU"]["ru_egress"] is True
        assert by_tag["FI-FakeRU"]["geo_ru_tainted"] is True
        assert is_egress_ru_tainted(by_tag["FI-FakeRU"]) is True
        assert by_tag["DE-Zombie"]["alive"] is False
        assert by_tag["DE-Zombie"]["https_verified"] is False

        # Auto ranking puts verified non-RU nodes first and excludes RU-egress / obvious RU
        hmap = db.get_vpn_node_health_map()
        assert hmap["NL-Real"]["https_verified"] is True
        assert hmap["NL-Real"]["verified_country"] == "NL"
        assert hmap["NL-Real"]["http_ttfb_ms"] == 110
        assert hmap["FI-FakeRU"]["ru_egress"] is True

        ranked = orch.rank_candidates(nodes, hmap, mode="auto")
        ranked_tags = [n["tag"] for n in ranked]
        assert ranked_tags[0] == "NL-Real"
        assert "RU-Bypass" not in ranked_tags
        assert "FI-FakeRU" not in ranked_tags
    finally:
        db.close()


def test_sticky_ip_default_and_urltest_toggle(tmp_path: Path) -> None:
    nodes = [
        VpnNode(
            tag=f"EU-{i}",
            display_name=f"EU-{i}",
            protocol="vless",
            server=f"eu-{i}.vpn-test.example",
            server_port=443,
            region="eu",
            enabled=True,
            raw_outbound={
                "type": "vless",
                "tag": f"EU-{i}",
                "server": f"eu-{i}.vpn-test.example",
                "server_port": 443,
                "uuid": f"11111111-2222-3333-4444-55555555550{i}",
            },
        )
        for i in range(1, 8)
    ]
    verified_top5 = ["EU-3", "EU-1", "EU-5", "EU-2", "EU-4"]

    cfg_sticky = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        ruleset_dir=tmp_path / "rules_sticky",
        write_rulesets=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        vpn_sticky_ip=True,
        verified_top5_tags=verified_top5,
    )
    sel_sticky = next(o for o in cfg_sticky["outbounds"] if o["tag"] == "vpn-select")
    assert sel_sticky["default"] == "EU-3"  # single pinned concrete node, NOT vpn-auto

    cfg_auto = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        ruleset_dir=tmp_path / "rules_auto",
        write_rulesets=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        vpn_sticky_ip=False,
        verified_top5_tags=verified_top5,
    )
    sel_auto = next(o for o in cfg_auto["outbounds"] if o["tag"] == "vpn-select")
    auto_group = next(o for o in cfg_auto["outbounds"] if o["tag"] == "vpn-auto")
    assert sel_auto["default"] == "vpn-auto"
    assert auto_group["outbounds"] == verified_top5


def test_sticky_ip_api_endpoint_roundtrip(tmp_path: Path) -> None:
    engine = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
    )
    app = create_app(engine, api_token="tok-test")
    client = TestClient(app)
    headers = {"X-Netdoctor-Token": "tok-test"}

    ov0 = client.get("/api/v1/vpn/overview", headers=headers)
    assert ov0.status_code == 200
    assert ov0.json()["sticky_ip"] is True

    with patch.object(engine, "trigger_apply_configs", return_value={}):
        r_off = client.post("/api/v1/vpn/sticky-ip", json={"sticky_ip": False}, headers=headers)
        assert r_off.status_code == 200
        assert r_off.json()["data"]["sticky_ip"] is False

    ov1 = client.get("/api/v1/vpn/overview", headers=headers)
    assert ov1.status_code == 200
    assert ov1.json()["sticky_ip"] is False


def test_fail_closed_ai_in_hybrid_without_alive_vpn_and_open_in_dpi_only(tmp_path: Path) -> None:
    # Case 1: hybrid with NO VPN nodes at all
    rs_dir_1 = tmp_path / "rules_empty"
    cfg_empty = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        ruleset_dir=rs_dir_1,
        write_rulesets=True,
        routing_mode="no_vpn",
        stack_mode="hybrid",
    )
    rs_ai_reject = [r for r in cfg_empty["route"]["rules"] if r.get("rule_set") == ["rs-ai"]]
    assert rs_ai_reject and rs_ai_reject[0].get("action") == "reject"
    payload_empty = build_singbox_rulesets_payload(
        [],
        has_usable_vpn=False,
        routing_mode="no_vpn",
        stack_mode="hybrid",
    )
    ai_doms = set(payload_empty["rs-ai"][0]["domain_suffix"])
    assert "claude.ai" in ai_doms
    assert "chatgpt.com" in ai_doms
    assert "gemini.google.com" in ai_doms
    assert "google.com" not in ai_doms

    # Case 2: hybrid with all VPN nodes quarantined
    dead_node = _make_node("DE-Dead", region="eu")
    rs_dir_2 = tmp_path / "rules_dead"
    cfg_dead = generate_singbox_config(
        decisions=[],
        vpn_nodes=[dead_node],
        quarantined_tags={"DE-Dead"},
        ruleset_dir=rs_dir_2,
        write_rulesets=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
    )
    rs_ai_dead_reject = [r for r in cfg_dead["route"]["rules"] if r.get("rule_set") == ["rs-ai"]]
    assert rs_ai_dead_reject and rs_ai_dead_reject[0].get("action") == "reject"

    # Case 3: dpi_only mode must NOT reject rs-ai
    rs_dir_3 = tmp_path / "rules_dpi"
    cfg_dpi = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        ruleset_dir=rs_dir_3,
        write_rulesets=True,
        routing_mode="dpi_only",
        stack_mode="dpi_only",
    )
    assert not any(r.get("rule_set") == ["rs-ai"] and r.get("action") == "reject" for r in cfg_dpi["route"]["rules"])


def test_top5_pool_recalculates_after_latency_shift(tmp_path: Path) -> None:
    from unittest.mock import patch
    from fastapi.testclient import TestClient

    from netdoctor.api.server import create_app
    from netdoctor.core.engine import NetdoctorEngine

    engine = NetdoctorEngine(
        db_path=str(tmp_path / "t.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
    )
    st = Storage(engine.db_path)
    try:
        node_rows = [
            {
                "tag": tag,
                "display_name": f"NL {tag}",
                "protocol": "vless",
                "server": f"198.51.100.{idx}",
                "port": 443,
                "region": "nl",
                "priority": 100,
                "enabled": True,
                "raw_config": {"type": "vless", "tag": tag, "server": f"198.51.100.{idx}", "server_port": 443},
            }
            for idx, tag in enumerate(["N1", "N2", "N3", "N4", "N5", "N6", "N7"], start=1)
        ]
        st.save_subscription("sub1", "https://example.com/sub", node_rows, name="Sub 1")
        # Initial EWMA favors N1..N5 (100..250ms); N6/N7 are slower (750/850ms).
        initial_ewma = {"N1": 100.0, "N2": 140.0, "N3": 180.0, "N4": 220.0, "N5": 250.0, "N6": 750.0, "N7": 850.0}
        for tag, ewma in initial_ewma.items():
            st.upsert_vpn_node_health(
                {
                    "node_tag": tag,
                    "subscription_id": "sub1",
                    "cb_state": "closed",
                    "consecutive_fails": 0,
                    "ewma_rtt_ms": ewma,
                    "protocol_ok": 1,
                    "https_verified": 1,
                    "verified_country": "NL",
                    "ru_egress": 0,
                }
            )
        raw_nodes = st.get_all_subscription_nodes()
    finally:
        st.close()

    # After re-probing, N4=602ms and N5=954ms become slow while N6=298ms and N7=573ms become faster,
    # even though stale EWMA still favors N4/N5 over N6/N7.
    shifted_pings = {"N1": 120.0, "N2": 150.0, "N3": 210.0, "N4": 602.0, "N5": 954.0, "N6": 298.0, "N7": 573.0}
    probed_nodes = [
        {
            **n,
            "alive": True,
            "ping_ms": shifted_pings[n["tag"]],
            "cb_state": "closed",
            "consecutive_fails": 0,
            "https_verified": True,
            "verified_country": "NL",
            "ru_egress": False,
        }
        for n in raw_nodes
    ]

    async def _fake_check_health(nodes, **_kw):
        return {
            "nodes": probed_nodes,
            "alive_count": len(probed_nodes),
            "best_node": "N1",
            "best_ping_ms": 120.0,
            "tg_proxy_alive": False,
        }

    app = create_app(engine, api_token="tok-top5")
    client = TestClient(app)
    headers = {"X-Netdoctor-Token": "tok-top5"}

    with (
        patch.object(engine, "_collect_processes_state", return_value={"sing-box": {"running": False}}),
        patch.object(engine.orchestrator.vpn, "check_health", side_effect=_fake_check_health),
        patch.object(engine, "trigger_apply_configs") as mock_apply,
        patch.object(engine, "_ensure_auto_ai_node"),
        patch.object(engine, "_maybe_trigger_sub_refresh_from_probes"),
    ):
        engine.probe_all_vpn_nodes()
        assert mock_apply.call_count == 1

    # 1. API overview immediately reflects recalculated Top-5 (excludes N4 602ms & N5 954ms)
    resp = client.get("/api/v1/vpn/overview", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    expected_top5 = ["N1", "N2", "N3", "N6", "N7"]
    assert body["top5_pool"] == expected_top5
    rank_by_tag = {n["tag"]: n["top5_rank"] for n in body["nodes"]}
    assert [rank_by_tag[t] for t in expected_top5] == [1, 2, 3, 4, 5]
    assert rank_by_tag["N4"] is None
    assert rank_by_tag["N5"] is None

    # 2. Config helper and generate_singbox_config use the exact same Top-5 pool
    st2 = Storage(engine.db_path)
    try:
        hmap = st2.get_vpn_node_health_map()
    finally:
        st2.close()
    computed = engine._compute_verified_top5_tags(raw_nodes, hmap)
    assert computed == expected_top5

    vpn_objs = [_make_node(t, region="nl") for t in ["N1", "N2", "N3", "N4", "N5", "N6", "N7"]]
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=vpn_objs,
        verified_top5_tags=computed,
        ruleset_dir=tmp_path / "rs_top5",
        write_rulesets=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
    )
    vpn_auto = next(o for o in cfg["outbounds"] if o.get("tag") == "vpn-auto")
    assert vpn_auto["outbounds"] == expected_top5
