"""Regression tests for GUI treeview hang, Xray/sing-box port desync, mass-failure guard, and fail-closed Gemini probe."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from netdoctor.core.engine import NetdoctorEngine, _recover_xray_bridge_ports_from_disk
from netdoctor.gui import format_active_route_header, format_clean_egress_status
from netdoctor.orchestrators import VpnLayerOrchestrator, is_clean_egress_verified
from netdoctor.storage import Storage
from netdoctor.vpn import CLEAN_EGRESS_PROBE_VERSION, probe_clean_egress_detailed_via_proxy


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )


def test_recover_xray_bridge_ports_from_disk_intersects_configs(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "sing-box.json").write_text(
        json.dumps(
            {
                "outbounds": [
                    {"tag": "AI-Node", "type": "socks", "server": "127.0.0.1", "server_port": 18794},
                    {"tag": "Stale-Node", "type": "socks", "server": "127.0.0.1", "server_port": 19999},
                    {"tag": "Direct-WS", "type": "vless", "server": "example.com", "server_port": 443},
                ]
            }
        ),
        encoding="utf-8",
    )
    (cfg_dir / "xray.json").write_text(
        json.dumps(
            {
                "inbounds": [
                    {"tag": "ib-1", "protocol": "socks", "port": 18794},
                    {"tag": "ib-2", "protocol": "socks", "port": 18200},
                ]
            }
        ),
        encoding="utf-8",
    )
    recovered = _recover_xray_bridge_ports_from_disk(cfg_dir)
    assert recovered == {"AI-Node": 18794}


def test_set_vpn_ai_node_preserves_live_xray_ports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "default",
            "https://example.com/sub",
            [
                {
                    "tag": "EU-AI",
                    "protocol": "vless",
                    "server": "ai.example.com",
                    "server_port": 8443,
                    "enabled": True,
                }
            ],
        )
    finally:
        st.close()

    captured: list[bool] = []

    def fake_apply(*args: Any, allow_live_xray_port_change: bool = True, **kwargs: Any) -> dict[str, Any]:
        captured.append(allow_live_xray_port_change)
        return {"ok": True}

    monkeypatch.setattr(eng, "trigger_apply_configs", fake_apply)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": False}})

    res = eng.set_vpn_ai_node("EU-AI")
    assert res["ok"] is True
    assert captured == [False]


def test_probe_vpn_nodes_mass_failure_preserves_healthy_db_rows(tmp_path: Path) -> None:
    db = tmp_path / "netdoctor.db"
    st = Storage(db)
    nodes = [
        {"tag": f"N-{i}", "protocol": "vless", "server": f"198.51.100.{i}", "server_port": 443, "enabled": True}
        for i in range(1, 5)
    ]
    st.save_subscription("default", "https://example.com/sub", nodes)
    for n in nodes:
        st.upsert_vpn_node_health(
            {
                "node_tag": n["tag"],
                "cb_state": "closed",
                "consecutive_fails": 0,
                "ewma_rtt_ms": 120.0,
                "protocol_ok": 1,
                "last_error": "",
            }
        )

    async def always_reset(_node: dict[str, Any]) -> tuple[bool, float | None, str]:
        return False, None, "reset"

    async def ctrl_ok(timeout: float = 1.5) -> bool:
        return True

    try:
        orch = VpnLayerOrchestrator()
        probed = asyncio.run(
            orch.probe_vpn_nodes(
                nodes,
                storage=st,
                tcp_probe_fn=always_reset,
                control_host_check_fn=ctrl_ok,
            )
        )
        assert all(p["probe_result"] == "transient_timeout" for p in probed)
        hmap = st.get_vpn_node_health_map()
        for n in nodes:
            rec = hmap[n["tag"]]
            assert rec["last_error"] == "transient_timeout"
            assert rec["consecutive_fails"] == 0
            assert rec["ewma_rtt_ms"] == 120.0
    finally:
        st.close()


def test_probe_clean_egress_fail_closed_and_zz_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    import netdoctor.vpn as vpn_mod

    async def fake_geo(proxy_url: str, *, timeout: float = 3.5) -> str:
        return "PL"

    payloads = {
        "missing": "<html><title>Gemini</title><body>no country token</body></html>",
        "zz": '<html><script>WIZ_global_data={"vXmutd":"%.@.\\"ZZ\\",\\"ZZ\\",\\"abc\\"]"};</script></html>',
        "au": '<html><script>WIZ_global_data={"vXmutd":"%.@.\\"AU\\",\\"ZZ\\",\\"abc\\"]"};</script></html>',
    }
    cur = {"k": "missing"}

    class FakeResp:
        status_code = 200
        headers: dict[str, str] = {}
        history: tuple[Any, ...] = ()
        url = "https://gemini.google.com/app"

        @property
        def text(self) -> str:
            return payloads[cur["k"]]

    class FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert kwargs.get("follow_redirects") is True

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, headers: dict[str, str] | None = None) -> FakeResp:
            assert url == "https://gemini.google.com/app"
            return FakeResp()

    monkeypatch.setattr(vpn_mod, "probe_egress_country_via_proxy", fake_geo)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    geo, clean, reason = asyncio.run(probe_clean_egress_detailed_via_proxy("http://127.0.0.1:2081"))
    assert (geo, clean, reason) == ("PL", None, "gemini_unverified")

    cur["k"] = "zz"
    geo, clean, reason = asyncio.run(probe_clean_egress_detailed_via_proxy("http://127.0.0.1:2081"))
    assert (geo, clean, reason) == ("PL", False, "gemini_google_geo=ZZ")

    cur["k"] = "au"
    geo, clean, reason = asyncio.run(probe_clean_egress_detailed_via_proxy("http://127.0.0.1:2081"))
    assert (geo, clean, reason) == ("PL", True, "gemini_ok(AU)")


def test_clean_egress_cache_expiry_and_honest_ui_labels() -> None:
    stale_rec = {
        "effective_geo": "PL",
        "geo_checked_at": "2026-12-20T17:00:00+03:00",
        "geo_ru_tainted": False,
        "target_caps": {"clean_egress": True},
    }
    assert is_clean_egress_verified(stale_rec) is False
    assert VpnLayerOrchestrator._is_geo_check_needed(stale_rec, force=False) is True

    st, rsn = format_clean_egress_status(stale_rec)
    assert st == "AI не проверен"
    assert "перепроверка" in rsn

    verified_rec = {
        "effective_geo": "NL",
        "geo_checked_at": "2026-12-20T17:00:00+03:00",
        "geo_ru_tainted": False,
        "target_caps": {
            "clean_egress": True,
            "clean_egress_reason": "gemini_ok(AU)",
            "clean_egress_probe_v": CLEAN_EGRESS_PROBE_VERSION,
        },
    }
    assert is_clean_egress_verified(verified_rec) is True
    assert format_clean_egress_status(verified_rec) == ("Gemini OK", "vXmutd=AU")

    snap = {
        "vpn_policy": {"mode": "auto", "ai_node": ""},
        "orchestrators": {
            "vpn": {
                "best_node": "Auto 2 EU",
                "best_ping_ms": 190.0,
                "ai_node": "Auto 2 EU",
                "ai_mode": "auto",
            }
        },
        "vpn_nodes": [
            {
                "tag": "Auto 2 EU",
                "effective_geo": "PL",
                "ping_ms": 190.0,
                "is_active": True,
                "is_ai_active": True,
                "clean_egress": True,
                "target_caps": {"clean_egress": True},
            }
        ],
    }
    header = format_active_route_header(snap)
    assert "[авто • фолбэк]" in header
    assert "AI не проверен" in header


def test_vpn_subs_tree_select_does_not_reenter(tmp_path: Path) -> None:
    import tkinter as tk
    from netdoctor.gui import NetdoctorGuiApp

    eng = _make_engine(tmp_path)
    try:
        app = NetdoctorGuiApp(backend=eng, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    try:
        app.withdraw()
        app.update_idletasks()
        subs_meta = [
            {"id": "sub_1", "name": "Sub 1", "nodes_count": 2, "updated_at": "", "last_status": "ok"},
            {"id": "sub_2", "name": "Sub 2", "nodes_count": 1, "updated_at": "", "last_status": "ok"},
        ]
        app.last_snapshot = {
            "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
            "orchestrators": {"vpn": {"best_node": "", "ai_node": "", "ai_mode": "auto"}},
            "vpn_nodes": [],
            "subscriptions_meta": subs_meta,
        }
        calls = 0
        orig_pop = app.populate_vpn_table

        def counting_pop(nodes: list[dict[str, Any]]) -> None:
            nonlocal calls
            calls += 1
            assert calls < 5, "Re-entrant <<TreeviewSelect>> loop detected"
            orig_pop(nodes)

        app.populate_vpn_table = counting_pop  # type: ignore[method-assign]
        app.populate_vpn_table([])
        app.vpn_subs_tree.selection_set("sub_1")
        app.update()
        assert app._vpn_filter_sub_id == "sub_1"
        assert calls <= 2
    finally:
        app.on_close()


def test_rs_ai_priority_over_rs_vpn_and_bundle_google_domains(tmp_path: Path) -> None:
    from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
    from netdoctor.models import Decision, Protocol, VpnNode

    decisions = [
        Decision(network_key="k", domain="gemini.google.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        Decision(network_key="k", domain="accounts.google.com", protocol=Protocol.TLS, layer="direct", strategy_id=None),
    ]
    bundle_rules = {
        "tcp_vpn_domains": ["google.com", "clients6.google.com", "accounts.google.com", "ubi.com"],
        "direct_domains": ["play.googleapis.com", "example.local"],
    }
    rs_payload = build_singbox_rulesets_payload(
        decisions,
        bundle_rules=bundle_rules,
        routing_mode="vpn_first",
        has_usable_vpn=True,
    )
    ai_doms = set(rs_payload["rs-ai"][0]["domain_suffix"])
    for d in ("accounts.google.com", "ogs.google.com", "apis.google.com", "play.googleapis.com", "gemini.google.com"):
        assert d in ai_doms

    tcp_vpn_doms = set(rs_payload["rs-bundles-tcp-vpn"][0]["domain_suffix"])
    assert "ubi.com" in tcp_vpn_doms
    assert "google.com" not in tcp_vpn_doms
    assert "clients6.google.com" not in tcp_vpn_doms
    assert "accounts.google.com" not in tcp_vpn_doms

    direct_doms = set(rs_payload["rs-direct"][0]["domain_suffix"])
    assert "example.local" in direct_doms
    assert "play.googleapis.com" not in direct_doms
    assert "accounts.google.com" not in direct_doms

    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[
            VpnNode(
                tag="EU-AI",
                protocol="vless",
                server="ai.example.com",
                server_port=443,
                enabled=True,
                raw_outbound={
                    "type": "vless",
                    "tag": "EU-AI",
                    "server": "ai.example.com",
                    "server_port": 443,
                    "uuid": "00000000-0000-0000-0000-000000000001",
                },
            )
        ],
        output_path=tmp_path / "sb.json",
        ruleset_dir=tmp_path / "rules",
        bundle_rules=bundle_rules,
        routing_mode="vpn_first",
    )
    rr = cfg["route"]["rules"]
    dr = cfg["dns"]["rules"]
    assert next(i for i, r in enumerate(rr) if r.get("rule_set") == ["rs-ai"]) < next(
        i for i, r in enumerate(rr) if r.get("rule_set") == ["rs-vpn"]
    )
    assert next(i for i, r in enumerate(dr) if r.get("rule_set") == ["rs-ai"]) < next(
        i for i, r in enumerate(dr) if isinstance(r.get("rule_set"), list) and "rs-vpn" in r["rule_set"]
    )


def test_vxmutd_parser_takes_first_country_au_ignores_second_zz(monkeypatch: pytest.MonkeyPatch) -> None:
    import netdoctor.vpn as vpn_mod

    async def fake_geo(proxy_url: str, *, timeout: float = 3.5) -> str:
        return "NL"

    class FakeResp:
        status_code = 200
        headers: dict[str, str] = {}
        history: tuple[Any, ...] = ()
        url = "https://gemini.google.com/app"
        text = '<html><script>"vXmutd":"%.@.\\"AU\\",\\"ZZ\\",\\"aPkUEg\\\\u003d\\\\u003d\\"]"</script></html>'

    class FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, headers: dict[str, str] | None = None) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(vpn_mod, "probe_egress_country_via_proxy", fake_geo)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    geo, clean, reason = asyncio.run(probe_clean_egress_detailed_via_proxy("http://127.0.0.1:2081"))
    assert (geo, clean, reason) == ("NL", True, "gemini_ok(AU)")


def test_set_vpn_ai_node_reset_to_auto_and_closes_stale_connections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "default",
            "https://example.com/sub",
            [
                {"tag": "Fast-Dirty", "protocol": "vless", "server": "d.example.com", "server_port": 443, "enabled": True},
                {"tag": "EU-AI", "protocol": "vless", "server": "a.example.com", "server_port": 443, "enabled": True},
            ],
        )
        st.set_vpn_selection_policy(ai_node="Fast-Dirty")
        st.upsert_vpn_node_health(
            {
                "node_tag": "EU-AI",
                "cb_state": "closed",
                "ewma_rtt_ms": 200.0,
                "protocol_ok": 1,
                "effective_geo": "NL",
                "target_caps_json": json.dumps(
                    {"clean_egress": True, "clean_egress_probe_v": CLEAN_EGRESS_PROBE_VERSION}
                ),
            }
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "Fast-Dirty",
                "cb_state": "closed",
                "ewma_rtt_ms": 50.0,
                "protocol_ok": 1,
                "effective_geo": "RU",
                "geo_ru_tainted": 1,
                "target_caps_json": json.dumps(
                    {"clean_egress": False, "clean_egress_probe_v": CLEAN_EGRESS_PROBE_VERSION}
                ),
            }
        )
    finally:
        st.close()

    selected: list[tuple[str, str]] = []
    closed_calls: list[tuple[list[str], tuple[str, ...]]] = []

    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(
        eng.clash_api,
        "get_proxies_sync",
        lambda: {
            "vpn-select": {"now": "vpn-auto", "all": ["vpn-auto", "Fast-Dirty", "EU-AI"]},
            "vpn-ai": {"now": "Fast-Dirty", "all": ["vpn-auto", "Fast-Dirty", "EU-AI"]},
            "Fast-Dirty": {"type": "VLESS"},
            "EU-AI": {"type": "VLESS"},
        },
    )
    monkeypatch.setattr(
        eng.clash_api,
        "select_outbound_sync",
        lambda grp, tgt: selected.append((grp, tgt)) or True,
    )
    monkeypatch.setattr(
        eng.clash_api,
        "close_connections_for_ai_sync",
        lambda doms, chain_tags=("vpn-ai",): closed_calls.append((list(doms), tuple(chain_tags))) or 3,
    )

    res = eng.set_vpn_ai_node("")
    assert res["ok"] is True
    assert res["ai_node"] == ""
    assert res["closed_ai_connections"] == 3
    assert eng.get_vpn_selection_policy()["ai_node"] == ""
    assert ("vpn-ai", "EU-AI") in selected
    assert closed_calls and "gemini.google.com" in closed_calls[0][0]


def test_probe_vpn_nodes_prioritizes_ai_nodes_in_geo_and_e2e(tmp_path: Path) -> None:
    st = Storage(tmp_path / "netdoctor.db")
    nodes = [
        {"tag": "Fast-1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "enabled": True},
        {"tag": "Fast-2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "enabled": True},
        {"tag": "🇪🇺 🤖 AI", "protocol": "vless", "server": "198.51.100.3", "server_port": 443, "enabled": True},
    ]
    st.save_subscription("default", "https://example.com/sub", nodes)

    pings = {"Fast-1": 20.0, "Fast-2": 30.0, "🇪🇺 🤖 AI": 700.0}
    e2e_seen: list[str] = []
    geo_seen: list[str] = []

    async def fake_tcp(node: dict[str, Any]) -> tuple[bool, float | None, str]:
        return True, pings[node["tag"]], "ok"

    async def fake_e2e(node: dict[str, Any]) -> dict[str, Any]:
        e2e_seen.append(node["tag"])
        return {"ok": True, "latency_ms": pings[node["tag"]]}

    async def fake_geo(node: dict[str, Any]) -> str | None:
        geo_seen.append(node["tag"])
        return "NL"

    try:
        orch = VpnLayerOrchestrator()
        asyncio.run(
            orch.probe_vpn_nodes(
                nodes,
                storage=st,
                e2e_top_n=1,
                tcp_probe_fn=fake_tcp,
                e2e_probe_fn=fake_e2e,
                geo_probe_fn=fake_geo,
            )
        )
        assert e2e_seen == ["🇪🇺 🤖 AI"]
        assert geo_seen == ["🇪🇺 🤖 AI"]
    finally:
        st.close()


def test_ensure_services_healthy_defers_xray_port_sync_during_active_game(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.engine as eng_mod

    eng = _make_engine(tmp_path)
    eng.bin_dir.mkdir(parents=True, exist_ok=True)
    eng.configs_dir.mkdir(parents=True, exist_ok=True)
    (eng.bin_dir / "xray.exe").write_bytes(b"MZ")
    (eng.configs_dir / "xray.json").write_text(
        json.dumps({"inbounds": [{"protocol": "socks", "port": 18200}]}),
        encoding="utf-8",
    )
    (eng.configs_dir / "sing-box.json").write_text(
        json.dumps({"outbounds": [{"tag": "N1", "type": "socks", "server": "127.0.0.1", "server_port": 18100}]}),
        encoding="utf-8",
    )
    st = Storage(eng.db_path)
    try:
        st.set_setting("stack_desired_running", "1")
        st.set_setting("stack_mode", "hybrid")
    finally:
        st.close()

    eng._desired_running = True
    eng._running_xray_bridge_ports = {"N1": 18100}
    eng._xray_bridge_ports = {"N1": 18200}

    reload_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(eng_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {
            "sing-box": {"running": True, "pid": 100},
            "xray": {"running": False, "pid": None},
            "winws2-tcp": {"running": True, "pid": 101},
            "winws2-udp": {"running": True, "pid": 102},
            "tg-ws-proxy": {"running": True, "pid": 103},
        },
    )
    monkeypatch.setattr(eng, "_restart_xray", lambda: {"ok": True})
    monkeypatch.setattr(eng, "_active_working_connections", lambda service="sing-box": [{"app": "PathOfExile.exe"}])
    monkeypatch.setattr(eng, "_detect_local_gateway_ip", lambda: "")
    monkeypatch.setattr(
        eng,
        "reload_singbox_if_changed",
        lambda **kw: reload_calls.append(kw) or {"ok": True, "reloaded": True},
    )

    eng.ensure_services_healthy()
    assert eng._pending_singbox_reload is True
    assert reload_calls == []


def test_pending_singbox_reload_flushes_when_idle_and_clears_livelock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.engine as eng_mod

    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.set_setting("stack_desired_running", "1")
        st.set_setting("stack_mode", "hybrid")
    finally:
        st.close()

    eng._desired_running = True
    eng._pending_singbox_reload = True
    active_state = {"conns": [{"app": "PathOfExile.exe"}]}
    reload_calls: list[dict[str, Any]] = []

    monkeypatch.setattr(eng_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {
            "sing-box": {"running": True, "pid": 100},
            "xray": {"running": True, "pid": 104},
            "winws2-tcp": {"running": True, "pid": 101},
            "winws2-udp": {"running": True, "pid": 102},
            "tg-ws-proxy": {"running": True, "pid": 103},
        },
    )
    monkeypatch.setattr(eng, "_active_working_connections", lambda service="sing-box": list(active_state["conns"]))
    monkeypatch.setattr(eng, "_detect_local_gateway_ip", lambda: "")
    monkeypatch.setattr(eng, "_schedule_smartdns_failover_check", lambda: None)
    monkeypatch.setattr(eng, "_schedule_stale_subscription_refresh", lambda: None)
    monkeypatch.setattr(
        eng,
        "reload_singbox_if_changed",
        lambda **kw: reload_calls.append(kw) or {"ok": True, "reloaded": True},
    )

    # Active game: MUST NOT flush.
    eng.ensure_services_healthy()
    assert reload_calls == []
    assert eng._pending_singbox_reload is True

    # Game exited: MUST flush with defer_if_active=False.
    active_state["conns"] = []
    eng.ensure_services_healthy()
    assert len(reload_calls) == 1
    assert reload_calls[0].get("defer_if_active") is False

    # Verify reload_singbox_if_changed clears _pending_singbox_reload when defer_if_active=False and hashes match.
    sb_file = tmp_path / "configs" / "sing-box.json"
    sb_file.parent.mkdir(parents=True, exist_ok=True)
    sb_file.write_text("{}", encoding="utf-8")
    import hashlib

    eng._last_singbox_hash = hashlib.sha256(sb_file.read_bytes()).hexdigest()
    eng._last_xray_hash = ""
    eng._pending_singbox_reload = True
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda **kw: {"singbox_config": str(sb_file), "xray_config": ""})
    monkeypatch.setattr(eng, "reload_singbox_if_changed", NetdoctorEngine.reload_singbox_if_changed.__get__(eng, NetdoctorEngine))
    res = eng.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=False)
    assert res["skipped"] == "unchanged"
    assert eng._pending_singbox_reload is False
