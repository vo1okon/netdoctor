"""Regression tests for dpi_only routing preservation, honest Monitor DPI layer, and fast cold start."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import psutil
import pytest
from fastapi.testclient import TestClient

from netdoctor.api.routes_expert import (
    _get_monitor_site_details,
    _list_monitor_connections,
    _list_monitor_sites,
)
from netdoctor.api.server import create_app
from netdoctor.clash_api import classify_clash_connection
from netdoctor.config_gen import build_dpi_palette, is_cdn_safe_default_strategy
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.models import NetworkFingerprint, NetworkKind
from netdoctor.storage import Storage

TOKEN = "test-tok-dpi-only"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    (eng.bin_dir / "lua").mkdir(parents=True, exist_ok=True)
    for fn in ("winws2.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll", "sing-box.exe"):
        (eng.bin_dir / fn).write_bytes(b"MZ")
    for lua in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"):
        (eng.bin_dir / "lua" / lua).write_text("", encoding="utf-8")
    return eng


def test_dpi_only_routing_toggle_preserves_hybrid_vpn_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: False)
    monkeypatch.setattr("netdoctor.core.engine.detect_physical_egress_iface", lambda: 1)
    monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: None)

    app = create_app(engine=eng, api_token=TOKEN)
    headers = {"X-Netdoctor-Token": TOKEN}
    try:
        st = eng._get_storage()
        eng._seed_default_strategies(st)
        pe = PolicyEngine(st)
        pe.set_default_policy("vpn", auto_escalate=True)
        pe.upsert_policy("domain", "example-vpn.org", "vpn", source="user")
        st.set_setting("routing_auto_escalate", "full")
        st.set_setting("routing_ai_route", "vpn_main")
        st.set_setting("routing_geo_services_mode", "always_vpn")
        st.set_setting("routing_telegram_route", "vpn")

        with TestClient(app) as client:
            # Switch hybrid -> dpi_only: saved hybrid policy must stay untouched
            eng.set_stack_mode("dpi_only")
            assert pe.get_default_policy().action == "vpn"
            assert pe.get_default_policy().auto_escalate is True

            cfg = client.get("/api/v1/routing/config", headers=headers).json()
            assert cfg["stack_mode"] == "dpi_only"
            assert cfg["default_route"] == "dpi"
            assert cfg["auto_escalate"] == "full"
            assert cfg["ai_route"] == "vpn_main"
            assert cfg["geo_services_mode"] == "always_vpn"
            assert cfg["telegram_route"] == "vpn"

            # Reject vpn default_route and full auto_escalate in dpi_only
            assert client.patch("/api/v1/routing/config", headers=headers, json={"default_route": "vpn"}).status_code == 400
            assert client.patch("/api/v1/routing/config", headers=headers, json={"auto_escalate": "full"}).status_code == 400

            # Toggle Сначала напрямую (direct) -> pass:strategy=1 present in winws2_tcp_args
            r_dir = client.patch("/api/v1/routing/config", headers=headers, json={"default_route": "direct"})
            assert r_dir.status_code == 200
            assert r_dir.json()["default_route"] == "direct"
            applied_dir = eng.trigger_apply_configs(iface=1, skip_network_probes=True)
            assert any("pass:strategy=1" in a for a in applied_dir["winws2_tcp_args"])

            # Status reflects dpi_only default_route without touching PolicyEngine
            st_dir = client.get("/api/v1/status", headers=headers).json()
            assert st_dir["default_policy"]["action"] == "direct"
            assert pe.get_default_policy().action == "vpn"

            # Toggle Сначала DPI (dpi) -> pass:strategy=1 absent
            r_dpi = client.patch("/api/v1/routing/config", headers=headers, json={"default_route": "dpi"})
            assert r_dpi.status_code == 200
            assert r_dpi.json()["default_route"] == "dpi"
            applied_dpi = eng.trigger_apply_configs(iface=1, skip_network_probes=True)
            assert not any("pass:strategy=1" in a for a in applied_dpi["winws2_tcp_args"])

            # Switch back to hybrid -> saved VPN settings restored intact
            eng.set_stack_mode("hybrid")
            cfg_back = client.get("/api/v1/routing/config", headers=headers).json()
            assert cfg_back["stack_mode"] == "hybrid"
            assert cfg_back["default_route"] == "vpn"
            assert cfg_back["auto_escalate"] == "full"
            assert cfg_back["ai_route"] == "vpn_main"
            assert cfg_back["geo_services_mode"] == "always_vpn"
            assert cfg_back["telegram_route"] == "vpn"
            user_doms = {p.target: p.action for p in pe.list_policies(scope="domain", source="user")}
            assert user_doms.get("example-vpn.org") == "vpn"
    finally:
        eng.close_storage()


def test_cdn_safe_slot1_and_honest_monitor_default_dpi_layer(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        st.set_setting("dpi_only_default_route", "dpi")
        eng._seed_default_strategies(st)
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="ISP"))
        st.save_network_profile(nk, best_tls_strategy="tls_rostelecom_multidisorder")

        strats = {s.id: s for s in st.get_strategies()}
        pal_list, pal_idx = build_dpi_palette(
            strats,
            isp_best_tls="tls_rostelecom_multidisorder",
            start_index=1,
        )
        slot1_strat = pal_list[0]
        assert is_cdn_safe_default_strategy(slot1_strat) is True
        assert pal_idx["tls_rostelecom_multidisorder"] == 2

        eng._dpi_palette_index = dict(pal_idx)
        eng._dpi_routes_cache = {"gosuslugi.ru": 0, "ru": 0}

        # Direct classification helper honors default_on_dpi and slot 0 pass
        assert classify_clash_connection(
            {"host": "marriott.com", "chains": ["direct"], "rule": "final", "network": "tcp"},
            dpi_routes_map=eng._dpi_routes_cache,
            default_on_dpi=True,
        )[0] == "dpi"
        assert classify_clash_connection(
            {"host": "gosuslugi.ru", "chains": ["direct"], "rule": "final", "network": "tcp"},
            dpi_routes_map=eng._dpi_routes_cache,
            default_on_dpi=True,
        )[0] == "direct"
        assert classify_clash_connection(
            {"host": "example.org", "chains": ["direct"], "rule": "rule_set=geosite-ru", "network": "tcp"},
            dpi_routes_map=eng._dpi_routes_cache,
            default_on_dpi=True,
        )[0] == "direct"

        fake_conns = {
            "active_connections": [
                {
                    "id": "m1",
                    "host": "marriott.com",
                    "process": "msedge.exe",
                    "rule": "final",
                    "clash_rule": "final",
                    "clash_chains": ["direct"],
                    "network": "tcp",
                    "upload_bytes": 1200,
                    "download_bytes": 4096,
                },
                {
                    "id": "g1",
                    "host": "avatars.githubusercontent.com",
                    "process": "msedge.exe",
                    "rule": "final",
                    "clash_rule": "final",
                    "clash_chains": ["direct"],
                    "network": "tcp",
                    "upload_bytes": 800,
                    "download_bytes": 2048,
                },
                {
                    "id": "r1",
                    "host": "gosuslugi.ru",
                    "process": "msedge.exe",
                    "rule": "final",
                    "clash_rule": "final",
                    "clash_chains": ["direct"],
                    "network": "tcp",
                    "upload_bytes": 500,
                    "download_bytes": 1024,
                },
            ]
        }

        with patch.object(eng, "get_connections_snapshot", return_value=fake_conns):
            sites = _list_monitor_sites(
                eng,
                q="",
                layer="all",
                limit=50,
                host_last_seen={"marriott.com": 100.0, "avatars.githubusercontent.com": 100.0, "gosuslugi.ru": 100.0},
                host_last_layer={"marriott.com": "direct", "avatars.githubusercontent.com": "direct", "gosuslugi.ru": "direct"},
            )
            by_d = {it.domain: it for it in sites.items}
            assert by_d["marriott.com"].effective_layer == "dpi"
            assert by_d["marriott.com"].strategy_id == slot1_strat.id
            assert by_d["marriott.com"].source == "default_dpi"
            assert by_d["marriott.com"].source_label == "Авто · DPI по умолчанию"

            assert by_d["avatars.githubusercontent.com"].effective_layer == "dpi"
            assert by_d["avatars.githubusercontent.com"].strategy_id == slot1_strat.id

            assert by_d["gosuslugi.ru"].effective_layer == "direct"
            assert by_d["gosuslugi.ru"].strategy_id is None

            conns = _list_monitor_connections(eng, q="", layer="all")
            c_mar = next(c for c in conns.items if c.host == "marriott.com")
            assert c_mar.effective_layer == "dpi"
            assert c_mar.strategy_id == slot1_strat.id
            assert c_mar.rule == f"Авто · DPI по умолчанию · {slot1_strat.id}"
            c_ru = next(c for c in conns.items if c.host == "gosuslugi.ru")
            assert c_ru.effective_layer == "direct"

            details = _get_monitor_site_details(eng, "marriott.com")
            assert details.site.effective_layer == "dpi"
            assert details.site.strategy_id == slot1_strat.id
            assert details.rule_source == "default_dpi"
            assert details.rule_source_label == "Авто · DPI по умолчанию"
    finally:
        eng.close_storage()


def test_start_autopilot_cold_start_does_not_block_on_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.engine as engine_mod

    eng = _make_engine(tmp_path)
    monkeypatch.setattr(engine_mod, "_is_admin", lambda: False)
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: None)

    sync_cal_called: list[bool] = []
    bg_cal_called: list[bool] = []
    doh_probe_called: list[bool] = []

    monkeypatch.setattr(eng, "run_calibration_sync", lambda **_kw: sync_cal_called.append(True) or {})
    monkeypatch.setattr(eng, "_schedule_background_calibration", lambda: bg_cal_called.append(True) or True)

    async def _fail_doh(*_a, **_kw):
        doh_probe_called.append(True)
        raise AssertionError("select_live_doh_server must not run synchronously during cold start")

    monkeypatch.setattr(eng.orchestrator.dns, "select_live_doh_server", _fail_doh)

    try:
        res = eng.start_autopilot()
        assert res["configs_ready"] is True
        assert sync_cal_called == []
        assert doh_probe_called == []
        assert bg_cal_called == [True]
    finally:
        eng.close_storage()
