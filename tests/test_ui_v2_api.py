"""Tests for Netdoctor UI v2 local FastAPI/WS API server."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from netdoctor.api.server import ApiServerThread, create_app
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.storage import Storage

TOKEN = "test-secret-token-123"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    db_path = tmp_path / "netdoctor.db"
    cfg_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    logs_dir = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    for d in (cfg_dir, lists_dir, logs_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)
    return NetdoctorEngine(
        db_path=str(db_path),
        configs_dir=str(cfg_dir),
        lists_dir=str(lists_dir),
        logs_dir=str(logs_dir),
        bin_dir=str(bin_dir),
    )


def _make_client(tmp_path: Path) -> tuple[TestClient, NetdoctorEngine]:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text(
        "<!doctype html><html><head><title>Netdoctor</title></head><body>ok</body></html>",
        encoding="utf-8",
    )
    (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

    engine = _make_engine(tmp_path)
    app = create_app(engine, api_token=TOKEN, dist_dir=dist_dir)
    return TestClient(app), engine


def test_auth_required_and_static_token_injection(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Static index gets injected meta token without auth header
    resp_index = client.get("/")
    assert resp_index.status_code == 200
    assert f'<meta name="nd-token" content="{TOKEN}" />' in resp_index.text

    # Assets served without auth header
    resp_asset = client.get("/assets/app.js")
    assert resp_asset.status_code == 200

    # REST API rejects missing or wrong token
    assert client.get("/api/v1/status").status_code == 401
    assert client.get("/api/v1/status", headers={"X-Netdoctor-Token": "wrong"}).status_code == 401

    # REST API allows valid token
    ok = client.get("/api/v1/status", headers={"X-Netdoctor-Token": TOKEN})
    assert ok.status_code == 200
    body = ok.json()
    assert body["stack_mode"] in ("hybrid", "dpi_only")
    assert "processes" in body
    assert "counts" in body


def test_apps_settings_policies_and_dpi_stats(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # Seed one app row and one strategy_stats row directly in real Storage
    st = Storage(engine.db_path)
    try:
        st.upsert_app(
            exe_path=r"C:\Apps\DemoApp\demo.exe",
            install_root=r"C:\Apps\DemoApp",
            publisher="Demo Corp",
            route_mode="auto",
        )
        st.conn.execute(
            """
            INSERT INTO strategy_stats (
                network_key, strategy_family, strategy_id,
                ewma_wins, ewma_fails, consecutive_fails,
                ewma_ttfb_ms, cooldown_until, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("AS12389:home:default", "tls", "fake_sni_v1", 4.0, 1.0, 0, 42.5, 0.0, "2026-01-01T00:00:00+00:00"),
        )
        st.conn.commit()
    finally:
        st.close()

    # GET /api/v1/apps
    apps_resp = client.get("/api/v1/apps", headers=headers)
    assert apps_resp.status_code == 200
    apps = apps_resp.json()
    assert len(apps) >= 1
    demo = next(a for a in apps if a["app_key"] == "demo.exe")
    assert demo["route_mode"] == "auto"

    # PUT /api/v1/apps/{key}/route (mock side-effectful apply/reload)
    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "sync_rulesets_live", return_value={"ok": True}
    ), patch.object(engine, "flush_windows_dns_cache", return_value={"ok": True}):
        upd = client.put("/api/v1/apps/demo.exe/route", json={"mode": "vpn"}, headers=headers)
        assert upd.status_code == 200
        assert upd.json()["ok"] is True

    apps_after = client.get("/api/v1/apps", headers=headers).json()
    demo_after = next(a for a in apps_after if a["app_key"] == "demo.exe")
    assert demo_after["route_mode"] == "vpn"

    # GET / PATCH /api/v1/settings
    s_get = client.get("/api/v1/settings", headers=headers)
    assert s_get.status_code == 200
    assert s_get.json()["expert_mode"] is False

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}):
        s_patch = client.patch(
            "/api/v1/settings",
            json={"expert_mode": True, "local_country": "ru"},
            headers=headers,
        )
        assert s_patch.status_code == 200
        assert s_patch.json()["expert_mode"] is True
        assert s_patch.json()["local_country"] == "ru"

    # Policies CRUD
    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}):
        p_put = client.put(
            "/api/v1/policies",
            json={"scope": "domain", "target": "example.org", "action": "vpn"},
            headers=headers,
        )
        assert p_put.status_code == 200
        assert p_put.json()["target"] == "example.org"

        p_list = client.get("/api/v1/policies", params={"scope": "domain"}, headers=headers)
        assert p_list.status_code == 200
        assert any(p["target"] == "example.org" for p in p_list.json())

        p_del = client.request(
            "DELETE",
            "/api/v1/policies",
            json={"scope": "domain", "target": "example.org"},
            headers=headers,
        )
        assert p_del.status_code == 200
        assert p_del.json()["data"]["deleted"] is True

    # GET /api/v1/dpi/stats
    stats = client.get("/api/v1/dpi/stats", headers=headers)
    assert stats.status_code == 200
    body = stats.json()
    assert "network_key" in body
    assert "processes" in body
    rows = body["items"]
    assert len(rows) == 1
    assert rows[0]["strategy_id"] == "fake_sni_v1"
    assert rows[0]["win_rate"] == pytest.approx(80.0, rel=1e-2)
    assert rows[0]["in_cooldown"] is False
    assert rows[0]["cooldown_remaining_sec"] == 0


def test_websocket_auth_and_status_event(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Without token -> rejected
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/events"):
            pass

    # With token -> receives initial status payload
    with client.websocket_connect(f"/ws/events?token={TOKEN}") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "status"
        assert "running" in msg["data"]
        assert "stack_mode" in msg["data"]


def test_api_server_thread_binds_localhost_ephemeral_port(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    server = ApiServerThread(engine, dist_dir=tmp_path / "dist")
    server.start()
    try:
        assert server.url.startswith("http://127.0.0.1:")
        assert server.port > 0
        assert len(server.token) >= 32
    finally:
        server.stop()


def test_domain_fix_modes_and_user_rules(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "_reload_running_services", return_value={"ok": True}
    ), patch.object(engine, "flush_windows_dns_cache", return_value={"ok": True}):
        r_vpn = client.post(
            "/api/v1/domains/fix",
            json={"domain": "https://Example.COM/path", "mode": "vpn"},
            headers=headers,
        )
        assert r_vpn.status_code == 200
        body_vpn = r_vpn.json()
        assert body_vpn["ok"] is True
        assert body_vpn["domain"] == "example.com"
        assert body_vpn["layer"] == "vpn"

        r_dpi = client.post(
            "/api/v1/domains/fix",
            json={"domain": "dpi-site.org", "mode": "dpi"},
            headers=headers,
        )
        assert r_dpi.status_code == 200
        assert r_dpi.json()["layer"] == "dpi"

        rules = client.get("/api/v1/domains/user-rules", headers=headers)
        assert rules.status_code == 200
        by_dom = {r["domain"]: r["action"] for r in rules.json()}
        assert by_dom["example.com"] == "vpn"
        assert by_dom["dpi-site.org"] == "dpi"

        deleted = client.delete("/api/v1/domains/user-rules/example.com", headers=headers)
        assert deleted.status_code == 200
        assert deleted.json()["data"]["deleted"] is True

        rules_after = client.get("/api/v1/domains/user-rules", headers=headers).json()
        assert all(r["domain"] != "example.com" for r in rules_after)

        missing = client.delete("/api/v1/domains/user-rules/example.com", headers=headers)
        assert missing.status_code == 404


def test_diagnostics_last_persists_in_memory(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    empty = client.get("/api/v1/diagnostics/last", headers=headers)
    assert empty.status_code == 200
    assert empty.json() is None

    fake_result = {
        "ok": True,
        "passed": 1,
        "total": 2,
        "success_rate": 50.0,
        "results": [
            {
                "domain": "youtube.com",
                "label": "YouTube",
                "service_group": "youtube",
                "ok": True,
                "layer": "dpi",
                "strategy_id": "s1",
                "latency_ms": 85.4,
                "status_code": 204,
            },
            {
                "domain": "discord.com",
                "label": "Discord",
                "service_group": "discord",
                "ok": False,
                "layer": "dpi",
                "error": "timeout",
            },
        ],
    }
    with patch.object(engine, "run_connectivity_tests", return_value=fake_result):
        ran = client.post("/api/v1/diagnostics/check", headers=headers)
        assert ran.status_code == 200
        assert ran.json()["passed"] == 1
        assert ran.json()["checked_at"]

    last = client.get("/api/v1/diagnostics/last", headers=headers)
    assert last.status_code == 200
    data = last.json()
    assert data["passed"] == 1
    assert data["results"][0]["service_group"] == "youtube"


def test_vpn_overview_sorting_flags_and_auto_reset(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    fake_snap = {
        "orchestrators": {"vpn": {"best_node": "n_fast", "ai_node": "n_slow", "best_ping_ms": 55.0}},
        "vpn_policy": {"mode": "priority", "priority_node": "n_fast", "ai_node": "n_slow"},
        "vpn_sub_auto_update": {"enabled": True, "interval_hours": 6.0},
        "subscriptions_meta": [],
        "vpn_nodes": [
            {"tag": "n_quar", "display_name": "Quarantined", "protocol": "vless", "server": "1.1.1.1", "server_port": 443, "cb_state": "open", "alive": False, "last_error": "timeout"},
            {"tag": "n_dead", "display_name": "Dead", "protocol": "vless", "server": "1.1.1.2", "server_port": 443, "cb_state": "closed", "alive": False, "consecutive_fails": 2},
            {"tag": "n_unknown", "display_name": "Unknown", "protocol": "vless", "server": "1.1.1.3", "server_port": 443, "cb_state": "closed", "alive": None, "ping_ms": None},
            {"tag": "n_alive_noping", "display_name": "Alive NoPing", "protocol": "vless", "server": "1.1.1.4", "server_port": 443, "cb_state": "closed", "alive": True, "ping_ms": None},
            {"tag": "n_slow", "display_name": "Slow", "protocol": "vless", "server": "1.1.1.5", "server_port": 443, "cb_state": "closed", "alive": True, "ping_ms": 180.0, "clean_egress": True},
            {"tag": "n_fast", "display_name": "Fast", "protocol": "vless", "server": "1.1.1.6", "server_port": 443, "cb_state": "closed", "alive": True, "ping_ms": 42.0, "clean_egress": False},
        ],
    }

    with patch.object(engine, "get_status_snapshot", return_value=fake_snap):
        ov = client.get("/api/v1/vpn/overview", headers=headers)
        assert ov.status_code == 200
        body = ov.json()
        tags = [n["tag"] for n in body["nodes"]]
        assert tags == ["n_fast", "n_slow", "n_alive_noping", "n_unknown", "n_dead", "n_quar"]
        assert body["main_is_auto"] is False
        assert body["ai_is_auto"] is False
        assert body["effective_main_node"] == "n_fast"
        assert body["effective_ai_node"] == "n_slow"
        by_tag = {n["tag"]: n for n in body["nodes"]}
        assert by_tag["n_fast"]["is_main_selected"] is True
        assert by_tag["n_fast"]["clean_egress"] is False
        assert by_tag["n_slow"]["is_ai_selected"] is True
        assert by_tag["n_slow"]["clean_egress"] is True
        assert by_tag["n_quar"]["quarantined"] is True

    with patch.object(engine, "set_vpn_selection_mode", return_value={"ok": True}) as m_mode, patch.object(
        engine, "set_vpn_ai_node", return_value={"ok": True}
    ) as m_ai:
        r_main = client.post("/api/v1/vpn/select", json={"target": "main", "node_tag": "vpn-auto"}, headers=headers)
        assert r_main.status_code == 200
        m_mode.assert_called_once_with("auto")

        r_ai = client.post("/api/v1/vpn/select", json={"target": "ai", "node_tag": "vpn-auto"}, headers=headers)
        assert r_ai.status_code == 200
        m_ai.assert_called_once_with(None)


def test_app_icon_security_and_display_name(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    st = Storage(engine.db_path)
    try:
        st.upsert_app(
            exe_path=r"C:\Games\Ubisoft\upc.exe",
            install_root=r"C:\Games\Ubisoft",
            publisher="Ubisoft",
            route_mode="auto",
        )
    finally:
        st.close()

    apps = client.get("/api/v1/apps", headers=headers)
    assert apps.status_code == 200
    upc = next(a for a in apps.json() if a["app_key"] == "upc.exe")
    assert upc["display_name"] == "Ubisoft Connect"
    assert isinstance(upc["has_icon"], bool)

    # Auth required (either header or query token)
    assert client.get("/api/v1/apps/icon", params={"app_key": "upc.exe"}).status_code == 401

    # Unknown app_key -> 404
    assert client.get("/api/v1/apps/icon", params={"app_key": "nonexistent.exe"}, headers=headers).status_code == 404

    # Path traversal attempts -> 404
    for bad in (r"..\..\Windows\System32\cmd.exe", "../cmd.exe", r"C:\Windows\System32\notepad.exe"):
        resp = client.get("/api/v1/apps/icon", params={"app_key": bad, "token": TOKEN})
        assert resp.status_code == 404


def test_vpn_auto_pick_main_and_ai(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    fake_reconcile = {"ok": True, "reconcile": {"selected": "n_fast"}}
    with patch.object(engine, "set_vpn_selection_mode", return_value=fake_reconcile) as m_mode:
        r_main = client.post("/api/v1/vpn/auto-pick", json={"target": "main"}, headers=headers)
        assert r_main.status_code == 200
        body = r_main.json()
        assert body["ok"] is True
        assert body["data"]["target"] == "main"
        assert body["data"]["selected_node"] == "n_fast"
        assert body["data"]["mode"] == "auto"
        m_mode.assert_called_once_with("auto")

    with patch.object(engine, "set_vpn_ai_node", return_value={"ok": True}) as m_ai, patch(
        "netdoctor.api.routes_vpn.select_best_ai_node",
        return_value=("n_ai_clean", "clean_egress"),
    ):
        r_ai = client.post("/api/v1/vpn/auto-pick", json={"target": "ai"}, headers=headers)
        assert r_ai.status_code == 200
        body_ai = r_ai.json()
        assert body_ai["ok"] is True
        assert body_ai["data"]["target"] == "ai"
        assert body_ai["data"]["selected_node"] == "n_ai_clean"
        assert body_ai["data"]["mode"] == "auto"
        m_ai.assert_called_once_with(None)

    bad = client.post("/api/v1/vpn/auto-pick", json={"target": "invalid"}, headers=headers)
    assert bad.status_code == 422


def test_extended_service_test_targets_and_tray_icon(tmp_path: Path) -> None:
    from netdoctor.probes import DEFAULT_SERVICE_TEST_TARGETS, infer_service_group
    from netdoctor.tray import NetdoctorTrayIcon

    domains = {t["domain"] for t in DEFAULT_SERVICE_TEST_TARGETS}
    for required in ("youtube.com", "discord.com", "telegram.org", "open.spotify.com", "chatgpt.com", "twitch.tv", "instagram.com", "x.com"):
        assert required in domains, f"Missing target domain: {required}"

    assert infer_service_group("open.spotify.com") == "spotify"
    assert infer_service_group("chatgpt.com") == "ai"
    assert infer_service_group("www.twitch.tv") == "twitch"
    assert infer_service_group("www.instagram.com") == "instagram"
    assert infer_service_group("x.com") == "x"

    ico_path = tmp_path / "test_tray.ico"
    tray = NetdoctorTrayIcon(icon_path=ico_path)
    tray.start()
    try:
        assert tray.is_running is True
        assert tray.icon_added is True
        assert ico_path.is_file()
    finally:
        tray.stop()
    assert tray.is_running is False
    assert tray.icon_added is False


def test_immediate_ws_status_push_on_mutation(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    with client.websocket_connect(f"/ws/events?token={TOKEN}") as ws:
        initial = ws.receive_json()
        assert initial["type"] == "status"

        with patch.object(engine, "set_stack_mode", return_value={"ok": True}):
            resp = client.post("/api/v1/stack/mode", json={"mode": "dpi_only"}, headers=headers)
            assert resp.status_code == 200

        pushed = ws.receive_json()
        assert pushed["type"] == "status"
        assert "stack_mode" in pushed["data"]


def test_expert_routing_config_and_dpi_only_guard(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    r_get = client.get("/api/v1/routing/config", headers=headers)
    assert r_get.status_code == 200
    cfg = r_get.json()
    assert cfg["default_route"] in ("vpn", "direct")
    assert cfg["stack_mode"] in ("hybrid", "dpi_only")
    assert cfg["auto_escalate"] in ("full", "dpi_only", "off")
    assert isinstance(cfg["offload_enabled"], bool)
    assert cfg["ai_route"] in ("vpn_ai", "vpn_main", "smartdns", "direct")
    assert cfg["telegram_route"] in ("ws_proxy", "vpn", "direct")
    assert cfg["quic_policy"] in ("reject", "allow")

    # Soft migration check: legacy offload_mode="off" and telegram_route="dpi"
    st_mig = Storage(engine.db_path)
    try:
        st_mig.set_setting("routing_offload_mode", "off")
        st_mig.set_setting("routing_telegram_route", "dpi")
    finally:
        st_mig.close()
    migrated = client.get("/api/v1/routing/config", headers=headers).json()
    assert migrated["offload_enabled"] is False
    assert migrated["telegram_route"] == "ws_proxy"

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "flush_windows_dns_cache", return_value={"ok": True}
    ), patch.object(engine, "set_telegram_mode", return_value={"ok": True}):
        r_patch = client.patch(
            "/api/v1/routing/config",
            json={
                "auto_escalate": "dpi_only",
                "offload_enabled": True,
                "ai_route": "smartdns",
                "cdn_games_direct": False,
                "geo_services_mode": "always_vpn",
                "telegram_route": "vpn",
                "quic_policy": "allow",
            },
            headers=headers,
        )
        assert r_patch.status_code == 200
        upd = r_patch.json()
        assert upd["auto_escalate"] == "dpi_only"
        assert upd["offload_enabled"] is True
        assert upd["ai_route"] == "smartdns"
        assert upd["cdn_games_direct"] is False
        assert upd["geo_services_mode"] == "always_vpn"
        assert upd["telegram_route"] == "vpn"
        assert upd["quic_policy"] == "allow"

    # Guard: cannot set default_route="vpn" when stack_mode is dpi_only
    st = Storage(engine.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
    finally:
        st.close()
    bad = client.patch("/api/v1/routing/config", json={"default_route": "vpn"}, headers=headers)
    assert bad.status_code == 400


def test_expert_monitor_sites_connections_and_logs(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # Seed sample sing-box log with ANSI codes and levels
    sb_log = Path(engine.logs_dir) / "sing-box.log"
    sb_log.write_text(
        "\x1b[32mINFO\x1b[0m starting core\n"
        "\x1b[33mWARN\x1b[0m slow handshake\n"
        "\x1b[31mERROR\x1b[0m connection reset by peer\n",
        encoding="utf-8",
    )

    with patch.object(engine, "pin_domain_strategy", return_value={"ok": True}) as m_pin, patch.object(
        engine, "trigger_apply_configs", return_value={"ok": True}
    ), patch.object(engine, "flush_windows_dns_cache", return_value={"ok": True}), patch.object(
        engine, "set_domain_pinned", return_value={"ok": True}
    ):
        u_pin = client.put(
            "/api/v1/monitor/sites/youtube.com",
            json={"mode": "dpi", "strategy_id": "fake_sni_v1"},
            headers=headers,
        )
        assert u_pin.status_code == 200
        m_pin.assert_called_once_with("youtube.com", "tls", "dpi", "fake_sni_v1", True)

        u_auto = client.put(
            "/api/v1/monitor/sites/youtube.com",
            json={"mode": "auto"},
            headers=headers,
        )
        assert u_auto.status_code == 200
        assert u_auto.json()["data"]["mode"] == "auto"

    sites_resp = client.get("/api/v1/monitor/sites", params={"layer": "all", "limit": 50}, headers=headers)
    assert sites_resp.status_code == 200
    assert "items" in sites_resp.json()
    assert "available_strategies" in sites_resp.json()

    # Seed decisions for diagnosis filter, forget, and maintenance
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        from netdoctor.models import Decision, Protocol

        st.save_decision(
            Decision(
                network_key=nk,
                domain="bad-site.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="s1",
                consecutive_fails=3,
                status="failed",
                pinned=False,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="good-site.example",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                consecutive_fails=0,
                status="active",
                pinned=False,
            )
        )
    finally:
        st.close()

    prob_resp = client.get("/api/v1/monitor/sites", params={"problems_only": "true"}, headers=headers)
    assert prob_resp.status_code == 200
    prob_domains = {it["domain"] for it in prob_resp.json()["items"]}
    assert "bad-site.example" in prob_domains
    assert "good-site.example" not in prob_domains

    with patch("netdoctor.api.routes_expert.httpx.Client") as m_client:
        mock_resp = m_client.return_value.__enter__.return_value.get.return_value
        mock_resp.status_code = 200
        probe = client.post("/api/v1/monitor/sites/good-site.example/probe", headers=headers)
        assert probe.status_code == 200
        assert probe.json()["ok"] is True
        assert probe.json()["diagnosis"] == "ok"

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "flush_windows_dns_cache", return_value={"ok": True}
    ):
        maint = client.post(
            "/api/v1/monitor/sites/maintenance",
            json={"action": "reset_problematic"},
            headers=headers,
        )
        assert maint.status_code == 200
        assert maint.json()["data"]["deleted"] == 1

        deleted = client.delete("/api/v1/monitor/sites/good-site.example", headers=headers)
        assert deleted.status_code == 200
        assert deleted.json()["data"]["deleted"] == 1

    fake_conns = {
        "network_key": "AS12389:home:default",
        "active_connections": [
            {
                "id": "c1",
                "process": "chrome.exe",
                "domain": "youtube.com",
                "dst_ip": "142.250.1.1",
                "dst_port": 443,
                "network": "tcp",
                "effective_layer": "dpi",
                "strategy_id": "tls_split_1",
                "rule_display": "rule_set=rs-direct",
                "upload_bytes": 1024,
                "download_bytes": 4096,
                "health": "protected",
            },
            {
                "id": "c2",
                "process": "telegram.exe",
                "domain": "t.me",
                "dst_ip": "149.154.167.99",
                "dst_port": 443,
                "network": "tcp",
                "effective_layer": "vpn",
                "strategy_id": "vpn-select",
                "rule": "rs-vpn",
                "upload_bytes": 512,
                "download_bytes": 2048,
                "health": "protected",
            },
        ],
        "all_connections": [],
        "events": [],
    }
    with patch.object(engine, "get_connections_snapshot", return_value=fake_conns):
        all_c = client.get("/api/v1/monitor/connections", headers=headers)
        assert all_c.status_code == 200
        payload = all_c.json()
        assert len(payload["items"]) == 2
        assert payload["processes"] == ["chrome.exe", "telegram.exe"]
        assert payload["items"][0]["rule"] == "rule_set=rs-direct"
        dpi_c = client.get("/api/v1/monitor/connections", params={"layer": "dpi"}, headers=headers)
        assert dpi_c.status_code == 200
        assert len(dpi_c.json()["items"]) == 1
        assert dpi_c.json()["items"][0]["host"] == "youtube.com"
        proc_c = client.get("/api/v1/monitor/connections", params={"process": "telegram.exe"}, headers=headers)
        assert proc_c.status_code == 200
        assert [it["host"] for it in proc_c.json()["items"]] == ["t.me"]

    logs_dir_resp = client.get("/api/v1/monitor/logs/dir", headers=headers)
    assert logs_dir_resp.status_code == 200
    assert Path(logs_dir_resp.json()["path"]).resolve() == Path(engine.logs_dir).resolve()

    # Logs: ANSI stripped and level filter works
    l_all = client.get("/api/v1/monitor/logs", params={"source": "sing-box", "tail": 50}, headers=headers)
    assert l_all.status_code == 200
    lines = l_all.json()["lines"]
    assert len(lines) == 3
    assert all("\x1b[" not in ln["text"] for ln in lines)
    assert [ln["level"] for ln in lines] == ["info", "warn", "error"]

    l_warn = client.get(
        "/api/v1/monitor/logs",
        params={"source": "sing-box", "level": "warn"},
        headers=headers,
    )
    assert l_warn.status_code == 200
    assert len(l_warn.json()["lines"]) == 2

    # Path traversal blocked
    for bad_src in ("../../etc/passwd", "../netdoctor", "unknown_log"):
        resp = client.get("/api/v1/monitor/logs", params={"source": bad_src}, headers=headers)
        assert resp.status_code == 400


def test_expert_dns_overview_config_and_dpi_reset(tmp_path: Path) -> None:
    import time

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    ov = client.get("/api/v1/dns/overview", headers=headers)
    assert ov.status_code == 200
    ov_data = ov.json()
    assert len(ov_data["top_providers"]) == 6
    assert "smartdns_providers" in ov_data
    assert ov_data["smartdns_active_in_routing"] is False
    for p in ov_data["top_providers"]:
        assert p["ping_ms"] is None or isinstance(p["ping_ms"], int)
        assert isinstance(p["tags"], list)

    async def _fake_probe(servers, timeout=1.5):
        out = []
        for idx, s in enumerate(servers):
            row = dict(s)
            row["alive"] = True
            row["ping_ms"] = 12 + idx * 5
            out.append(row)
        return out

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "_reload_running_services", return_value={"ok": True}
    ), patch.object(engine, "flush_windows_dns_cache", return_value={"ok": True}), patch.object(
        engine.orchestrator.dns, "probe_dns_catalog", side_effect=_fake_probe
    ):
        bench = client.post("/api/v1/dns/benchmark", json={}, headers=headers)
        assert bench.status_code == 200
        assert all(isinstance(p["ping_ms"], int) for p in bench.json()["top_providers"])

        pick_fast = client.post("/api/v1/dns/auto-pick", json={"profile": "fast"}, headers=headers)
        assert pick_fast.status_code == 200
        assert pick_fast.json()["profile"] == "fast"
        assert pick_fast.json()["overview"]["mode"] == "auto_fast"
        assert isinstance(pick_fast.json()["selected_ping_ms"], int)

        pick_ad = client.post("/api/v1/dns/auto-pick", json={"profile": "adblock"}, headers=headers)
        assert pick_ad.status_code == 200
        assert pick_ad.json()["profile"] == "adblock"
        assert pick_ad.json()["overview"]["mode"] == "auto_adblock"
        assert pick_ad.json()["overview"]["adblock_enabled"] is True

        # Settings adblock_dns_enabled toggle
        s_off = client.patch("/api/v1/settings", json={"adblock_dns_enabled": False}, headers=headers)
        assert s_off.status_code == 200
        assert s_off.json()["adblock_dns_enabled"] is False
        s_on = client.patch("/api/v1/settings", json={"adblock_dns_enabled": True}, headers=headers)
        assert s_on.status_code == 200
        assert s_on.json()["adblock_dns_enabled"] is True

        p_dns = client.patch("/api/v1/dns/config", json={"dns_id": "quad9", "mode": "manual"}, headers=headers)
        assert p_dns.status_code == 200
        assert p_dns.json()["active_dns_id"] == "quad9"
        assert p_dns.json()["mode"] == "manual"

        p_doh = client.patch(
            "/api/v1/dns/config",
            json={"custom_doh_url": "https://dns.example.org/dns-query"},
            headers=headers,
        )
        assert p_doh.status_code == 200
        assert p_doh.json()["custom_doh_url"] == "https://dns.example.org/dns-query"
        assert p_doh.json()["active_dns_id"] == "custom"

        bad_doh = client.patch(
            "/api/v1/dns/config",
            json={"custom_doh_url": "http://evil"},
            headers=headers,
        )
        assert bad_doh.status_code == 400

    # Seed strategy_stats row with active cooldown and test reset
    future = time.time() + 900.0
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        st.conn.execute(
            """
            INSERT INTO strategy_stats (
                network_key, strategy_family, strategy_id,
                ewma_wins, ewma_fails, consecutive_fails,
                ewma_ttfb_ms, cooldown_until, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (nk, "video", "fake_cd_v1", 1.0, 3.0, 2, 120.0, future, "2026-01-01T00:00:00+00:00"),
        )
        st.conn.commit()
    finally:
        st.close()

    stats_before = client.get("/api/v1/dpi/stats", headers=headers).json()
    assert len(stats_before["items"]) == 1
    assert stats_before["items"][0]["in_cooldown"] is True
    assert stats_before["items"][0]["cooldown_remaining_sec"] > 0

    reset = client.post("/api/v1/dpi/stats/reset", headers=headers)
    assert reset.status_code == 200
    assert reset.json()["data"]["deleted"] == 1

    stats_after = client.get("/api/v1/dpi/stats", headers=headers).json()
    assert len(stats_after["items"]) == 0


def test_routing_constructor_real_singbox_diff_and_check(tmp_path: Path) -> None:
    import json
    import subprocess
    from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
    from netdoctor.core.services import get_direct_cdn_domains, get_geo_vpn_domains
    from netdoctor.models import VpnNode
    from netdoctor.orchestrators import VpnToDpiOffloadManager

    repo_root = Path(__file__).resolve().parents[1]
    sb_exe = repo_root / "bin" / "sing-box.exe"
    rs_dir = tmp_path / "rules"
    node = VpnNode(
        tag="vless-de",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "vless-de",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    )

    def _gen(name: str, **kwargs):
        out_path = tmp_path / f"{name}.json"
        cfg = generate_singbox_config(
            decisions=[],
            vpn_nodes=[node],
            output_path=out_path,
            ruleset_dir=rs_dir / name,
            write_rulesets=True,
            routing_mode="vpn_first",
            country_cc="ru",
            **kwargs,
        )
        if sb_exe.is_file():
            proc = subprocess.run([str(sb_exe), "check", "-c", str(out_path)], capture_output=True, text=True)
            assert proc.returncode == 0, f"{name}: sing-box check failed: {proc.stderr or proc.stdout}"
        return cfg

    # 1. quic_policy reject vs allow
    cfg_rej = _gen("quic_reject", quic_policy="reject")
    cfg_allow = _gen("quic_allow", quic_policy="allow")
    assert any(r.get("protocol") == "quic" and r.get("action") == "reject" for r in cfg_rej["route"]["rules"])
    assert not any(r.get("protocol") == "quic" and r.get("action") == "reject" for r in cfg_allow["route"]["rules"])
    assert not any(r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" for r in cfg_allow["route"]["rules"])

    # 2. ai_route direct / vpn_main / smartdns / vpn_ai (vpn_ai normalizes to unified vpn-select)
    for ai_mode, exp_out, exp_dns in (
        ("vpn_ai", "vpn-select", "dns-vpn"),
        ("vpn_main", "vpn-select", "dns-vpn"),
        ("direct", "direct", "dns-doh"),
        ("smartdns", "direct", "dns-smartdns"),
    ):
        cfg_ai = _gen(f"ai_{ai_mode}", ai_route=ai_mode)
        rs_ai_route = [r for r in cfg_ai["route"]["rules"] if r.get("rule_set") == ["rs-ai"]]
        rs_ai_dns = [r for r in cfg_ai["dns"]["rules"] if r.get("rule_set") == ["rs-ai"]]
        assert rs_ai_route and rs_ai_route[0]["outbound"] == exp_out, ai_mode
        assert rs_ai_dns and rs_ai_dns[0]["server"] in (exp_dns, "dns-doh"), ai_mode

    # 3. cdn_games_direct True vs False
    sample_cdn = get_direct_cdn_domains(country_cc="ru")
    if sample_cdn:
        p_cdn_on = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="ru", cdn_games_direct=True)
        p_cdn_off = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="ru", cdn_games_direct=False)
        doms_on = set(p_cdn_on["rs-direct"][0]["domain_suffix"]) if p_cdn_on["rs-direct"] else set()
        doms_off = set(p_cdn_off["rs-direct"][0]["domain_suffix"]) if p_cdn_off["rs-direct"] else set()
        assert set(sample_cdn) & doms_on
        assert not (set(sample_cdn) & doms_off)

    # 4. geo_services_mode direct vs always_vpn
    sample_geo = get_geo_vpn_domains(country_cc="ru", ignore_country=True)
    if sample_geo:
        p_geo_vpn = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="ru", geo_services_mode="always_vpn")
        p_geo_dir = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="ru", geo_services_mode="direct")
        vpn_on = set(p_geo_vpn["rs-vpn"][0]["domain_suffix"]) if p_geo_vpn["rs-vpn"] else set()
        dir_on = set(p_geo_dir["rs-direct"][0]["domain_suffix"]) if p_geo_dir["rs-direct"] else set()
        assert set(sample_geo) & vpn_on
        assert set(sample_geo) & dir_on

    # 5. telegram_route vpn vs direct vs ws_proxy
    cfg_tg_ws = _gen("tg_ws", telegram_route="ws_proxy")
    cfg_tg_vpn = _gen("tg_vpn", telegram_route="vpn")
    cfg_tg_dir = _gen("tg_dir", telegram_route="direct")
    assert any("Telegram.exe" in (r.get("process_name") or []) and r.get("outbound") == "vpn-select" for r in cfg_tg_vpn["route"]["rules"])
    assert any("Telegram.exe" in (r.get("process_name") or []) and r.get("outbound") == "direct" for r in cfg_tg_dir["route"]["rules"])
    assert not any("Telegram.exe" in (r.get("process_name") or []) for r in cfg_tg_ws["route"]["rules"])

    # 6. custom_doh_url real entry + sing-box check
    cfg_custom = _gen(
        "custom_doh",
        doh_server="dns.example.com",
        doh_path="/custom-query",
        doh_port=8443,
        doh_tls_sni="dns.example.com",
    )
    doh_srv = next(s for s in cfg_custom["dns"]["servers"] if s["tag"] == "dns-doh")
    assert doh_srv["type"] == "https"
    assert doh_srv["server_port"] == 8443
    assert doh_srv["path"] == "/custom-query"
    assert doh_srv["tls"]["server_name"] == "dns.example.com"

    # 7. offload_enabled=False stops auto-offload manager
    st_off = Storage(tmp_path / "offload.db")
    try:
        st_off.set_setting("routing_offload_enabled", "0")
        assert VpnToDpiOffloadManager.is_enabled(st_off) is False
        st_off.set_setting("routing_offload_enabled", "1")
        assert VpnToDpiOffloadManager.is_enabled(st_off) is True
    finally:
        st_off.close()
    assert json.dumps(cfg_custom)


def test_monitor_site_strategy_pin_and_autopick(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # 1. GET /monitor/sites returns real non-empty TLS strategy catalog
    res_list = client.get("/api/v1/monitor/sites", headers=headers)
    assert res_list.status_code == 200
    body_list = res_list.json()
    strats = body_list["available_strategies"]
    assert isinstance(strats, list) and len(strats) > 0
    chosen_strat = strats[0]

    # 2. PUT /monitor/sites/{domain} with mode=dpi and strategy_id calls pin_domain_strategy and returns updated site
    with patch.object(engine, "pin_domain_strategy", wraps=engine.pin_domain_strategy) as spy_pin, \
         patch.object(engine, "flush_windows_dns_cache", return_value=True):
        res_put = client.put(
            "/api/v1/monitor/sites/example.com",
            headers=headers,
            json={"mode": "dpi", "strategy_id": chosen_strat},
        )
    assert res_put.status_code == 200
    spy_pin.assert_called_once_with("example.com", "tls", "dpi", chosen_strat, True)
    put_data = res_put.json()["data"]
    assert put_data["domain"] == "example.com"
    assert put_data["mode"] == "dpi"
    assert put_data["strategy_id"] == chosen_strat
    assert put_data["site"]["domain"] == "example.com"
    assert put_data["site"]["effective_layer"] == "dpi"
    assert put_data["site"]["strategy_id"] == chosen_strat
    assert put_data["site"]["pinned"] is True

    # 3. POST /monitor/sites/{domain}/autopick runs find_best_bypass_for_domain and returns normalized payload
    fake_bypass = {
        "ok": True,
        "domain": "example.com",
        "winner": {"layer": "dpi", "strategy_id": chosen_strat, "latency_ms": 37.5},
        "failure_reason": "",
    }
    with patch.object(engine, "find_best_bypass_for_domain", return_value=fake_bypass) as spy_auto:
        res_auto = client.post("/api/v1/monitor/sites/example.com/autopick", headers=headers)
    assert res_auto.status_code == 200
    spy_auto.assert_called_once_with("example.com", respect_pinned=False)
    auto_body = res_auto.json()
    assert auto_body["ok"] is True
    assert auto_body["domain"] == "example.com"
    assert auto_body["effective_layer"] == "dpi"
    assert auto_body["strategy_id"] == chosen_strat
    assert auto_body["latency_ms"] == 37.5
    assert "DPI" in auto_body["message"]


def test_restart_required_flag_and_stack_restart(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    running_state = {"running": True}
    orig_snapshot = engine.get_status_snapshot

    def fake_snapshot():
        snap = orig_snapshot()
        snap["running"] = running_state["running"]
        return snap

    with patch.object(engine, "get_status_snapshot", side_effect=fake_snapshot), \
         patch.object(engine, "trigger_apply_configs", return_value={}), \
         patch.object(engine, "flush_windows_dns_cache", return_value=True), \
         patch.object(engine, "stop_services", return_value=["sing-box"]) as spy_stop, \
         patch.object(engine, "start_autopilot", return_value={"ok": True}) as spy_start:
        # Initially not required
        st0 = client.get("/api/v1/status", headers=headers)
        assert st0.status_code == 200
        assert st0.json()["restart_required"] is False

        # Changing routing config while running sets restart_required=True
        patch_res = client.patch(
            "/api/v1/routing/config",
            headers=headers,
            json={"quic_policy": "allow"},
        )
        assert patch_res.status_code == 200
        st1 = client.get("/api/v1/status", headers=headers)
        assert st1.status_code == 200
        assert st1.json()["restart_required"] is True
        assert st1.json()["restart_reason"]

        # POST /api/v1/stack/restart stops + starts stack and clears restart_required
        rst = client.post("/api/v1/stack/restart", headers=headers)
        assert rst.status_code == 200
        assert rst.json()["ok"] is True
        spy_stop.assert_called_once()
        spy_start.assert_called_once_with(force=True)

        st2 = client.get("/api/v1/status", headers=headers)
        assert st2.status_code == 200
        assert st2.json()["restart_required"] is False
        assert st2.json()["restart_reason"] is None


def test_settings_v1_ported_fields_and_validation(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    with patch.object(engine, "get_autostart_status", return_value={"enabled": False}), \
         patch.object(engine, "set_autostart", return_value={"ok": True, "enabled": True}) as spy_autostart, \
         patch.object(engine, "trigger_apply_configs", return_value={}), \
         patch.object(engine, "_reload_running_services", return_value={"ok": True}):
        r0 = client.get("/api/v1/settings", headers=headers)
        assert r0.status_code == 200
        s0 = r0.json()
        assert s0["windows_autostart"] is False
        assert s0["start_minimized"] is False
        assert s0["minimize_to_tray"] is True
        assert s0["tun_stack"] in ("mixed", "gvisor", "system")
        assert s0["game_filter"] is True
        assert s0["winws2_debug_log"] is False
        assert s0["unlocker_guard"] is True
        assert s0["tg_ws_port"] == 10808
        assert s0["configs_dir"]
        assert s0["logs_dir"]

        r1 = client.patch(
            "/api/v1/settings",
            headers=headers,
            json={
                "windows_autostart": True,
                "start_minimized": True,
                "minimize_to_tray": False,
                "tun_stack": "gvisor",
                "game_filter": False,
                "winws2_debug_log": True,
                "unlocker_guard": False,
                "unlocker_exclusions": "myapp.exe, example.org",
                "tg_ws_port": 10819,
            },
        )
        assert r1.status_code == 200
        spy_autostart.assert_called_once()
        s1 = r1.json()
        assert s1["start_minimized"] is True
        assert s1["minimize_to_tray"] is False
        assert s1["tun_stack"] == "gvisor"
        assert s1["game_filter"] is False
        assert s1["winws2_debug_log"] is True
        assert s1["unlocker_guard"] is False
        assert s1["unlocker_exclusions"] == "myapp.exe, example.org"
        assert s1["tg_ws_port"] == 10819

        # Invalid port rejected with 400
        r_bad = client.patch("/api/v1/settings", headers=headers, json={"tg_ws_port": 80})
        assert r_bad.status_code == 400


def test_monitor_connections_preserves_and_sums_clash_bytes(tmp_path: Path) -> None:
    from netdoctor.orchestrators import RealtimeConnectionMonitor

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}
    monitor = RealtimeConnectionMonitor()

    clash_conns = [
        {
            "id": "c1",
            "upload": 1200,
            "download": 45000,
            "chains": ["proxy-node"],
            "rule": "domain_suffix",
            "rulePayload": "discord.com",
            "metadata": {
                "network": "tcp",
                "host": "discord.com",
                "destinationIP": "162.159.136.232",
                "destinationPort": 443,
                "processPath": r"C:\Apps\Discord\Discord.exe",
            },
        },
        {
            "id": "c2",
            "upload": 800,
            "download": 5000,
            "chains": ["proxy-node"],
            "rule": "domain_suffix",
            "rulePayload": "discord.com",
            "metadata": {
                "network": "tcp",
                "host": "discord.com",
                "destinationIP": "162.159.136.232",
                "destinationPort": 443,
                "processPath": r"C:\Apps\Discord\Discord.exe",
            },
        },
    ]

    class _FakeProc:
        def __init__(self, pid: int, raddr_ip: str, raddr_port: int) -> None:
            self.pid = pid
            self.status = "ESTABLISHED"
            self.type = 1
            self.raddr = type("Addr", (), {"ip": raddr_ip, "port": raddr_port})()

    from netdoctor.storage import Storage

    st = Storage(engine.db_path)
    try:
        with patch.object(monitor, "_read_inet_connections", return_value=[_FakeProc(4242, "162.159.136.232", 443)]), \
             patch.object(monitor, "_resolve_pid_name", return_value="Discord.exe"), \
             patch("netdoctor.orchestrators.is_self_excluded_process", return_value=False), \
             patch("netdoctor.orchestrators.is_self_excluded_host", return_value=False):
            rows = monitor.scan_active_connections(
                st,
                engine.logs_dir,
                net_key="AS123:test:home",
                clash_connections=clash_conns,
            )
    finally:
        st.close()

    assert len(rows) >= 1
    row = next(r for r in rows if r["remote_ip"] == "162.159.136.232")
    assert row["upload_bytes"] == 2000
    assert row["download_bytes"] == 50000

    with patch.object(engine, "get_connections_snapshot", return_value={"active_connections": rows}):
        resp = client.get("/api/v1/monitor/connections", headers=headers)
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert items[0]["upload_bytes"] == 2000
        assert items[0]["download_bytes"] == 50000


def test_status_traffic_telemetry_stopped_and_running(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # Stopped -> zeros
    with patch.object(engine, "get_status_snapshot", return_value={"running": False, "is_admin": True, "network_key": "AS1:test"}):
        r0 = client.get("/api/v1/status", headers=headers)
        assert r0.status_code == 200
        t0 = r0.json()["traffic"]
        assert t0["up_bps"] == 0
        assert t0["down_bps"] == 0
        assert t0["session_up_bytes"] == 0
        assert t0["session_down_bytes"] == 0
        assert t0["uptime_sec"] == 0
        assert t0["layers"] == {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0}
        assert t0["layer_bps"] == {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0}
        assert t0["traffic_history"] == []

    # Running -> delta speed + layers + session totals + uptime
    payloads = iter([
        {
            "uploadTotal": 1000,
            "downloadTotal": 5000,
            "connections": [
                {"id": "c1", "upload": 200, "download": 800, "chains": ["ai-proxy"], "rule": "domain_suffix", "rulePayload": "openai.com"},
                {"id": "c2", "upload": 300, "download": 1200, "chains": ["xray-out"], "rule": "domain_suffix", "rulePayload": "x.com"},
                {"id": "c3", "upload": 100, "download": 900, "chains": ["dpi-direct"], "rule": "dpi", "rulePayload": "youtube.com"},
                {"id": "c4", "upload": 400, "download": 2100, "chains": ["direct"], "rule": "geoip", "rulePayload": "ru"},
            ],
        },
        {
            "uploadTotal": 3000,
            "downloadTotal": 25000,
            "connections": [
                {"id": "c1", "upload": 600, "download": 2400, "chains": ["ai-proxy"], "rule": "domain_suffix", "rulePayload": "openai.com"},
                {"id": "c2", "upload": 900, "download": 6200, "chains": ["xray-out"], "rule": "domain_suffix", "rulePayload": "x.com"},
                {"id": "c4", "upload": 1400, "download": 15100, "chains": ["direct"], "rule": "geoip", "rulePayload": "ru"},
            ],
        },
    ])

    class _FakeClash:
        def get_connections_sync(self):
            return next(payloads)

    fake_snap = {
        "running": True,
        "is_admin": True,
        "network_key": "AS1:test",
        "processes": {"sing-box": {"running": True, "pid": None}},
    }
    clock = [100.0]
    with patch.object(engine, "get_status_snapshot", return_value=fake_snap), \
         patch.object(engine, "clash_api", _FakeClash()), \
         patch("netdoctor.api.server.time.monotonic", side_effect=lambda: clock[0]):
        r1 = client.get("/api/v1/status", headers=headers)
        assert r1.status_code == 200
        t1 = r1.json()["traffic"]
        assert t1["session_up_bytes"] == 1000
        assert t1["session_down_bytes"] == 5000
        assert t1["layers"] == {"dpi": 1, "dns": 0, "vpn": 2, "ai": 0, "direct": 1}
        assert t1["layer_bps"] == {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0}
        assert len(t1["traffic_history"]) == 1
        assert r1.json()["counts"]["live_sockets"] == 4

        # Advance monotonic clock past cache TTL (0.8s)
        clock[0] = 102.0
        r2 = client.get("/api/v1/status", headers=headers)
        assert r2.status_code == 200
        t2 = r2.json()["traffic"]
        assert t2["up_bps"] == 1000
        assert t2["down_bps"] == 10000
        assert t2["session_up_bytes"] == 3000
        assert t2["session_down_bytes"] == 25000
        assert t2["layers"] == {"dpi": 0, "dns": 0, "vpn": 2, "ai": 0, "direct": 1}
        # dt = 2.0s; vpn delta = (3000-1000)+(7100-1500) = 7600 -> 3800 bps; direct delta = (16500-2500) = 14000 -> 7000 bps
        assert t2["layer_bps"] == {"dpi": 0, "dns": 0, "vpn": 3800, "ai": 0, "direct": 7000}
        assert len(t2["traffic_history"]) == 2
        assert t2["traffic_history"][-1]["vpn_bps"] == 3800
        assert t2["traffic_history"][-1]["direct_bps"] == 7000

    # Stopped again -> history clears
    with patch.object(engine, "get_status_snapshot", return_value={"running": False, "is_admin": True, "network_key": "AS1:test"}):
        r3 = client.get("/api/v1/status", headers=headers)
        assert r3.status_code == 200
        assert r3.json()["traffic"]["traffic_history"] == []


def test_monitor_site_details_and_probe_persistence(tmp_path: Path) -> None:
    import time as _time
    from netdoctor.models import Decision, Protocol
    from netdoctor.storage import Storage

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        st.save_decision(
            Decision(
                network_key=nk,
                domain="youtube.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="general-alt1",
                status="active",
                pinned=True,
                ttfb_ms=85.0,
            ),
        )
        st.conn.execute(
            """
            INSERT INTO strategy_stats (
                network_key, strategy_family, strategy_id,
                ewma_wins, ewma_fails, consecutive_fails, ewma_ttfb_ms, cooldown_until, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (nk, "video", "general-alt1", 9.0, 1.0, 0, 72.5, _time.time() + 120.0, "2026-12-25T10:00:00+03:00"),
        )
        st.conn.commit()
    finally:
        st.close()

    fake_conns = {
        "active_connections": [
            {
                "id": "sock-1",
                "process": "chrome.exe",
                "domain": "rr1.youtube.com",
                "dst_ip": "142.250.1.1",
                "dst_port": 443,
                "network": "tcp",
                "layer": "dpi",
                "strategy_id": "general-alt1",
                "rule": "domain_suffix=youtube.com",
                "upload_bytes": 1024,
                "download_bytes": 8192,
            }
        ]
    }

    class _FakeResp:
        status_code = 200

    class _FakeHttpClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def get(self, url: str, headers=None):
            return _FakeResp()

    with patch("netdoctor.api.routes_expert.httpx.Client", _FakeHttpClient), \
         patch.object(engine, "get_connections_snapshot", return_value=fake_conns):
        pr = client.post("/api/v1/monitor/sites/youtube.com/probe", headers=headers)
        assert pr.status_code == 200
        assert pr.json()["ok"] is True

        det = client.get("/api/v1/monitor/sites/youtube.com/details", headers=headers)
        assert det.status_code == 200
        data = det.json()
        assert data["rule_source"] == "manual"
        assert data["rule_source_label"] == "Вручную"
        assert data["strategy_stats"]["strategy_id"] == "general-alt1"
        assert data["strategy_stats"]["win_rate"] == 90.0
        assert data["strategy_stats"]["in_cooldown"] is True
        assert data["active_sockets_count"] == 1
        assert data["active_up_bytes"] == 1024
        assert data["active_down_bytes"] == 8192
        assert data["last_check"]["ok"] is True
        assert data["last_check"]["status_code"] == 200


def test_first_run_dns_auto_pick_runs_once_and_respects_manual(tmp_path: Path) -> None:
    import threading
    from netdoctor.storage import Storage

    engine = _make_engine(tmp_path)
    done_ev = threading.Event()
    calls: list[str] = []

    def _fake_pick(profile: str = "fast"):
        calls.append(profile)
        return {"ok": True, "profile": profile}

    with patch.object(engine, "auto_pick_dns_profile", side_effect=_fake_pick):
        started = engine.schedule_first_run_dns_pick(on_done=done_ev.set)
        assert started is True
        assert done_ev.wait(timeout=3.0)
        assert calls == ["fast"]

        # Subsequent calls do nothing
        assert engine.schedule_first_run_dns_pick() is False
        assert calls == ["fast"]

    st = Storage(engine.db_path)
    try:
        assert st.get_setting("dns_first_run_picked", "") == "1"
        # Reset flag on a fresh manual setup
        st.set_setting("dns_first_run_picked", "0")
        st.set_setting("dns_selection_mode", "manual")
    finally:
        st.close()

    engine._first_run_dns_started = False
    with patch.object(engine, "auto_pick_dns_profile", side_effect=_fake_pick):
        assert engine.schedule_first_run_dns_pick() is False
        assert calls == ["fast"]


def test_cli_and_gui_default_ui_v2_legacy_and_fallback(tmp_path: Path, monkeypatch) -> None:
    import sys
    import netdoctor.cli as cli_mod
    import netdoctor.ui_v2.launcher as launcher_mod

    v2_calls: list[dict] = []

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(cli_mod, "launch_ui_v2", lambda **kw: v2_calls.append(kw) or {"ok": True})
    monkeypatch.setattr(launcher_mod, "launch_ui_v2", lambda **kw: v2_calls.append(kw) or {"ok": True})

    # 1. `netdoctor gui` always launches UI v2
    cli_mod.cmd_gui(db_path=str(tmp_path / "a.db"), headless_check=False, no_elevate=True, foreground=True)
    assert len(v2_calls) == 1

    # 2. `netdoctor-gui` (launcher.main) launches UI v2
    assert launcher_mod.main(["--db", str(tmp_path / "a.db"), "--no-elevate"]) == 0
    assert len(v2_calls) == 2

    # 3. Real launch_ui_v2 falls back to browser (never Tkinter) when pywebview import fails
    monkeypatch.undo()
    opened_urls: list[str] = []

    class _FakeServer:
        def __init__(self, engine, dist_dir=None):
            self.url = "http://127.0.0.1:19999"
            self.ctx = type("_C", (), {"api_token": "tok"})()
        def start(self):
            pass
        def stop(self):
            pass

    real_import = __import__

    def _broken_webview_import(name, *args, **kwargs):
        if name == "webview":
            raise ImportError("pywebview missing")
        return real_import(name, *args, **kwargs)

    class _FakeTray:
        def __init__(self, *, on_exit, **_kwargs):
            self._on_exit = on_exit
            self.is_running = False
            self.icon_added = False
        def start(self):
            self._on_exit()
        def stop(self):
            pass

    monkeypatch.setattr(launcher_mod, "ApiServerThread", _FakeServer)
    monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
    monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, None))
    monkeypatch.setattr(launcher_mod, "release_single_instance_mutex", lambda _h: None)
    monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: True)
    monkeypatch.setattr(launcher_mod.webbrowser, "open", lambda url: (opened_urls.append(url), True)[1])
    monkeypatch.setattr("builtins.__import__", _broken_webview_import)
    res = launcher_mod.launch_ui_v2(
        db_path=str(tmp_path / "fb.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
        allow_legacy_fallback=True,
    )
    assert res == {"fallback": "browser", "url": "http://127.0.0.1:19999"}
    assert len(opened_urls) == 1
    assert "token=" not in opened_urls[0]


def test_launcher_has_no_blocking_sendmessage_or_sync_invoke() -> None:
    import re

    launcher_path = Path(__file__).resolve().parent.parent / "src" / "netdoctor" / "ui_v2" / "launcher.py"
    src = launcher_path.read_text(encoding="utf-8")

    assert "SendMessageW" not in src
    assert "SendMessageTimeoutW" in src
    assert "PostMessageW" in src
    assert "BeginInvoke" in src
    assert re.search(r"\.Invoke\s*\(", src) is None
    for crumb in (
        "ui_v2: api_ready",
        "ui_v2: window_created",
        "ui_v2: webview_starting",
        "ui_v2: shown",
        "ui_v2: icon_applied",
        "ui_v2: tray_started",
    ):
        assert crumb in src


def test_launcher_passes_storage_path_and_uses_loopback_ip(tmp_path: Path, monkeypatch) -> None:
    import types
    import netdoctor.ui_v2.launcher as launcher_mod

    captured: dict = {}

    class _FakeEvent:
        def __iadd__(self, fn):
            return self

    class _FakeWindow:
        def __init__(self, title, url, **kwargs):
            captured["title"] = title
            captured["url"] = url
            captured["window_kwargs"] = kwargs
            self.events = types.SimpleNamespace(closing=_FakeEvent(), shown=_FakeEvent(), loaded=_FakeEvent())
            self.native = None

        def hide(self):
            pass

        def destroy(self):
            pass

    class _FakeWebview:
        @staticmethod
        def create_window(title, url, **kwargs):
            return _FakeWindow(title, url, **kwargs)

        @staticmethod
        def start(**kwargs):
            captured["start_kwargs"] = kwargs

    class _FakeTray:
        def __init__(self, **kwargs):
            self.is_running = True
            self.icon_added = True

        def start(self):
            pass

        def stop(self):
            pass

    monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: True)
    monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, None))
    monkeypatch.setattr(launcher_mod, "release_single_instance_mutex", lambda _h: None)
    monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
    monkeypatch.setitem(__import__("sys").modules, "webview", _FakeWebview)

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "index.html").write_text("<html><head></head><body>ok</body></html>", encoding="utf-8")

    launcher_mod.launch_ui_v2(
        db_path=str(tmp_path / "netdoctor.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
        dist_dir=dist_dir,
        allow_legacy_fallback=False,
    )

    assert captured["url"].startswith("http://127.0.0.1:")
    assert "localhost" not in captured["url"]
    assert captured["start_kwargs"]["gui"] == "edgechromium"
    storage_path = Path(captured["start_kwargs"]["storage_path"])
    assert storage_path == (tmp_path / "webview2_profile").resolve()
    assert storage_path.is_dir()


def test_status_endpoint_fast_on_stopped_stack(tmp_path: Path) -> None:
    import time

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json() == {"ok": True}

    def _boom(*args, **kwargs):
        raise AssertionError("scan_active_connections must not be called on a stopped stack")

    with patch.object(engine.orchestrator.monitor, "scan_active_connections", side_effect=_boom):
        # First call initializes SQLite schema and warms route handler; second checks steady stopped-stack latency.
        first = client.get("/api/v1/status", headers=headers)
        assert first.status_code == 200
        assert first.json()["running"] is False

        t0 = time.perf_counter()
        resp = client.get("/api/v1/status", headers=headers)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert resp.status_code == 200
    assert resp.json()["running"] is False
    assert elapsed_ms < 50.0, f"GET /api/v1/status on stopped stack took {elapsed_ms:.1f}ms (>= 50ms)"


def test_launcher_fallbacks_to_browser_when_webview2_missing(tmp_path: Path, monkeypatch) -> None:
    import netdoctor.ui_v2.launcher as launcher_mod

    opened_urls: list[str] = []
    start_called = {"flag": False}

    class _FakeWebview:
        @staticmethod
        def start(**kwargs):
            start_called["flag"] = True

    class _FakeServer:
        def __init__(self, engine, dist_dir=None):
            self.url = "http://127.0.0.1:19998"
            self.ctx = type("_C", (), {"api_token": "tok"})()
        def start(self):
            pass
        def stop(self):
            pass

    class _FakeTray:
        is_running = False
        icon_added = False
        def __init__(self, *, on_exit, **_kwargs):
            self._on_exit = on_exit
        def start(self):
            self._on_exit()
        def stop(self):
            pass

    monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: False)
    monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, None))
    monkeypatch.setattr(launcher_mod, "release_single_instance_mutex", lambda _h: None)
    monkeypatch.setattr(launcher_mod, "ApiServerThread", _FakeServer)
    monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
    monkeypatch.setattr(launcher_mod.webbrowser, "open", lambda url: (opened_urls.append(url), True)[1])
    monkeypatch.setitem(__import__("sys").modules, "webview", _FakeWebview)

    res = launcher_mod.launch_ui_v2(
        db_path=str(tmp_path / "nowv2.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
        allow_legacy_fallback=True,
    )

    assert res == {"fallback": "browser", "url": "http://127.0.0.1:19998"}
    assert len(opened_urls) == 1
    assert "token=" not in opened_urls[0]
    assert start_called["flag"] is False


def test_run_bat_checks_webview_import() -> None:
    bat_text = (Path(__file__).resolve().parents[1] / "run.bat").read_text(encoding="utf-8")
    assert "fastapi, uvicorn, websockets, webview" in bat_text


def test_ai_layer_classification_and_session_layer_bytes(tmp_path: Path) -> None:
    from netdoctor.api.server import ApiContext

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # 1. ApiContext._classify_clash_layer maps legacy vpn-ai chain and rs-ai rule into unified "vpn" (v0.7.10)
    assert ApiContext._classify_clash_layer({"chains": ["vpn-ai", "node-1"], "rule": "RuleSet", "rulePayload": "rs-vpn"}) == "vpn"
    assert ApiContext._classify_clash_layer({"chains": ["node-1"], "rule": "RuleSet", "rulePayload": "rs-ai"}) == "vpn"
    assert ApiContext._classify_clash_layer({"chains": ["direct"], "rule": "RuleSet", "rulePayload": "rs-ai"}) == "vpn"
    assert ApiContext._classify_clash_layer({"chains": ["dpi"], "rule": "dpi"}) == "dpi"
    assert ApiContext._classify_clash_layer({"chains": ["direct"], "rule": "final"}) == "direct"

    # 2. session_layer_bytes accumulates deltas per conn_id and preserves closed direct socket bytes
    ctx: ApiContext = client.app.state.ctx
    ctx.reset_session_traffic()

    tick1 = {
        "uploadTotal": 100,
        "downloadTotal": 900,
        "connections": [
            {"id": "c-direct", "chains": ["direct"], "rule": "final", "upload": 100, "download": 400},
            {"id": "c-vpn", "chains": ["vpn-select", "de1"], "rule": "RuleSet", "rulePayload": "rs-vpn", "upload": 0, "download": 500},
        ],
    }
    tick2 = {
        "uploadTotal": 300,
        "downloadTotal": 1700,
        "connections": [
            # c-direct closed and vanished!
            {"id": "c-vpn", "chains": ["vpn-select", "de1"], "rule": "RuleSet", "rulePayload": "rs-vpn", "upload": 100, "download": 900},
            {"id": "c-ai", "chains": ["vpn-ai", "us1"], "rule": "RuleSet", "rulePayload": "rs-ai", "upload": 100, "download": 400},
        ],
    }

    class _FakeClash:
        def __init__(self, payloads):
            self._payloads = list(payloads)
            self._idx = 0

        def get_connections_sync(self, timeout=None):
            p = self._payloads[min(self._idx, len(self._payloads) - 1)]
            self._idx += 1
            return p

    orig_clash = engine.clash_api
    try:
        engine.clash_api = _FakeClash([tick1, tick2])
        s1 = ctx.sample_traffic(running=True, snap={"processes": {}})
        assert s1["layer_bytes"]["direct"] == 500
        assert s1["layer_bytes"]["vpn"] == 500
        assert s1["layer_bytes"]["ai"] == 0
        assert s1["bypass_vpn_percent"] == 50.0
        assert isinstance(s1["started_at"], float)

        # Force cache expiry so tick2 is sampled
        ctx._traffic_cache_ts = 0.0
        s2 = ctx.sample_traffic(running=True, snap={"processes": {}})
        assert s2["layer_bytes"]["direct"] == 500  # preserved after close!
        assert s2["layer_bytes"]["vpn"] == 1500
        assert s2["layer_bytes"]["ai"] == 0
        assert s2["bypass_vpn_percent"] == 25.0

        # Reset on stack restart
        with patch.object(engine, "stop_services", return_value=[]), patch.object(
            engine, "start_autopilot", return_value={"ok": True}
        ):
            r = client.post("/api/v1/stack/restart", headers=headers)
            assert r.status_code == 200
        assert ctx.session_layer_bytes == {"direct": 0, "dpi": 0, "dns": 0, "vpn": 0, "ai": 0}
        assert ctx.conn_bytes_seen == {}
    finally:
        engine.clash_api = orig_clash

    # 3. Monitor /connections promotes vpn-ai / rs-ai to effective_layer="ai"
    fake_snap = {
        "active_connections": [
            {
                "id": "1",
                "process": "chrome.exe",
                "domain": "chatgpt.com",
                "effective_layer": "vpn",
                "layer": "vpn",
                "clash_chains": ["vpn-ai", "us-1"],
                "clash_rule": "RuleSet",
                "clash_rule_payload": "rs-ai",
            },
            {
                "id": "2",
                "process": "chrome.exe",
                "domain": "claude.ai",
                "effective_layer": "direct",
                "layer": "direct",
                "clash_chains": ["direct"],
                "rule_display": "rule_set=rs-ai",
            },
        ]
    }
    with patch.object(engine, "get_connections_snapshot", return_value=fake_snap):
        resp = client.get("/api/v1/monitor/connections?layer=vpn", headers=headers)
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert {i["host"] for i in items} == {"chatgpt.com", "claude.ai"}
    assert all(i["effective_layer"] == "vpn" for i in items)


def test_monitor_sites_dns_filter_and_telegram_proxy_and_dpi_default_route(tmp_path: Path) -> None:
    from netdoctor.models import Decision, Protocol
    from netdoctor.storage import Storage

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # Seed a DNS decision and a DPI decision
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        st.save_decision(
            Decision(network_key=nk, domain="dns-example.com", protocol=Protocol.TLS, layer="dns", strategy_id="controld")
        )
        st.save_decision(
            Decision(network_key=nk, domain="dpi-example.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_alt")
        )
    finally:
        st.close()

    dns_resp = client.get("/api/v1/monitor/sites?layer=dns", headers=headers)
    assert dns_resp.status_code == 200
    dns_items = dns_resp.json()["items"]
    assert [it["domain"] for it in dns_items] == ["dns-example.com"]
    assert dns_items[0]["effective_layer"] == "dns"

    # Telegram proxy metadata in /status and /telegram/proxy
    st_resp = client.get("/api/v1/status", headers=headers)
    assert st_resp.status_code == 200
    tg_st = st_resp.json()["telegram_proxy"]
    assert tg_st is not None
    assert tg_st["tg_link"].startswith("tg://proxy?server=127.0.0.1&port=")
    assert "secret=" in tg_st["tg_link"]

    tg_ep = client.get("/api/v1/telegram/proxy", headers=headers)
    assert tg_ep.status_code == 200
    assert tg_ep.json()["tg_link"] == tg_st["tg_link"]
    assert tg_ep.json()["https_link"].startswith("https://t.me/proxy?server=127.0.0.1&port=")

    # default_route="dpi" allowed in dpi_only mode; "vpn" still rejected
    engine.set_stack_mode("dpi_only")
    bad = client.patch("/api/v1/routing/config", headers=headers, json={"default_route": "vpn"})
    assert bad.status_code == 400

    ok = client.patch("/api/v1/routing/config", headers=headers, json={"default_route": "dpi"})
    assert ok.status_code == 200
    assert ok.json()["default_route"] == "dpi"
    assert ok.json()["stack_mode"] == "dpi_only"

    # Generate sing-box config and validate with sing-box.exe check if binary exists
    engine.trigger_apply_configs()
    sb_cfg = Path(engine.configs_dir) / "sing-box.json"
    assert sb_cfg.is_file()
    sb_bin = Path(__file__).resolve().parents[1] / "bin" / "sing-box.exe"
    if sb_bin.is_file():
        import subprocess

        proc = subprocess.run([str(sb_bin), "check", "-c", str(sb_cfg)], capture_output=True, text=True)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr or proc.stdout}"


@pytest.mark.asyncio
async def test_akamai_403_and_tarpit_direct_escalate_to_vpn() -> None:
    from netdoctor.probes import is_waf_or_geo_403
    from netdoctor.selector import run_strategy_pipeline

    # Akamai 403 detection
    akamai_body = (
        "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY>"
        "You don't have permission to access \"http://www.hyatt.com/\" on this server."
        "Reference #18.abc123.1700000000.deadbeef edgesuite.net</BODY></HTML>"
    ).lower()
    assert is_waf_or_geo_403(403, akamai_body) is True
    assert is_waf_or_geo_403(403, "cf-error attention required") is True
    assert is_waf_or_geo_403(200, "access denied") is False

    # 1. Akamai 403 on direct escalates to VPN
    res_403 = await run_strategy_pipeline(
        network_key="AS1:home",
        domain="hyatt.com",
        vpn_available=True,
        can_dns=False,
        direct_probe_fn=lambda: {"ok": False, "latency_ms": 180.0, "error": "WAF/Geo 403", "geo_block": True},
        vpn_probe_fn=lambda: {"ok": True, "latency_ms": 420.0, "status_code": 200},
    )
    assert res_403["decision"] is not None
    assert res_403["decision"].layer == "vpn"

    # 2. Slow tarpit direct (>2500ms) escalates to VPN when VPN is clean and >=2x faster (<2000ms)
    res_tarpit = await run_strategy_pipeline(
        network_key="AS1:home",
        domain="marriott.com",
        vpn_available=True,
        can_dns=False,
        direct_probe_fn=lambda: {"ok": True, "latency_ms": 3400.0, "error": ""},
        vpn_probe_fn=lambda: {"ok": True, "latency_ms": 480.0, "status_code": 200},
    )
    assert res_tarpit["decision"] is not None
    assert res_tarpit["decision"].layer == "vpn"
    assert res_tarpit["decision"].ttfb_ms == 480.0

    # 3. Slow direct stays direct when VPN is not >=2x faster
    res_slow_vpn = await run_strategy_pipeline(
        network_key="AS1:home",
        domain="slow-both.example",
        vpn_available=True,
        can_dns=False,
        direct_probe_fn=lambda: {"ok": True, "latency_ms": 3000.0, "error": ""},
        vpn_probe_fn=lambda: {"ok": True, "latency_ms": 2100.0, "status_code": 200},
    )
    assert res_slow_vpn["decision"] is not None
    assert res_slow_vpn["decision"].layer == "direct"


@pytest.mark.asyncio
async def test_parallel_vpn_node_probe_prefilter_fast() -> None:
    import asyncio
    import time
    from netdoctor.orchestrators import VpnLayerOrchestrator

    nodes = [
        {"tag": f"dead-{i}", "server": f"192.0.2.{i + 1}", "server_port": 443, "protocol": "vless", "enabled": True}
        for i in range(20)
    ] + [
        {"tag": f"alive-{i}", "server": f"198.51.100.{i + 1}", "server_port": 443, "protocol": "vless", "enabled": True}
        for i in range(5)
    ]

    async def _fake_tcp(node):
        await asyncio.sleep(0.05)
        if node["tag"].startswith("alive-"):
            return True, 50.0, "ok"
        return False, None, "tcp_timeout"

    async def _fake_e2e(node):
        await asyncio.sleep(0.08)
        return {"ok": True, "latency_ms": 120.0, "country": "NL"}

    orch = VpnLayerOrchestrator()
    t0 = time.perf_counter()
    results = await orch.probe_vpn_nodes(
        nodes,
        timeout=3.5,
        e2e_top_n=10,
        tcp_probe_fn=_fake_tcp,
        e2e_probe_fn=_fake_e2e,
    )
    elapsed = time.perf_counter() - t0
    alive = [r for r in results if r.get("alive")]
    assert len(alive) == 5
    assert elapsed < 2.0, f"Parallel VPN probe took too long: {elapsed:.2f}s"


def test_v072_api_demoted_count_and_monitor_source(tmp_path: Path) -> None:
    from netdoctor.models import Decision, Protocol
    from netdoctor.storage import Storage

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        st.upsert_vpn_usage_batch(
            [{"host": "cdn.example.com", "bytes_delta": 8 * 1024 * 1024, "visits_delta": 4}]
        )
        st.update_vpn_usage_status("cdn.example.com", "demoted_direct", demoted_strategy_id="auto_demotion")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="cdn.example.com",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id="auto_demotion",
                status="active",
                pinned=False,
            ),
            preserve_subdomain=True,
        )
    finally:
        st.close()

    r_status = client.get("/api/v1/status", headers=headers)
    assert r_status.status_code == 200
    assert r_status.json()["traffic"]["demoted_count"] == 1

    r_sites = client.get("/api/v1/monitor/sites", headers=headers)
    assert r_sites.status_code == 200
    item = next(it for it in r_sites.json()["items"] if it["domain"] == "cdn.example.com")
    assert item["source"] == "auto_demotion"
    assert item["source_label"] == "Авто-разгрузка"
    assert item["vpn_bytes_total"] == 8 * 1024 * 1024

    r_det = client.get("/api/v1/monitor/sites/cdn.example.com/details", headers=headers)
    assert r_det.status_code == 200
    det = r_det.json()
    assert det["rule_source"] == "auto_demotion"
    assert det["rule_source_label"] == "Авто-разгрузка"
    assert det["vpn_bytes_total"] == 8 * 1024 * 1024


def test_monitor_and_telemetry_classify_vpn_node_and_dpi_consistently(tmp_path: Path) -> None:
    from netdoctor.api.server import ApiContext

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}
    ctx: ApiContext = client.app.state.ctx
    ctx.reset_session_traffic()

    class _FakeClash:
        def get_connections_sync(self, timeout=None):
            return {
                "uploadTotal": 1000,
                "downloadTotal": 9000,
                "connections": [
                    {
                        "id": "c-fi-node",
                        "chains": ["FIхельс...", "vpn-select"],
                        "rule": "protocol=[tls http] => vpn-select",
                        "upload": 100,
                        "download": 5000,
                        "metadata": {"host": "v.redd.it"},
                    },
                    {
                        "id": "c-dpi",
                        "chains": ["direct"],
                        "rule": "final",
                        "upload": 200,
                        "download": 3000,
                        "metadata": {"host": "rr1.googlevideo.com"},
                    },
                    {
                        "id": "c-dir",
                        "chains": ["direct"],
                        "rule": "rule_set=[geosite-ru] => direct",
                        "upload": 50,
                        "download": 950,
                        "metadata": {"host": "ya.ru"},
                    },
                ],
            }

    orig_clash = engine.clash_api
    orig_dpi_cache = engine._dpi_routes_cache
    try:
        engine.clash_api = _FakeClash()
        engine._dpi_routes_cache = {"googlevideo.com": 1}
        sampled = ctx.sample_traffic(running=True, snap={"processes": {}})
        assert sampled["layer_bytes"]["vpn"] == 5100
        assert sampled["layer_bytes"]["dpi"] == 3200
        assert sampled["layer_bytes"]["direct"] == 1000
        assert sampled["layers"]["vpn"] == 1
        assert sampled["layers"]["dpi"] == 1
        assert sampled["layers"]["direct"] == 1

        fake_snap = {
            "active_connections": [
                {
                    "id": "1",
                    "process": "chrome.exe",
                    "domain": "v.redd.it",
                    "effective_layer": "direct",
                    "layer": "direct",
                    "route_display": "FIхельс... (vpn-select)",
                    "clash_chains": ["FIхельс...", "vpn-select"],
                    "clash_rule": "protocol=[tls http] => vpn-select",
                },
                {
                    "id": "2",
                    "process": "chrome.exe",
                    "domain": "emoji.redditmedia.com",
                    "effective_layer": "direct",
                    "layer": "direct",
                    "strategy_id": "FIхельс...",
                    "clash_chains": ["direct"],
                    "clash_rule": "final",
                },
                {
                    "id": "3",
                    "process": "chrome.exe",
                    "domain": "rr1.googlevideo.com",
                    "effective_layer": "direct",
                    "layer": "direct",
                    "clash_chains": ["direct"],
                    "clash_rule": "final",
                },
            ]
        }
        with patch.object(engine, "get_connections_snapshot", return_value=fake_snap), patch.object(
            engine, "_is_default_on_dpi", return_value=False
        ):
            r = client.get("/api/v1/monitor/connections", headers=headers)
        assert r.status_code == 200
        by_host = {it["host"]: it for it in r.json()["items"]}
        assert by_host["v.redd.it"]["effective_layer"] == "vpn"
        assert by_host["emoji.redditmedia.com"]["effective_layer"] == "direct"
        assert by_host["emoji.redditmedia.com"]["strategy_id"] == "direct"
        assert by_host["rr1.googlevideo.com"]["effective_layer"] == "dpi"
    finally:
        engine.clash_api = orig_clash
        engine._dpi_routes_cache = orig_dpi_cache


def test_v074_dpi_calibrate_health_check_and_diagnose_needs_vpn(tmp_path: Path) -> None:
    """POST /api/v1/dpi/calibrate, /dpi/health-check, and /domains/fix (/diagnose) needs_vpn payload."""
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    fake_calib = {
        "ok": True,
        "network_key": "AS1:home",
        "strategy_id": "tls_alt1_199_fake_fakedsplit",
        "strategy_name": "Alt1 Fake",
        "passed": 3,
        "total": 3,
        "elapsed_ms": 420.5,
        "cached": False,
        "targets": [
            {"id": "youtube", "label": "YouTube", "host": "www.youtube.com", "ok": True, "latency_ms": 110.0},
            {"id": "discord", "label": "Discord", "host": "discord.com", "ok": True, "latency_ms": 140.0},
            {"id": "cloudflare", "label": "Cloudflare", "host": "cloudflare.com", "ok": True, "latency_ms": 80.0},
        ],
        "message": "Выбрана стратегия tls_alt1_199_fake_fakedsplit (3/3 целей)",
    }
    with patch.object(engine, "calibrate_dpi_only", return_value=fake_calib):
        r_cal = client.post("/api/v1/dpi/calibrate", headers=headers)
    assert r_cal.status_code == 200
    body_cal = r_cal.json()
    assert body_cal["ok"] is True
    assert body_cal["strategy_id"] == "tls_alt1_199_fake_fakedsplit"
    assert body_cal["passed"] == 3
    assert len(body_cal["targets"]) == 3

    fake_hc = {
        "ok": True,
        "elapsed_ms": 210.0,
        "youtube": {"status": "ok", "latency_ms": 95.0, "detail": "HTTP 204"},
        "discord": {"status": "ok", "latency_ms": 120.0, "detail": "HTTP 200"},
        "telegram": {"status": "ok", "latency_ms": 3.0, "detail": "127.0.0.1:10808"},
        "smartdns": {"status": "warn", "latency_ms": None, "detail": "SmartDNS отключён"},
    }
    with patch.object(engine, "run_dpi_health_check", return_value=fake_hc):
        r_hc = client.post("/api/v1/dpi/health-check", headers=headers)
    assert r_hc.status_code == 200
    body_hc = r_hc.json()
    assert body_hc["ok"] is True
    assert body_hc["youtube"]["status"] == "ok"
    assert body_hc["discord"]["status"] == "ok"
    assert body_hc["telegram"]["status"] == "ok"
    assert body_hc["smartdns"]["status"] == "warn"

    reason = "DPI и текущий SmartDNS не пробили блокировку — вероятно, сайт заблокирован по IP или региону. Для надёжного доступа нужен VPN"
    fake_fix = {
        "ok": False,
        "domain": "gemini.google.com",
        "winner": None,
        "needs_vpn": True,
        "verdict_reason": reason,
        "failure_reason": reason,
        "requires_admin": False,
    }
    with patch.object(engine, "find_best_bypass_for_domain", return_value=fake_fix):
        r_fix = client.post("/api/v1/domains/fix", headers=headers, json={"domain": "gemini.google.com", "mode": "auto"})
    assert r_fix.status_code == 200
    d = r_fix.json()
    assert d["ok"] is False
    assert d["needs_vpn"] is True
    assert d["verdict_reason"] == reason
    assert d["detail"] == reason


def test_v075_null_connections_monitor_ai_dns_fix_and_quarantine(tmp_path: Path) -> None:
    """v0.7.5 regressions: JSON null connections, dpi_only monitor filter, AI layer, dns fix, quarantine reset."""
    from unittest.mock import MagicMock

    from netdoctor.api.server import ApiContext
    from netdoctor.models import Decision, Protocol, VpnNode

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    # 1. Go JSON null connections & get_recent_connections returning None do not crash sample_traffic or status
    orig_clash = engine.clash_api
    try:
        fake_clash = MagicMock()
        fake_clash.get_connections_sync.return_value = {
            "uploadTotal": 100,
            "downloadTotal": 200,
            "connections": None,
        }
        engine.clash_api = fake_clash
        ctx = ApiContext(engine)
        sample = ctx.sample_traffic(running=True, snap={"stack_mode": "dpi_only", "processes": {}})
        assert sample["live_sockets"] == 0
        assert sample["layers"]["direct"] == 0

        # Also test non-null traffic counting in dpi_only
        ctx._traffic_cache_ts = 0.0
        fake_clash.get_connections_sync.return_value = {
            "uploadTotal": 500,
            "downloadTotal": 1500,
            "connections": [
                {"id": "d1", "upload": 100, "download": 400, "chains": ["direct"], "metadata": {"host": "ya.ru"}},
                {"id": "d2", "upload": 200, "download": 600, "chains": ["direct"], "rule": "rs-dpi", "metadata": {"host": "youtube.com"}},
                {"id": "d3", "upload": 200, "download": 500, "chains": ["direct"], "rule": "rs-smartdns", "metadata": {"host": "chatgpt.com"}},
            ],
        }
        sample_dpi = ctx.sample_traffic(running=True, snap={"stack_mode": "dpi_only", "processes": {}})
        assert sample_dpi["live_sockets"] == 3
        assert sample_dpi["layer_bytes"]["direct"] == 500
        assert sample_dpi["layer_bytes"]["dpi"] == 800
        assert sample_dpi["layer_bytes"]["dns"] == 700

        with patch.object(engine.orchestrator.monitor, "get_recent_connections", return_value=None):
            r_status = client.get("/api/v1/status", headers=headers)
            assert r_status.status_code == 200
    finally:
        engine.clash_api = orig_clash

    # 2. Seed AI + VPN decisions and verify Monitor Sites in hybrid vs dpi_only
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        for dom in ("aistudio.google.com", "generativelanguage.googleapis.com", "cursor.com", "figma.com"):
            st.save_decision(
                Decision(
                    network_key=nk,
                    domain=dom,
                    protocol=Protocol.TLS,
                    layer="vpn",
                    strategy_id="vpn-select",
                    status="active",
                )
            )
        st.set_setting("stack_mode", "hybrid")
    finally:
        st.close()

    r_hyb = client.get("/api/v1/monitor/sites", params={"limit": 100}, headers=headers)
    assert r_hyb.status_code == 200
    by_dom_hyb = {it["domain"]: it for it in r_hyb.json()["items"]}
    for ai_dom in ("aistudio.google.com", "generativelanguage.googleapis.com", "cursor.com"):
        assert by_dom_hyb[ai_dom]["effective_layer"] == "vpn", f"{ai_dom} should be classified as unified vpn"
    assert by_dom_hyb["figma.com"]["effective_layer"] == "vpn"

    # Switch to dpi_only -> Monitor Sites must hide vpn/ai rows
    st = Storage(engine.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
    finally:
        st.close()
    r_dpi = client.get("/api/v1/monitor/sites", params={"limit": 100}, headers=headers)
    assert r_dpi.status_code == 200
    for it in r_dpi.json()["items"]:
        assert it["effective_layer"] not in ("vpn", "ai")

    # 3. Manual override mode="dns" works in dpi_only
    with patch.object(engine, "_reload_running_services", return_value={"ok": True}), patch.object(
        engine, "flush_windows_dns_cache", return_value={"ok": True}
    ), patch.object(engine, "trigger_apply_configs", return_value={"ok": True}):
        r_dns_fix = client.post(
            "/api/v1/domains/fix",
            headers=headers,
            json={"domain": "chatgpt.com", "mode": "dns"},
        )
    assert r_dns_fix.status_code == 200
    dns_body = r_dns_fix.json()
    assert dns_body["ok"] is True
    assert dns_body["layer"] == "dns"
    assert dns_body["strategy_id"] == "smartdns"

    # 4. Removed /api/v1/vpn/quarantine/reset returns 404/405; probe_all_vpn_nodes unquarantines revived node
    r_q = client.post("/api/v1/vpn/quarantine/reset", headers=headers)
    assert r_q.status_code in (404, 405)

    st = Storage(engine.db_path)
    try:
        st.save_subscription(
            sub_id="s1",
            url_or_uri="https://example.com/sub",
            nodes=[
                VpnNode(
                    tag="nl-revive",
                    protocol="vless",
                    server="198.51.100.5",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "nl-revive", "server": "198.51.100.5", "server_port": 443},
                ).model_dump(mode="json")
            ],
        )
        with st._lock, st.conn:
            st.conn.execute(
                """
                INSERT OR REPLACE INTO vpn_node_health
                (node_tag, cb_state, consecutive_fails, quarantined_until, protocol_ok, last_error)
                VALUES ('nl-revive', 'open', 5, '2099-01-01T00:00:00+00:00', 0, 'hard_fail')
                """
            )
    finally:
        st.close()

    async def _revive_health(nodes, **_kw):
        st_in = _kw["storage"]
        with st_in._lock, st_in.conn:
            st_in.conn.execute(
                "UPDATE vpn_node_health SET cb_state='closed', consecutive_fails=0, quarantined_until='', protocol_ok=1, last_error='' WHERE node_tag='nl-revive'"
            )
        return {"nodes": [{"tag": "nl-revive", "alive": True}], "alive_count": 1, "best_node": "nl-revive", "best_ping_ms": 50.0}

    with patch.object(engine.orchestrator.vpn, "check_health", side_effect=_revive_health):
        probed = engine.probe_all_vpn_nodes()
    assert len(probed) == 1
    st = Storage(engine.db_path)
    try:
        hm = st.get_vpn_node_health_map()
        assert hm["nl-revive"]["cb_state"] == "closed"
        assert hm["nl-revive"]["consecutive_fails"] == 0
    finally:
        st.close()


def test_v076_monitor_grouping_recent_sort_and_index_no_cache(tmp_path: Path) -> None:
    """GET / sets no-store headers; /monitor/sites returns group_key/group_label/last_seen_at sorted by recent."""
    import time as _time

    from netdoctor.models import Decision, Protocol

    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "no-store" in (r_index.headers.get("cache-control") or "").lower()
    assert "no-cache" in (r_index.headers.get("pragma") or "").lower()

    st = Storage(engine.db_path)
    now = _time.time()
    try:
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("routing_ai_route", "vpn_ai")
        nk = engine._resolve_network_info(st)[0]
        for dom in ("www.youtube.com", "accounts.google.com", "older.example.com", "newest.example.com", "www.reddit.com", "preview.redd.it"):
            st.save_decision(
                Decision(
                    network_key=nk,
                    domain=dom,
                    protocol=Protocol.TLS,
                    layer="vpn",
                    strategy_id="vpn-select",
                    status="active",
                    updated_at="2026-01-01T00:00:00+00:00",
                ),
                preserve_subdomain=True,
            )
        st.upsert_vpn_usage_batch(
            [
                {"host": "older.example.com", "bytes_delta": 5000, "visits_delta": 1, "updated_at": now - 600},
                {"host": "www.youtube.com", "bytes_delta": 2000, "visits_delta": 1, "updated_at": now - 120},
                {"host": "newest.example.com", "bytes_delta": 1000, "visits_delta": 1, "updated_at": now - 10},
            ]
        )
    finally:
        st.close()

    # Record even newer live timestamp in ApiContext
    client.app.state.ctx.record_host_last_seen("accounts.google.com", now + 5.0)

    r_sites = client.get("/api/v1/monitor/sites", params={"sort": "recent", "limit": 100}, headers=headers)
    assert r_sites.status_code == 200
    items = r_sites.json()["items"]
    assert items[0]["domain"] == "accounts.google.com"
    assert items[0]["effective_layer"] == "vpn"
    assert items[0]["strategy_id"] == "vpn-select"
    assert items[0]["last_seen_at"] is not None

    by_dom = {it["domain"]: it for it in items}
    assert by_dom["www.youtube.com"]["group_key"] == "svc:youtube"
    assert by_dom["www.youtube.com"]["group_label"] == "YouTube"
    assert by_dom["www.reddit.com"]["group_key"] == "svc:reddit"
    assert by_dom["www.reddit.com"]["group_label"] == "Reddit"
    assert by_dom["preview.redd.it"]["group_key"] == "svc:reddit"
    assert by_dom["preview.redd.it"]["group_label"] == "Reddit"
    assert by_dom["newest.example.com"]["last_seen_at"] > by_dom["older.example.com"]["last_seen_at"]

    # Traffic sort puts older.example.com (5000 bytes) first
    r_traffic = client.get("/api/v1/monitor/sites", params={"sort": "traffic", "limit": 100}, headers=headers)
    assert r_traffic.status_code == 200
    assert r_traffic.json()["items"][0]["domain"] == "older.example.com"


def test_dpi_strategies_api_get_and_patch(tmp_path: Path) -> None:
    client, engine = _make_client(tmp_path)
    headers = {"X-Netdoctor-Token": TOKEN}

    st = Storage(engine.db_path)
    try:
        engine._seed_default_strategies(st)
    finally:
        st.close()

    r_status = client.get("/api/v1/status", headers=headers)
    assert r_status.status_code == 200
    st_dpi = r_status.json().get("dpi_strategies")
    assert st_dpi is not None
    assert len(st_dpi["available"]) > 0
    chosen = st_dpi["available"][0]["id"]

    r_routing = client.get("/api/v1/routing/config", headers=headers)
    assert r_routing.status_code == 200
    rt_dpi = r_routing.json().get("dpi_strategies")
    assert rt_dpi is not None
    assert set(("video", "discord", "cloudflare", "general")).issubset(rt_dpi["by_family"].keys())

    r_bad = client.patch(
        "/api/v1/dpi/strategies",
        json={"family": "video", "strategy_id": "nonexistent_strategy_xyz"},
        headers=headers,
    )
    assert r_bad.status_code == 400

    with patch.object(engine, "trigger_apply_configs", return_value={}):
        r_patch = client.patch(
            "/api/v1/dpi/strategies",
            json={"family": "video", "strategy_id": chosen},
            headers=headers,
        )
    assert r_patch.status_code == 200
    body = r_patch.json()
    assert body["by_family"]["video"] == chosen

    st2 = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st2)[0]
        prof = st2.get_network_profile(nk) or {}
        assert (prof.get("best_tls_by_family") or {}).get("video") == chosen
        gv = next(
            d for d in st2.get_decisions(nk, active_only=True)
            if d.domain == "googlevideo.com"
        )
        assert gv.strategy_id == chosen
        assert gv.layer == "dpi"
    finally:
        st2.close()





