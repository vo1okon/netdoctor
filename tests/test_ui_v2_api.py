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
    assert cfg["offload_mode"] in ("auto", "video_only", "off")
    assert cfg["ai_route"] in ("vpn_ai", "vpn_main", "smartdns", "direct")
    assert cfg["quic_policy"] in ("reject", "allow")

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "flush_windows_dns_cache", return_value={"ok": True}
    ), patch.object(engine, "set_telegram_mode", return_value={"ok": True}):
        r_patch = client.patch(
            "/api/v1/routing/config",
            json={
                "auto_escalate": "dpi_only",
                "offload_mode": "video_only",
                "ai_route": "smartdns",
                "cdn_games_direct": False,
                "geo_services_mode": "always_vpn",
                "telegram_route": "dpi",
                "quic_policy": "allow",
            },
            headers=headers,
        )
        assert r_patch.status_code == 200
        upd = r_patch.json()
        assert upd["auto_escalate"] == "dpi_only"
        assert upd["offload_mode"] == "video_only"
        assert upd["ai_route"] == "smartdns"
        assert upd["cdn_games_direct"] is False
        assert upd["geo_services_mode"] == "always_vpn"
        assert upd["telegram_route"] == "dpi"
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
                "rule": "dpi_routes_slot",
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
                "rule": "user:domain",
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
        assert len(all_c.json()) == 2
        dpi_c = client.get("/api/v1/monitor/connections", params={"layer": "dpi"}, headers=headers)
        assert dpi_c.status_code == 200
        assert len(dpi_c.json()) == 1
        assert dpi_c.json()[0]["host"] == "youtube.com"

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
    assert len(ov_data["top_providers"]) == 5
    assert "smartdns_providers" in ov_data

    with patch.object(engine, "trigger_apply_configs", return_value={"ok": True}), patch.object(
        engine, "_reload_running_services", return_value={"ok": True}
    ), patch.object(engine, "flush_windows_dns_cache", return_value={"ok": True}), patch.object(
        engine, "roll_base_dns_sync", return_value={"ok": True}
    ):
        p_dns = client.patch("/api/v1/dns/config", json={"dns_id": "quad9", "mode": "manual"}, headers=headers)
        assert p_dns.status_code == 200
        assert p_dns.json()["active_dns_id"] == "quad9"
        assert p_dns.json()["mode"] == "manual"

        p_ad = client.patch("/api/v1/dns/config", json={"adblock": True}, headers=headers)
        assert p_ad.status_code == 200
        assert p_ad.json()["adblock_enabled"] is True

        p_doh = client.patch(
            "/api/v1/dns/config",
            json={"custom_doh_url": "https://dns.example.org/dns-query"},
            headers=headers,
        )
        assert p_doh.status_code == 200
        assert p_doh.json()["custom_doh_url"] == "https://dns.example.org/dns-query"

        bad_doh = client.patch(
            "/api/v1/dns/config",
            json={"custom_doh_url": "http://insecure.example.org/dns-query"},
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
