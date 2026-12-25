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
    rows = stats.json()
    assert len(rows) == 1
    assert rows[0]["strategy_id"] == "fake_sni_v1"
    assert rows[0]["win_rate"] == pytest.approx(80.0, rel=1e-2)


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
