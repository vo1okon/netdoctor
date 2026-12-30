"""Regression tests for pre-v0.7.12 UX fixes."""

from __future__ import annotations

import sys
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from netdoctor.api.routes_expert import build_block_picture
from netdoctor.api.server import create_app
from netdoctor.core.engine import NetdoctorEngine, _build_gui_cli_args
from netdoctor.storage import Storage
from netdoctor.ui_v2 import launcher


class _FakeEvents:
    def __init__(self) -> None:
        self.closing = _FakeEvent()
        self.shown = _FakeEvent()
        self.loaded = _FakeEvent()


class _FakeEvent:
    def __iadd__(self, _fn):
        return self


class _FakeWindow:
    def __init__(self) -> None:
        self.events = _FakeEvents()
        self.native = None

    def hide(self) -> None:
        pass


def _run_launch_ui_v2(
    tmp_path: Path,
    *,
    auto_start_setting: str,
    autostart: bool,
    auto_start_stack: bool = False,
) -> MagicMock:
    db_path = tmp_path / "netdoctor.db"
    st = Storage(db_path)
    try:
        st.set_setting("auto_start_protection", auto_start_setting)
    finally:
        st.close()

    fake_engine = MagicMock()
    fake_engine.db_path = db_path
    fake_engine.logs_dir = tmp_path / "logs"
    fake_engine.configs_dir = tmp_path / "configs"
    fake_engine.get_status_snapshot.return_value = {"running": False, "stack_mode": "hybrid"}

    started_event = threading.Event()

    def _fake_start(*_args, **_kwargs):
        started_event.set()
        return {"ok": True}

    fake_engine.start_autopilot.side_effect = _fake_start

    fake_server = MagicMock()
    fake_server.url = "http://127.0.0.1:12345"
    fake_server.token = "tok"
    fake_server.ctx = MagicMock()

    fake_tray = MagicMock()
    fake_tray.is_running = False
    fake_tray.icon_added = False

    fake_webview = types.ModuleType("webview")
    fake_webview.create_window = lambda *_a, **_kw: _FakeWindow()  # type: ignore[attr-defined]
    fake_webview.start = lambda **_kw: started_event.wait(0.35)  # type: ignore[attr-defined]

    with (
        patch.object(launcher, "NetdoctorEngine", return_value=fake_engine),
        patch.object(launcher, "ApiServerThread", return_value=fake_server),
        patch.object(launcher, "NetdoctorTrayIcon", return_value=fake_tray),
        patch.object(launcher, "is_webview2_runtime_installed", return_value=True),
        patch.object(launcher, "acquire_single_instance_mutex", return_value=(True, object())),
        patch.object(launcher, "release_single_instance_mutex"),
        patch.dict(sys.modules, {"webview": fake_webview}),
    ):
        launcher.launch_ui_v2(
            db_path=str(db_path),
            logs_dir=str(tmp_path / "logs"),
            configs_dir=str(tmp_path / "configs"),
            lists_dir=str(tmp_path / "lists"),
            bin_dir=str(tmp_path / "bin"),
            autostart=autostart,
            auto_start_stack=auto_start_stack,
            allow_legacy_fallback=False,
        )
    return fake_engine


def test_launch_ui_v2_auto_start_protection_on_manual_launch(tmp_path: Path) -> None:
    eng_on = _run_launch_ui_v2(tmp_path / "on", auto_start_setting="1", autostart=False)
    eng_on.start_autopilot.assert_called_once_with(force=True)

    eng_off = _run_launch_ui_v2(tmp_path / "off", auto_start_setting="0", autostart=False, auto_start_stack=False)
    eng_off.start_autopilot.assert_not_called()


def test_launcher_main_forwards_autostart_to_elevate_gui(tmp_path: Path) -> None:
    cli_args = _build_gui_cli_args(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        autostart=True,
    )
    assert "--autostart" in cli_args

    cli_args_off = _build_gui_cli_args(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        autostart=False,
    )
    assert "--autostart" not in cli_args_off

    with (
        patch.object(sys, "platform", "win32"),
        patch("netdoctor.selector._is_admin", return_value=False),
        patch("netdoctor.ui_v2.launcher.is_single_instance_running", return_value=False),
        patch("netdoctor.core.engine.elevate_gui", return_value={"ok": True}) as m_elevate,
    ):
        rc = launcher.main(["--autostart", "--db", str(tmp_path / "netdoctor.db")])
    assert rc == 0
    m_elevate.assert_called_once()
    assert m_elevate.call_args.kwargs["autostart"] is True


def test_apps_api_skips_sync_icon_extraction_and_reuses_cache(tmp_path: Path) -> None:
    fake_exe = tmp_path / "myapp.exe"
    fake_exe.write_bytes(b"MZ")

    engine = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        logs_dir=tmp_path / "logs",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(engine.db_path)
    try:
        st.upsert_app(
            exe_path=str(fake_exe),
            install_root=str(tmp_path),
            publisher="Example",
            route_mode="auto",
        )
    finally:
        st.close()

    token = "test-tok"
    app = create_app(engine, api_token=token, dist_dir=tmp_path / "dist")
    client = TestClient(app)
    headers = {"X-Netdoctor-Token": token}

    with patch("netdoctor.api.routes_apps.extract_exe_icon_png", return_value=b"\x89PNG\r\n\x1a\n") as m_extract:
        resp = client.get("/api/v1/apps", headers=headers)
        assert resp.status_code == 200
        assert m_extract.call_count == 0
        items = resp.json()
        assert any(it["app_key"] == "myapp.exe" for it in items)

        with patch.object(engine, "get_app_groups_snapshot", wraps=engine.get_app_groups_snapshot) as m_snap:
            icon_resp = client.get("/api/v1/apps/icon", params={"app_key": "myapp.exe"}, headers=headers)
            assert icon_resp.status_code == 200
            assert m_snap.call_count == 0
            assert m_extract.call_count == 1

    # Engine TTL cache returns cached list and invalidates on set_app_route_mode
    with patch.object(engine.app_graph, "list_app_groups", wraps=engine.app_graph.list_app_groups) as m_list:
        first = engine.get_app_groups_snapshot(force=True)
        second = engine.get_app_groups_snapshot()
        assert len(first) == len(second)
        assert m_list.call_count == 1

        with (
            patch.object(engine, "trigger_apply_configs", return_value=True),
            patch.object(engine, "sync_rulesets_live", return_value={}),
            patch.object(engine, "flush_windows_dns_cache"),
            patch.object(engine.clash_api, "close_connections_for_targets_sync"),
        ):
            engine.set_app_route_mode(str(fake_exe), "vpn")
        engine.get_app_groups_snapshot()
        assert m_list.call_count == 2


def test_build_block_picture_classifies_unavailable_in_region_as_geo_403() -> None:
    diag, label, _pic = build_block_picture(
        stage="http",
        error="Unavailable in your region",
        verdicts=[],
        has_problem=True,
    )
    assert diag == "geo_403"
    assert "403" in label or "Геоблок" in label
