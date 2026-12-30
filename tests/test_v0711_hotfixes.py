"""Regression tests for v0.7.11 hotfixes:
1. Clean-DB VPN subscription add/overview/refresh & health column reset.
2. Launcher normal-launch window visibility, single-instance wake, and Tako.lnk shortcuts.
3. Diagnostics bug-report open-folder endpoint & Explorer command construction.
4. SoundCloud streaming cluster (`soundcloud.cloud`) & AdaptiveDemotion 403==403 guard.
5. Expired DPI invalidation for `youtube.com` never writes slot=0 (direct).
6. sing-box 1.14+ zero legacy `strategy` WARN in dns.rules, Wintun Element-not-found detection, and single apply on mode switch.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from netdoctor.api.server import create_app
from netdoctor.config_gen import generate_singbox_config, generate_winws2_tcp_config
from netdoctor.core.demotion import AdaptiveDemotionManager
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import (
    BUILTIN_CATALOG_VERSION,
    BUILTIN_SERVICES_PATH,
    get_companion_domains,
    is_dpi_primary_domain,
    load_service_catalog,
)
from netdoctor.diagnostics_bundle import open_path_in_explorer
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, Strategy, VpnNode
from netdoctor.storage import CURRENT_DB_VERSION, Storage
from netdoctor.tray import ensure_gui_shortcuts
from netdoctor.ui_v2 import launcher as ui_launcher


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=str(tmp_path / "clean.db"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        logs_dir=str(tmp_path / "logs"),
        bin_dir=str(Path("bin").resolve()),
    )


# ---------------------------------------------------------------------------
# 1. Clean-DB VPN subscription add/parse/overview/refresh & health reset
# ---------------------------------------------------------------------------


def test_clean_db_vpn_subscription_api_and_health_reset(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        app = create_app(eng)
        ctx = app.state.ctx
        client = TestClient(app)
        headers = {"X-Netdoctor-Token": ctx.api_token}

        uri_payload = "\n".join(
            [
                "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&type=tcp#DE-Node1",
                "vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=tls&type=tcp#NL-Node2",
            ]
        )
        r_add = client.post(
            "/api/v1/vpn/subscriptions",
            json={"url": uri_payload, "name": "CleanSub"},
            headers=headers,
        )
        assert r_add.status_code == 200, r_add.text
        assert r_add.json()["data"]["nodes_added"] == 2

        r_ov = client.get("/api/v1/vpn/overview", headers=headers)
        assert r_ov.status_code == 200, r_ov.text
        ov = r_ov.json()
        assert len(ov["subscriptions"]) == 1
        assert ov["subscriptions"][0]["name"] == "CleanSub"
        assert ov["subscriptions"][0]["nodes_count"] == 2
        tags = {n["tag"] for n in ov["nodes"]}
        assert tags == {"DE-Node1", "NL-Node2"}

        sub_id = ov["subscriptions"][0]["id"]
        r_ref = client.post(f"/api/v1/vpn/subscriptions/{sub_id}/refresh", headers=headers)
        assert r_ref.status_code == 200, r_ref.text
        assert r_ref.json()["data"]["counts"][sub_id] == 2

        # Verify v0.7.10 vpn_node_health columns exist and reset cleanly.
        st = Storage(eng.db_path)
        try:
            assert st.get_schema_version() >= CURRENT_DB_VERSION
            st.upsert_vpn_node_health(
                {
                    "node_tag": "DE-Node1",
                    "https_verified": True,
                    "verified_country": "DE",
                    "http_ttfb_ms": 142,
                    "ru_egress": True,
                    "cb_state": "open",
                    "consecutive_fails": 3,
                }
            )
            st.clear_vpn_node_health_for_tags(["DE-Node1"])
            rec = st.get_vpn_node_health_map()["DE-Node1"]
            assert rec["https_verified"] is False
            assert rec["verified_country"] == ""
            assert rec["http_ttfb_ms"] is None
            assert rec["ru_egress"] is False
            assert rec["cb_state"] == "closed"
        finally:
            st.close()
    finally:
        eng.close_storage()


# ---------------------------------------------------------------------------
# 2. Launcher normal-launch visibility, single-instance wake & shortcuts
# ---------------------------------------------------------------------------


def _run_launch_with_mocks(
    tmp_path: Path,
    *,
    minimized: bool = False,
    autostart: bool = False,
    stored_start_minimized: str = "1",
    mutex_acquired: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any], MagicMock]:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.set_setting("start_minimized", stored_start_minimized)
    finally:
        st.close()
    eng.close_storage()

    captured: dict[str, Any] = {}
    fake_window = MagicMock()
    fake_window.events = MagicMock()
    fake_window.events.closing = MagicMock()
    fake_window.events.shown = MagicMock()
    fake_window.events.loaded = MagicMock()

    fake_webview = MagicMock()

    def _create_window(*args: Any, **kwargs: Any) -> MagicMock:
        captured["create_window_args"] = args
        captured["create_window_kwargs"] = kwargs
        return fake_window

    fake_webview.create_window.side_effect = _create_window
    fake_webview.start.return_value = None

    fake_server = MagicMock()
    fake_server.url = "http://127.0.0.1:59999"
    fake_server.token = "tok"
    fake_server.ctx = MagicMock()

    fake_tray = MagicMock()
    fake_tray.is_running = False
    fake_tray.icon_added = False

    activate_mock = MagicMock(return_value=True)

    with (
        patch.object(ui_launcher, "is_webview2_runtime_installed", return_value=True),
        patch.object(ui_launcher, "acquire_single_instance_mutex", return_value=(mutex_acquired, 123 if mutex_acquired else None)),
        patch.object(ui_launcher, "release_single_instance_mutex"),
        patch.object(ui_launcher, "activate_existing_instance", activate_mock),
        patch.object(ui_launcher, "ApiServerThread", return_value=fake_server),
        patch.object(ui_launcher, "NetdoctorTrayIcon", return_value=fake_tray),
        patch.dict("sys.modules", {"webview": fake_webview}),
    ):
        res = ui_launcher.launch_ui_v2(
            db_path=str(tmp_path / "clean.db"),
            configs_dir=str(tmp_path / "configs"),
            lists_dir=str(tmp_path / "lists"),
            logs_dir=str(tmp_path / "logs"),
            bin_dir=str(tmp_path / "bin"),
            minimized=minimized,
            autostart=autostart,
            allow_legacy_fallback=False,
        )
    return res, captured, activate_mock


def test_launcher_normal_launch_shows_window_even_when_start_minimized_stored(tmp_path: Path) -> None:
    _res, captured, _act = _run_launch_with_mocks(
        tmp_path,
        minimized=False,
        autostart=False,
        stored_start_minimized="1",
    )
    assert captured["create_window_args"][0] == "Tako"
    assert captured["create_window_kwargs"]["hidden"] is False


def test_launcher_minimized_and_autostart_hide_window(tmp_path: Path) -> None:
    _res1, cap1, _ = _run_launch_with_mocks(
        tmp_path / "m",
        minimized=True,
        autostart=False,
        stored_start_minimized="0",
    )
    assert cap1["create_window_kwargs"]["hidden"] is True

    _res2, cap2, _ = _run_launch_with_mocks(
        tmp_path / "a",
        minimized=False,
        autostart=True,
        stored_start_minimized="1",
    )
    assert cap2["create_window_kwargs"]["hidden"] is True


def test_launcher_second_instance_wakes_existing_instead_of_opening_window(tmp_path: Path) -> None:
    res, captured, activate_mock = _run_launch_with_mocks(
        tmp_path,
        minimized=False,
        autostart=False,
        mutex_acquired=False,
    )
    assert res == {"already_running": True, "activated": True}
    assert "create_window_kwargs" not in captured
    activate_mock.assert_called_once()


def test_ensure_gui_shortcuts_targets_ui_v2_launcher(tmp_path: Path) -> None:
    pyw = tmp_path / ".venv" / "Scripts" / "pythonw.exe"
    pyw.parent.mkdir(parents=True)
    pyw.write_bytes(b"")
    ico = tmp_path / "src" / "netdoctor" / "tako.ico"
    ico.parent.mkdir(parents=True)
    ico.write_bytes(b"")

    with patch("netdoctor.tray.create_gui_shortcut", return_value={"ok": True, "path": str(tmp_path / "Tako.lnk")}) as mock_sc:
        res = ensure_gui_shortcuts(tmp_path, include_desktop=False)
    assert res == [{"ok": True, "path": str(tmp_path / "Tako.lnk")}]
    assert mock_sc.call_count == 1
    assert Path(mock_sc.call_args.args[0]).name == "Tako.lnk"
    assert mock_sc.call_args.kwargs["arguments"] == "-m netdoctor.ui_v2.launcher"
    assert mock_sc.call_args.kwargs["icon_path"] == ico.resolve()
    assert mock_sc.call_args.kwargs["run_as_admin"] is True
    assert Path(mock_sc.call_args.args[1]).resolve() == pyw.resolve()


def test_ensure_gui_shortcuts_prunes_only_matching_legacy_shortcut(tmp_path: Path) -> None:
    app_a = tmp_path / "app_a"
    app_b = tmp_path / "app_b"
    pyw = app_a / ".venv" / "Scripts" / "pythonw.exe"
    pyw.parent.mkdir(parents=True)
    pyw.write_bytes(b"")
    ico = app_a / "src" / "netdoctor" / "tako.ico"
    ico.parent.mkdir(parents=True)
    ico.write_bytes(b"")
    app_b.mkdir(parents=True)

    legacy_a = app_a / "Netdoctor.lnk"
    legacy_a.write_bytes(b"old-a")
    with (
        patch("netdoctor.tray.create_gui_shortcut", return_value={"ok": True, "path": str(app_a / "Tako.lnk")}),
        patch("netdoctor.tray._shortcut_points_to_dir", return_value=True),
    ):
        ensure_gui_shortcuts(app_a, include_desktop=False)
    assert not legacy_a.exists()

    legacy_a.write_bytes(b"old-other")
    with (
        patch("netdoctor.tray.create_gui_shortcut", return_value={"ok": True, "path": str(app_a / "Tako.lnk")}),
        patch("netdoctor.tray._shortcut_points_to_dir", return_value=False),
    ):
        ensure_gui_shortcuts(app_a, include_desktop=False)
    assert legacy_a.exists()


def test_tako_tray_state_icons_and_state_mapping() -> None:
    import struct
    import sys

    from netdoctor.tray import (
        DEFAULT_TRAY_TOOLTIP,
        TRAY_ICON_FILES,
        TRAY_LIGHT_ICON_FILES,
        _resolve_tray_state_ico,
        is_windows_taskbar_light,
    )
    from netdoctor.ui_v2.launcher import _tray_state_from_snapshot

    assert "Tako" in DEFAULT_TRAY_TOOLTIP
    assert _tray_state_from_snapshot({"running": False})[0] == "stopped"
    assert _tray_state_from_snapshot({"running": True, "stack_mode": "dpi_only"})[0] == "dpi_only"
    assert _tray_state_from_snapshot({"running": True, "stack_mode": "hybrid"})[0] == "active"

    # 1. Theme detection via registry
    if sys.platform == "win32":
        import winreg

        class _FakeKey:
            def __enter__(self) -> _FakeKey:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

        with (
            patch.object(winreg, "OpenKey", return_value=_FakeKey()),
            patch.object(winreg, "QueryValueEx", return_value=(1, 4)),
        ):
            assert is_windows_taskbar_light() is True
        with (
            patch.object(winreg, "OpenKey", return_value=_FakeKey()),
            patch.object(winreg, "QueryValueEx", return_value=(0, 4)),
        ):
            assert is_windows_taskbar_light() is False
        with patch.object(winreg, "OpenKey", side_effect=FileNotFoundError("missing")):
            assert is_windows_taskbar_light() is False

    # 2. Helper selects dark vs light tray icons and validates 5 transparent layers
    def _read_ico_layers(path: Path) -> list[tuple[int, bytes]]:
        raw = path.read_bytes()
        reserved, img_type, count = struct.unpack_from("<HHH", raw, 0)
        assert (reserved, img_type) == (0, 1)
        out: list[tuple[int, bytes]] = []
        for i in range(count):
            w, _h, _cc, _res, _planes, _bpp, sz, off = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
            out.append((w or 256, raw[off : off + sz]))
        return out

    def _bmp_corner_alpha(payload: bytes, size: int) -> int:
        # 40-byte BITMAPINFOHEADER + bottom-up BGRA; top-left pixel is row (size - 1), col 0
        offset = 40 + (size - 1) * size * 4 + 3
        return payload[offset]

    def _bmp_has_rgb(payload: bytes, size: int, rgb: tuple[int, int, int]) -> bool:
        r_t, g_t, b_t = rgb
        xor_data = payload[40 : 40 + size * size * 4]
        for idx in range(0, len(xor_data), 4):
            b, g, r, a = xor_data[idx], xor_data[idx + 1], xor_data[idx + 2], xor_data[idx + 3]
            if a == 255 and (r, g, b) == (r_t, g_t, b_t):
                return True
        return False

    for st in ("active", "dpi_only", "stopped"):
        assert st in TRAY_ICON_FILES
        assert st in TRAY_LIGHT_ICON_FILES
        dark_ico = _resolve_tray_state_ico(st, light_theme=False)
        light_ico = _resolve_tray_state_ico(st, light_theme=True)
        assert dark_ico is not None and dark_ico.is_file() and not dark_ico.name.startswith("tray_light_")
        assert light_ico is not None and light_ico.is_file() and light_ico.name.startswith("tray_light_")
        for ico in (dark_ico, light_ico):
            layers = _read_ico_layers(ico)
            assert [s for s, _ in layers] == [16, 20, 24, 32, 48]
            for s, payload in layers:
                assert _bmp_corner_alpha(payload, s) == 0
                if sys.platform == "win32":
                    import ctypes

                    u32 = ctypes.windll.user32
                    u32.LoadImageW.argtypes = [
                        ctypes.c_void_p,
                        ctypes.c_wchar_p,
                        ctypes.c_uint,
                        ctypes.c_int,
                        ctypes.c_int,
                        ctypes.c_uint,
                    ]
                    u32.LoadImageW.restype = ctypes.c_void_p
                    u32.DestroyIcon.argtypes = [ctypes.c_void_p]
                    h = u32.LoadImageW(None, str(ico.resolve()), 1, s, s, 0x0010)
                    assert h
                    u32.DestroyIcon(h)

    # 3. tako.ico: 8 transparent floating mint-emerald octopus layers (no dark squircle)
    tako_path = Path(__file__).resolve().parent.parent / "src" / "netdoctor" / "tako.ico"
    tako_layers = _read_ico_layers(tako_path)
    assert [s for s, _ in tako_layers] == [16, 20, 24, 32, 48, 64, 128, 256]

    def _bmp_all_corners_alpha(payload: bytes, size: int) -> list[int]:
        coords = ((0, 0), (size - 1, 0), (0, size - 1), (size - 1, size - 1))
        return [payload[40 + (size - 1 - y) * size * 4 + x * 4 + 3] for x, y in coords]

    def _bmp_has_mint_pixel(payload: bytes, size: int) -> bool:
        xor_data = payload[40 : 40 + size * size * 4]
        for idx in range(0, len(xor_data), 4):
            b, g, r, a = xor_data[idx], xor_data[idx + 1], xor_data[idx + 2], xor_data[idx + 3]
            if a >= 200 and g >= 150 and g > r and b >= 80:
                return True
        return False

    for s, payload in tako_layers:
        assert _bmp_all_corners_alpha(payload, s) == [0, 0, 0, 0], f"tako.ico {s}px corners must be transparent"
        assert _bmp_has_mint_pixel(payload, s), f"tako.ico {s}px missing mint-emerald octopus pixels"
        if sys.platform == "win32":
            import ctypes

            u32 = ctypes.windll.user32
            u32.LoadImageW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_wchar_p,
                ctypes.c_uint,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
            ]
            u32.LoadImageW.restype = ctypes.c_void_p
            u32.DestroyIcon.argtypes = [ctypes.c_void_p]
            h = u32.LoadImageW(None, str(tako_path.resolve()), 1, s, s, 0x0010)
            assert h
            u32.DestroyIcon(h)


def test_apply_win32_window_chrome_uses_system_metrics_and_dwm_fallback() -> None:
    import ctypes
    import sys
    from types import SimpleNamespace

    if sys.platform != "win32":
        pytest.skip("Win32-only window chrome check")

    metrics_map = {49: 20, 50: 20, 11: 40, 12: 40}
    load_calls: list[tuple[int, int]] = []
    dwm_calls: list[int] = []
    seticon_calls: list[tuple[int, int, int]] = []
    destroy_calls: list[int] = []

    fake_user32 = MagicMock()
    fake_user32.GetSystemMetrics.side_effect = lambda idx: metrics_map.get(idx, 0)

    def _fake_load(_inst: Any, _path: Any, _img_type: Any, cx: int, cy: int, _flags: Any) -> int:
        load_calls.append((cx, cy))
        return 1000 + len(load_calls)

    fake_user32.LoadImageW.side_effect = _fake_load
    fake_user32.GetWindow.return_value = 0
    fake_user32.DestroyIcon.side_effect = lambda h: destroy_calls.append(int(h))

    fake_dwmapi = MagicMock()
    fake_dwmapi.DwmSetWindowAttribute.side_effect = lambda _hwnd, attr, _val, _sz: (
        dwm_calls.append(int(attr)) or (1 if attr == 20 else 0)
    )

    def _fake_send(_u32: Any, hwnd: int, msg: int, wparam: int, lparam: int, timeout_ms: int = 500) -> bool:
        if msg == ui_launcher._WM_SETICON:
            seticon_calls.append((hwnd, wparam, lparam))
        return True

    fake_holders: list[int] = [777]
    fake_window = SimpleNamespace(native=None)
    with (
        patch.object(ui_launcher, "_resolve_win32_hwnd", return_value=0xBEEF),
        patch.object(ui_launcher, "_send_message_timeout", side_effect=_fake_send),
        patch.object(ctypes.windll, "user32", fake_user32),
        patch.object(ctypes.windll, "dwmapi", fake_dwmapi),
    ):
        ok = ui_launcher._apply_win32_window_chrome(fake_window, "Tako", fake_holders)

    assert ok is True
    assert load_calls == [(20, 20), (40, 40)]
    assert (0xBEEF, ui_launcher._ICON_SMALL, 1001) in seticon_calls
    assert (0xBEEF, ui_launcher._ICON_BIG, 1002) in seticon_calls
    assert dwm_calls == [20, 19]
    assert destroy_calls == [777]
    assert fake_holders == [1001, 1002]


# ---------------------------------------------------------------------------
# 3. Diagnostics bug-report open-folder endpoint & Explorer command
# ---------------------------------------------------------------------------


def test_open_path_in_explorer_and_endpoint(tmp_path: Path) -> None:
    rep_dir = tmp_path / "reports"
    rep_dir.mkdir(parents=True)
    zip_file = rep_dir / "tako_report_20261227_010000.zip"
    zip_file.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    with (
        patch("netdoctor.diagnostics_bundle.sys.platform", "win32"),
        patch("netdoctor.diagnostics_bundle.subprocess.Popen") as mock_popen,
    ):
        res_file = open_path_in_explorer(zip_file)
        assert res_file["ok"] is True
        expected_file_cmd = ["explorer.exe", f"/select,{os.path.normpath(str(zip_file.resolve()))}"]
        assert mock_popen.call_args_list[0].args[0] == expected_file_cmd
        assert "startupinfo" not in mock_popen.call_args_list[0].kwargs
        assert "creationflags" not in mock_popen.call_args_list[0].kwargs

        res_dir = open_path_in_explorer(rep_dir)
        assert res_dir["ok"] is True
        expected_dir_cmd = ["explorer.exe", os.path.normpath(str(rep_dir.resolve()))]
        assert mock_popen.call_args_list[1].args[0] == expected_dir_cmd

    eng = _make_engine(tmp_path)
    try:
        app = create_app(eng)
        ctx = app.state.ctx
        client = TestClient(app)
        headers = {"X-Netdoctor-Token": ctx.api_token}

        with patch("netdoctor.api.routes_core.open_path_in_explorer", return_value={"ok": True, "command": ["explorer.exe"]}) as mock_open:
            r_ok = client.post("/api/v1/diagnostics/open-folder", json={"path": str(zip_file)}, headers=headers)
            assert r_ok.status_code == 200, r_ok.text
            assert r_ok.json()["ok"] is True
            mock_open.assert_called_once()

        outside_path = str(tmp_path.parent / "not_netdoctor_secret.txt")
        r_bad = client.post("/api/v1/diagnostics/open-folder", json={"path": outside_path}, headers=headers)
        assert r_bad.status_code == 400
    finally:
        eng.close_storage()


# ---------------------------------------------------------------------------
# 4. SoundCloud cluster & AdaptiveDemotion 403==403 guard
# ---------------------------------------------------------------------------


def test_soundcloud_cloud_in_catalog_and_demotion_blocks_403_match(tmp_path: Path) -> None:
    cfg_path = Path("configs/services.yaml")
    assert cfg_path.read_text(encoding="utf-8") == BUILTIN_SERVICES_PATH.read_text(encoding="utf-8")
    cat = load_service_catalog(cfg_path)
    assert cat["catalog_version"] == BUILTIN_CATALOG_VERSION
    assert BUILTIN_CATALOG_VERSION >= 7

    comps = set(get_companion_domains("soundcloud.com", cfg_path))
    assert "sndcdn.com" in comps
    assert "soundcloud.cloud" in comps
    assert is_dpi_primary_domain("playback.media-streaming.soundcloud.cloud", cfg_path)
    discord_comps = set(get_companion_domains("discord.com", cfg_path))
    for d_dom in (
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "discord.media",
        "gateway.discord.gg",
        "cdn.discordapp.com",
        "media.discordapp.net",
        "images-ext-1.discordapp.net",
        "images-ext-2.discordapp.net",
        "discord-attachments-uploads-prd.storage.googleapis.com",
    ):
        assert d_dom in discord_comps, f"{d_dom} missing from discord companions"

    st = Storage(tmp_path / "demotion.db")
    try:
        mgr = AdaptiveDemotionManager(db_path=str(tmp_path / "demotion.db"))
        for host in (
            "playback.media-streaming.soundcloud.cloud",
            "media-streaming.example.org",
            "instagram.com",
        ):
            st.upsert_vpn_usage_batch(
                [
                    {
                        "host": host,
                        "root_domain": host,
                        "bytes_delta": 10 * 1024 * 1024,
                        "visits_delta": 5,
                        "last_visit_at": time.time(),
                        "updated_at": time.time(),
                    }
                ]
            )
            res = mgr.probe_and_demote_host(
                host,
                storage=st,
                network_key="AS1:home:aa",
                direct_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 120.0},
                vpn_probe_fn=lambda _h: {"ok": False, "status_code": 403, "latency_ms": 150.0},
                now=time.time(),
            )
            assert res["action"] != "demoted_direct", f"{host} must NOT be demoted via 403==403"
            assert res["action"] in ("vpn_verified", "skipped")
    finally:
        st.close()


# ---------------------------------------------------------------------------
# 5. Expired DPI invalidation for youtube.com never writes slot=0
# ---------------------------------------------------------------------------


def test_expired_dpi_invalidation_keeps_youtube_on_dpi_slot(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        eng._seed_default_strategies(st)
        net_key = eng._resolve_network_info(st)[0]
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")

        strategies = {s.id: s for s in st.get_strategies()}
        tls_strat_id = next(
            sid
            for sid, s in strategies.items()
            if s.protocol == Protocol.TLS and sid not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
        )
        net_key = "AS1:home:00:11:22:33:44:55"
        st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="00:11:22:33:44:55"))
        st.save_network_profile(net_key, base_dns_id="quad9", best_tls_strategy=tls_strat_id)
        expired_dec = Decision(
            network_key=net_key,
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id=tls_strat_id,
            consecutive_fails=2,
            status="active",
            pinned=False,
            updated_at=old_ts,
            ttl_sec=60,
        )
        st.save_decision(expired_dec)

        async def _always_fail(dom: str, **_kw: Any) -> dict[str, Any]:
            return {"ok": False, "domain": dom, "status_code": None, "latency_ms": None, "error": "timeout"}

        with patch.object(eng, "_resolve_network_info", return_value=(net_key, 1, "home", "TestISP")):
            eng.run_connectivity_tests(
                include_key_services=True,
                include_picked_domains=False,
                probe_fn=_always_fail,
            )

        tsv_path = Path(eng.configs_dir) / "dpi_routes.tsv"
        assert tsv_path.is_file()
        routes = {}
        for line in tsv_path.read_text(encoding="ascii").splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                routes[parts[0]] = int(parts[1])
        assert routes.get("youtube.com", 0) > 0, f"youtube.com must NOT be reset to slot 0, got {routes.get('youtube.com')}"

        # Also verify generate_winws2_tcp_config preserves a DPI slot > 0 for stale failed youtube.com decision.
        out_cfg = tmp_path / "gen_cfg"
        out_lists = tmp_path / "gen_lists"
        generate_winws2_tcp_config(
            decisions=[expired_dec],
            strategies=strategies,
            lists_dir=out_lists,
            configs_dir=out_cfg,
            bin_dir=Path("bin").resolve(),
            isp_best_tls=tls_strat_id,
        )
        gen_routes = {}
        for line in (out_cfg / "dpi_routes.tsv").read_text(encoding="ascii").splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                gen_routes[parts[0]] = int(parts[1])
        assert gen_routes.get("youtube.com", 0) > 0
    finally:
        eng.close_storage()


def test_dpi_only_seeds_soundcloud_and_harmonizes_discord_cluster(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        eng._seed_default_strategies(st)
        st.set_setting("stack_mode", "dpi_only")
        eng.trigger_apply_configs()

        tsv_path = Path(eng.configs_dir) / "dpi_routes.tsv"
        assert tsv_path.is_file()
        routes = {}
        for line in tsv_path.read_text(encoding="ascii").splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                routes[parts[0]] = int(parts[1])
        for sc_dom in ("soundcloud.com", "sndcdn.com", "soundcloud.cloud"):
            assert routes.get(sc_dom, 0) > 0, f"{sc_dom} must have DPI slot > 0 in dpi_only"

        strategies = {s.id: s for s in st.get_strategies()}
        tls_ids = [
            sid
            for sid, s in strategies.items()
            if s.protocol == Protocol.TLS and sid not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
        ]
        s_primary, s_stale = tls_ids[0], tls_ids[1]
        out_cfg = tmp_path / "harm_cfg"
        out_lists = tmp_path / "harm_lists"
        _, palette_idx, harm_routes = generate_winws2_tcp_config(
            decisions=[
                Decision(network_key="AS1:home:aa", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_primary),
                Decision(network_key="AS1:home:aa", domain="discordapp.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_stale),
                Decision(network_key="AS1:home:aa", domain="gateway.discord.gg", protocol=Protocol.TLS, layer="dpi", strategy_id=s_stale),
                Decision(network_key="AS1:home:aa", domain="images-ext-1.discordapp.net", protocol=Protocol.TLS, layer="dpi", strategy_id=s_stale),
            ],
            strategies=strategies,
            lists_dir=out_lists,
            configs_dir=out_cfg,
            bin_dir=Path("bin").resolve(),
            isp_best_tls=s_primary,
        )
        want_slot = palette_idx[s_primary]
        for d_dom in ("discord.com", "discordapp.com", "gateway.discord.gg", "images-ext-1.discordapp.net"):
            assert harm_routes.get(d_dom) == want_slot, f"{d_dom} expected slot {want_slot}, got {harm_routes.get(d_dom)}"
    finally:
        eng.close_storage()


# ---------------------------------------------------------------------------
# 6. sing-box 1.14+ zero legacy `strategy` WARN, Wintun race & single apply
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("routing_mode", ["vpn_first", "no_vpn"])
def test_singbox_config_has_no_legacy_dns_rule_strategy_warn(tmp_path: Path, routing_mode: str) -> None:
    vpn_nodes = (
        [
            VpnNode(
                tag="DE-Test",
                protocol="vless",
                server="1.2.3.4",
                server_port=443,
                raw_outbound={
                    "type": "vless",
                    "tag": "DE-Test",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {"enabled": True, "server_name": "example.com"},
                },
            )
        ]
        if routing_mode == "vpn_first"
        else []
    )
    decs = [
        Decision(
            network_key="AS1:home:aa",
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_multisplit_sni",
            status="active",
        )
    ]
    cfg = generate_singbox_config(
        decisions=decs,
        vpn_nodes=vpn_nodes,
        routing_mode=routing_mode,
        enable_tun=False,
        enable_ipv6_tun=False,
        ruleset_dir=None,
    )
    for idx, rule in enumerate(cfg.get("dns", {}).get("rules", [])):
        assert "strategy" not in rule, f"dns.rules[{idx}] must not contain deprecated 'strategy': {rule}"

    cfg_file = tmp_path / f"sing-box-{routing_mode}.json"
    cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        chk = subprocess.run([str(sb_exe), "check", "-c", str(cfg_file)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"sing-box check failed: {chk.stderr}"
        assert "legacy" not in chk.stderr.lower()
        assert "deprecated" not in chk.stderr.lower()

        # Short live run smoke check (no TUN) to capture runtime deprecation warnings.
        run_cfg = json.loads(json.dumps(cfg))
        for ib in run_cfg.get("inbounds", []):
            if ib.get("listen_port"):
                ib["listen_port"] = 0
        run_cfg.get("experimental", {}).get("clash_api", {})["external_controller"] = "127.0.0.1:0"
        run_cfg.get("experimental", {}).pop("cache_file", None)
        run_file = tmp_path / f"sing-box-run-{routing_mode}.json"
        run_file.write_text(json.dumps(run_cfg), encoding="utf-8")
        proc = subprocess.Popen(
            [str(sb_exe), "run", "-c", str(run_file)],
            cwd=str(tmp_path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.5)
        proc.terminate()
        _out, err = proc.communicate(timeout=3)
        assert "legacy" not in (err or "").lower(), f"sing-box warned: {err}"
        assert "deprecated" not in (err or "").lower(), f"sing-box warned: {err}"


def test_wintun_element_not_found_and_single_apply_on_mode_switch(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        log_dir = Path(eng.logs_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "sing-box.log").write_text(
            "FATAL[0001] start inbound/tun[tun-in]: configure tun interface: set ipv4 address: Element not found.\n",
            encoding="utf-8",
        )
        with patch.object(eng, "_tun_interface_exists", return_value=False):
            assert eng._is_wintun_exists_error() is True

        fake_applied = {"singbox_config": str(tmp_path / "configs" / "sing-box.json")}
        with (
            patch.object(eng, "trigger_apply_configs", return_value=fake_applied) as mock_apply,
            patch.object(eng, "_collect_processes_state", return_value={"winws2-tcp": {"running": True}, "sing-box": {"running": True}}),
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch.object(eng, "reload_winws2", return_value={"ok": True}) as mock_rw,
            patch.object(eng, "reload_singbox", return_value={"ok": True}) as mock_rs,
            patch.object(eng, "flush_windows_dns_cache", return_value={"ok": True}),
        ):
            eng.set_stack_mode("dpi_only")
            assert mock_apply.call_count == 1
            assert mock_rw.call_args.kwargs.get("applied") == fake_applied
            assert mock_rs.call_args.kwargs.get("pre_applied") == fake_applied
    finally:
        eng.close_storage()


def test_youtube_ggc_discovery_failed_never_downgrades_to_direct(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        eng._seed_default_strategies(st)
        st.set_setting("stack_mode", "dpi_only")
        net_key = "AS1:home:001122334455"
        strategies = {s.id: s for s in st.get_strategies()}
        tls_strat_id = next(
            sid
            for sid, s in strategies.items()
            if s.protocol == Protocol.TLS and sid not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
        )
        st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="00:11:22:33:44:55"))
        st.save_network_profile(net_key, base_dns_id="quad9", best_tls_strategy=tls_strat_id)
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="youtube.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=tls_strat_id,
                consecutive_fails=0,
                status="active",
                pinned=False,
                source="calibration",
            )
        )
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="example.org",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=tls_strat_id,
                consecutive_fails=0,
                status="active",
                pinned=False,
                source="calibration",
            )
        )

        staged_calls: list[list[str]] = []
        orig_stage = eng.stage_dpi_routes_temporary

        def _spy_stage(domains: Any, strategy_id: str, **kw: Any) -> dict[str, Any]:
            staged_calls.append(list(domains))
            return orig_stage(domains, strategy_id, **kw)

        async def _probe_stub(dom: str, **_kw: Any) -> dict[str, Any]:
            if dom == "youtube.com":
                if _kw.get("proxy_url") is None and _kw.get("url") == "https://www.youtube.com/generate_204":
                    return {"ok": True, "domain": dom, "status_code": 204, "latency_ms": 20.0}
                return {"ok": False, "domain": dom, "stage": "ggc_discovery_failed", "error": "GGC shard discovery failed"}
            return {"ok": False, "domain": dom, "status_code": None, "latency_ms": None, "error": "timeout"}

        with (
            patch.object(eng, "_resolve_network_info", return_value=(net_key, 1, "home", "TestISP")),
            patch.object(eng, "stage_dpi_routes_temporary", side_effect=_spy_stage),
            patch(
                "netdoctor.core.engine.resolve_connectivity_probe_url",
                side_effect=lambda d: (f"https://www.{d}/generate_204", f"www.{d}"),
            ),
        ):
            res = eng.run_connectivity_tests(
                domains=["youtube.com", "example.org"],
                include_key_services=False,
                include_picked_domains=False,
                probe_fn=_probe_stub,
            )

        yt_item = next(x for x in res["results"] if x["domain"] == "youtube.com")
        assert yt_item.get("recovered_to_direct") is not True
        assert yt_item["layer"] == "dpi"
        yt_dec = next(
            d
            for d in st.get_decisions(net_key, active_only=True)
            if d.domain == "youtube.com" and d.protocol == Protocol.TLS
        )
        assert yt_dec.layer == "dpi"
        assert all("youtube.com" not in call for call in staged_calls)
        assert any("example.org" in call and "www.example.org" in call for call in staged_calls)

        # Verify ggc_discovery_failed directly on youtube.com even when probe_fn returns failure.
        staged_calls.clear()

        async def _probe_ggc_fail(dom: str, **_kw: Any) -> dict[str, Any]:
            if dom == "youtube.com" and _kw.get("proxy_url") is not None:
                return {"ok": False, "domain": dom, "stage": "ggc_discovery_failed", "error": "GGC shard discovery failed"}
            return {"ok": True, "domain": dom, "status_code": 204, "latency_ms": 20.0}

        with (
            patch.object(eng, "_resolve_network_info", return_value=(net_key, 1, "home", "TestISP")),
            patch.object(eng, "stage_dpi_routes_temporary", side_effect=_spy_stage),
        ):
            res2 = eng.run_connectivity_tests(
                domains=["youtube.com"],
                include_key_services=False,
                include_picked_domains=False,
                probe_fn=_probe_ggc_fail,
            )
        yt_item2 = next(x for x in res2["results"] if x["domain"] == "youtube.com")
        assert yt_item2.get("recovered_to_direct") is not True
        assert yt_item2["layer"] == "dpi"
        yt_dec2 = next(
            d
            for d in st.get_decisions(net_key, active_only=True)
            if d.domain == "youtube.com" and d.protocol == Protocol.TLS
        )
        assert yt_dec2.layer == "dpi"
        assert all("youtube.com" not in call for call in staged_calls)
    finally:
        eng.close_storage()


def test_youtube_cluster_unifies_to_single_dpi_slot_and_excludes_direct_from_rs_direct(tmp_path: Path) -> None:
    from netdoctor.config_gen import build_singbox_rulesets_payload

    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        eng._seed_default_strategies(st)
        strategies = {s.id: s for s in st.get_strategies()}
        tls_ids = [
            sid
            for sid, s in strategies.items()
            if s.protocol == Protocol.TLS and sid not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
        ]
        s_main, s_alt1, s_alt2 = tls_ids[0], tls_ids[1], tls_ids[2]
        nk = "AS1:home:aa"

        decisions = [
            Decision(network_key=nk, domain="youtube.com", protocol=Protocol.TLS, layer="direct", strategy_id=None, status="active", pinned=False, source="runtime"),
            Decision(network_key=nk, domain="googlevideo.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_main, status="active", pinned=False, source="calibration"),
            Decision(network_key=nk, domain="www.youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_alt1, status="offloaded", pinned=False, source="offload"),
            Decision(network_key=nk, domain="i.ytimg.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_alt2, status="offloaded", pinned=False, source="offload"),
            Decision(network_key=nk, domain="rr2---sn-5go7yner.googlevideo.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_alt1, status="offloaded", pinned=False, source="offload"),
            Decision(network_key=nk, domain="ytimg.com", protocol=Protocol.TLS, layer="dpi", strategy_id=s_alt2, status="active", pinned=False, source="runtime"),
        ]

        out_cfg = tmp_path / "yt_cfg"
        out_lists = tmp_path / "yt_lists"
        _, palette_idx, routes = generate_winws2_tcp_config(
            decisions=decisions,
            strategies=strategies,
            lists_dir=out_lists,
            configs_dir=out_cfg,
            bin_dir=Path("bin").resolve(),
            isp_best_tls=s_main,
        )
        expected_slot = palette_idx[s_main]
        assert expected_slot > 0
        for dom in (
            "youtube.com",
            "www.youtube.com",
            "googlevideo.com",
            "ytimg.com",
            "i.ytimg.com",
            "ggpht.com",
            "youtu.be",
            "rr2---sn-5go7yner.googlevideo.com",
        ):
            assert routes.get(dom) == expected_slot, f"{dom} expected unified slot {expected_slot}, got {routes.get(dom)}"

        payload = build_singbox_rulesets_payload(
            decisions=[decisions[0]],
            has_usable_vpn=False,
            routing_mode="dpi_only",
        )
        rs_direct_suffixes = {
            str(d).strip().lower()
            for r in payload.get("rs-direct", [])
            for d in (r.get("domain_suffix") or ())
        }
        assert "youtube.com" not in rs_direct_suffixes
    finally:
        eng.close_storage()
