"""Regression tests for v0.7.14 hotfixes: Xray 26 TLS, Seelen UI tray/WebView2, winws2 debug hash, and scoped Game Filter."""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from netdoctor import tray as tray_mod
from netdoctor.config_gen import (
    generate_singbox_config,
    generate_winws2_udp_config,
    generate_xray_bridge_config,
    needs_xray_bridge,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import VpnNode
from netdoctor.ui_v2 import launcher as launcher_mod
from netdoctor.vpn import parse_single_uri, parse_subscription_payload

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
LISTS_DIR = REPO_ROOT / "lists"
FAKE_PCS = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=BIN_DIR,
    )


def test_xray26_no_allow_insecure_and_pcs_vcn_parsing_plus_native_singbox(tmp_path: Path) -> None:
    n_xhttp = parse_single_uri(
        f"vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443"
        f"?security=tls&sni=10.10.10.10&type=xhttp&allowInsecure=1&pcs={FAKE_PCS}&vcn=verify.example.org#XR-XHTTP"
    )
    n_pq = parse_single_uri(
        f"vless://11111111-1111-1111-1111-111111111111@203.0.113.11:443"
        f"?security=tls&sni=10.10.10.10&type=ws&encryption=mlkem768x25519plus.xorpub.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        f"&pinSHA256={FAKE_PCS}&verifyPeerCertInNames=a.example.org,b.example.org#XR-PQ"
    )
    n_ip_only = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.12:443"
        "?security=tls&sni=10.10.10.10&type=xhttp#XR-IP-ONLY"
    )
    n_plain_vless_ws = parse_single_uri(
        f"vless://11111111-1111-1111-1111-111111111111@203.0.113.13:443"
        f"?security=tls&sni=10.10.10.10&type=ws&allowInsecure=1&pcs={FAKE_PCS}&vcn=plain.example.org#SB-VLESS-WS"
    )
    n_plain_trojan = parse_single_uri(
        "trojan://secret@203.0.113.14:443?security=tls&sni=10.10.10.10&allowInsecure=1#SB-TROJAN"
    )
    vmess_b64 = base64.b64encode(
        json.dumps(
            {
                "v": "2",
                "ps": "VM-PIN",
                "add": "203.0.113.15",
                "port": "443",
                "id": "22222222-2222-2222-2222-222222222222",
                "tls": "tls",
                "sni": "vm.example.org",
                "pcs": FAKE_PCS,
                "vcn": "vm-cert.example.org",
            }
        ).encode("utf-8")
    ).decode("ascii")
    n_vmess = parse_single_uri(f"vmess://{vmess_b64}")

    clash_yaml = f"""
proxies:
  - name: Clash-VLESS
    type: vless
    server: 203.0.113.16
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    tls: true
    servername: clash.example.org
    skip-cert-verify: true
    pinSHA256: {FAKE_PCS}
    verifyPeerCertByName: clash-cert.example.org
"""
    clash_nodes = parse_subscription_payload(clash_yaml, subscription_id="sub-clash")

    xray_json = json.dumps(
        [
            {
                "remarks": "XR-JSON",
                "outbounds": [
                    {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "203.0.113.17",
                                    "port": 443,
                                    "users": [{"id": "44444444-4444-4444-4444-444444444444"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {
                                "serverName": "xrjson.example.org",
                                "allowInsecure": True,
                                "pinnedPeerCertSha256": FAKE_PCS,
                                "verifyPeerCertInNames": ["x1.example.org", "x2.example.org"],
                            },
                        },
                    }
                ],
            }
        ]
    )
    xray_json_nodes = parse_subscription_payload(xray_json, subscription_id="sub-xr-json")

    assert all(x is not None for x in (n_xhttp, n_pq, n_ip_only, n_plain_vless_ws, n_plain_trojan, n_vmess))
    assert len(clash_nodes) == 1
    assert len(xray_json_nodes) == 1

    # Parser assertions
    assert n_vmess.raw_outbound["tls"]["pinnedPeerCertSha256"] == FAKE_PCS
    assert n_vmess.raw_outbound["tls"]["verifyPeerCertByName"] == "vm-cert.example.org"
    assert clash_nodes[0].raw_outbound["tls"]["pinnedPeerCertSha256"] == FAKE_PCS
    assert clash_nodes[0].raw_outbound["tls"]["verifyPeerCertByName"] == "clash-cert.example.org"
    assert xray_json_nodes[0].raw_outbound["tls"]["pinnedPeerCertSha256"] == FAKE_PCS
    assert xray_json_nodes[0].raw_outbound["tls"]["verifyPeerCertByName"] == "x1.example.org,x2.example.org"

    # Plain vless/ws/tls and trojan/tls stay native in sing-box (not routed to Xray sidecar)
    assert needs_xray_bridge(n_plain_vless_ws) is False
    assert needs_xray_bridge(n_plain_trojan) is False
    assert needs_xray_bridge(n_xhttp) is True
    assert needs_xray_bridge(n_pq) is True

    # Xray bridge config: NO allowInsecure anywhere, forwards pcs/vcn
    xray_file = tmp_path / "xray.json"
    xr_cfg, _ports = generate_xray_bridge_config(
        [n_xhttp, n_pq, n_ip_only, xray_json_nodes[0]],
        output_path=xray_file,
    )
    xr_tls = [
        ob["streamSettings"]["tlsSettings"]
        for ob in xr_cfg["outbounds"]
        if ob.get("streamSettings", {}).get("security") == "tls"
    ]
    assert len(xr_tls) == 4
    for ts in xr_tls:
        assert "allowInsecure" not in ts
    assert xr_tls[0]["pinnedPeerCertSha256"] == FAKE_PCS
    assert xr_tls[0]["verifyPeerCertByName"] == "verify.example.org"
    assert xr_tls[1]["pinnedPeerCertSha256"] == FAKE_PCS
    assert xr_tls[1]["verifyPeerCertByName"] == "a.example.org,b.example.org"
    assert "pinnedPeerCertSha256" not in xr_tls[2]
    assert xr_tls[3]["verifyPeerCertByName"] == "x1.example.org,x2.example.org"

    xray_exe = BIN_DIR / "xray.exe"
    if xray_exe.is_file():
        res = subprocess.run(
            [str(xray_exe), "run", "-test", "-c", str(xray_file)],
            text=True,
            capture_output=True,
            timeout=15,
        )
        assert res.returncode == 0, f"xray -test failed: {res.stdout}\n{res.stderr}"

    # Native sing-box keeps insecure: True and strips Xray-only keys
    sb_cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[n_plain_vless_ws, n_plain_trojan],
        output_path=tmp_path / "sing-box.json",
        ruleset_dir=tmp_path / "rules",
        enable_tun=False,
    )
    for tag in ("SB-VLESS-WS", "SB-TROJAN"):
        ob = next(o for o in sb_cfg["outbounds"] if o.get("tag") == tag)
        assert ob["tls"].get("insecure") is True
        for forbidden_k in ("allowInsecure", "allow_insecure", "pinnedPeerCertSha256", "verifyPeerCertByName", "pcs", "vcn"):
            assert forbidden_k not in ob["tls"]
            assert forbidden_k not in ob


class _FakeWin32Api:
    """Minimal mock of _Win32Api recording UIPI filters, timers, messages, and Shell_NotifyIconW calls."""

    def __init__(self, *, nim_add_results: list[bool] | None = None, nim_modify_results: list[bool] | None = None) -> None:
        self.nim_add_results = list(nim_add_results if nim_add_results is not None else [True])
        self.nim_modify_results = list(nim_modify_results if nim_modify_results is not None else [True])
        self.shell_calls: list[int] = []
        self.change_filters: list[tuple[int, int, int]] = []
        self.set_timers: list[tuple[int, int, int]] = []
        self.kill_timers: list[tuple[int, int]] = []
        self.posted_messages: list[tuple[int, int, int, int]] = []
        self.destroyed_icons: list[int] = []

        self.kernel32 = SimpleNamespace(GetModuleHandleW=lambda _name: 1)
        self.user32 = SimpleNamespace(
            RegisterWindowMessageW=lambda name: 0xC100 if name == "TaskbarCreated" else 0xC200,
            RegisterClassW=lambda _wc: 1,
            UnregisterClassW=lambda _name, _inst: 1,
            CreateWindowExW=lambda *_a: 4242,
            DestroyWindow=lambda _hwnd: 1,
            CreatePopupMenu=lambda: 77,
            AppendMenuW=lambda *_a: 1,
            SetMenuDefaultItem=lambda *_a: 1,
            DestroyMenu=lambda _hm: 1,
            ChangeWindowMessageFilterEx=lambda hwnd, msg, action, _p: self.change_filters.append((hwnd, msg, action)) or 1,
            SetTimer=lambda hwnd, tid, ms, _cb: self.set_timers.append((hwnd, tid, ms)) or tid,
            KillTimer=lambda hwnd, tid: self.kill_timers.append((hwnd, tid)) or 1,
            PostMessageW=lambda hwnd, msg, wp, lp: self.posted_messages.append((hwnd, msg, wp, lp)) or 1,
            PostQuitMessage=lambda _code: None,
            GetMessageW=lambda *_a: 0,
            TranslateMessage=lambda *_a: 0,
            DispatchMessageW=lambda *_a: 0,
            DefWindowProcW=lambda *_a: 0,
            DestroyIcon=lambda h: self.destroyed_icons.append(h) or 1,
            LoadImageW=lambda *_a: 0,
            CreateIconIndirect=lambda *_a: 0,
            GetDC=lambda _h: 0,
            ReleaseDC=lambda *_a: 0,
        )
        self.shell32 = SimpleNamespace(Shell_NotifyIconW=self._shell_notify_icon)
        self.gdi32 = SimpleNamespace()

    def _shell_notify_icon(self, dw_message: int, _nid: Any) -> int:
        self.shell_calls.append(dw_message)
        if dw_message == tray_mod.NIM_ADD:
            return 1 if (self.nim_add_results.pop(0) if self.nim_add_results else False) else 0
        if dw_message == tray_mod.NIM_MODIFY:
            return 1 if (self.nim_modify_results.pop(0) if self.nim_modify_results else False) else 0
        return 1


def test_tray_uipi_taskbar_created_retry_timer_and_modify_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_api = _FakeWin32Api(nim_add_results=[False, False, False, True], nim_modify_results=[False, False])
    monkeypatch.setattr(tray_mod, "_get_win32", lambda: fake_api)
    monkeypatch.setattr(tray_mod, "is_windows_taskbar_light", lambda: False)
    monkeypatch.setattr(tray_mod, "_load_app_hicon", lambda *_a, **_kw: (99, False))
    monkeypatch.setattr(tray_mod, "_resolve_tray_state_ico", lambda *_a, **_kw: None)
    monkeypatch.setattr(tray_mod, "_create_badge_hicon", lambda *_a, **_kw: (101, False))
    monkeypatch.setattr(tray_mod.os, "name", "nt")
    monkeypatch.setattr(ctypes, "get_last_error", lambda: -2147467259)

    icon = tray_mod.NetdoctorTrayIcon()

    # Drive 3 WM_TIMER retries while the tray loop is alive (before _cleanup_resources runs).
    timer_steps = 0

    def _fake_get_message(_msg_ptr: Any, _hwnd: Any, _min: Any, _max: Any) -> int:
        nonlocal timer_steps
        if timer_steps == 0:
            assert icon.icon_added is False
            assert fake_api.set_timers == [(4242, tray_mod._TRAY_RETRY_TIMER_ID, 500)]
        if timer_steps < 3:
            timer_steps += 1
            icon._wnd_proc(4242, tray_mod.WM_TIMER, tray_mod._TRAY_RETRY_TIMER_ID, 0)
            if timer_steps == 1:
                assert icon.icon_added is False
                assert fake_api.set_timers[-1] == (4242, tray_mod._TRAY_RETRY_TIMER_ID, 1000)
            elif timer_steps == 2:
                assert icon.icon_added is False
                assert fake_api.set_timers[-1] == (4242, tray_mod._TRAY_RETRY_TIMER_ID, 2000)
            elif timer_steps == 3:
                assert icon.icon_added is True
            return 1
        return 0

    fake_api.user32.GetMessageW = _fake_get_message
    icon._run_loop()

    # 1. Both ActivateWindow (0xC200) and TaskbarCreated (0xC100) are permitted through UIPI.
    assert (4242, 0xC200, tray_mod.MSGFLT_ALLOW) in fake_api.change_filters
    assert (4242, 0xC100, tray_mod.MSGFLT_ALLOW) in fake_api.change_filters
    assert timer_steps == 3

    # 3. Failed NIM_MODIFY in update_tooltip & set_icon_state resets icon_added and posts WM_ENSURE_TRAY_ICON.
    icon._hwnd = 4242
    icon._icon_added = True
    icon.update_tooltip("Tako — Test")
    assert icon.icon_added is False
    assert fake_api.posted_messages[-1] == (4242, tray_mod.WM_ENSURE_TRAY_ICON, 0, 0)

    icon._icon_added = True
    icon.set_icon_state("active", light_theme=False)
    assert icon.icon_added is False
    assert fake_api.posted_messages[-1] == (4242, tray_mod.WM_ENSURE_TRAY_ICON, 0, 0)


def test_launcher_closing_fallback_and_webview2_refresh_and_process_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class _FakeWindow:
        native = None

        def hide(self) -> None:
            calls.append("hide")

        def minimize(self) -> None:
            calls.append("minimize")

    fake_tray = SimpleNamespace(icon_added=False, ensure_icon=lambda: calls.append("ensure_icon"))
    win = _FakeWindow()

    # minimize_to_tray=True + icon_added=False MUST NOT exit_app()
    should_close = launcher_mod._handle_window_closing(
        win,
        fake_tray,
        exiting=False,
        minimize_to_tray=True,
        exit_app=lambda: calls.append("exit_app"),
    )
    assert should_close is False
    assert "exit_app" not in calls
    assert "minimize" in calls
    assert "ensure_icon" in calls

    # When minimize_to_tray=False, closing exits normally
    should_close_exit = launcher_mod._handle_window_closing(
        win,
        fake_tray,
        exiting=False,
        minimize_to_tray=False,
        exit_app=lambda: calls.append("exit_app"),
    )
    assert should_close_exit is True
    assert "exit_app" in calls

    # WebView2 surface refresh & ProcessFailed auto-reload
    wv_events: list[str] = []

    class _FakeEvent:
        def __init__(self) -> None:
            self.handlers: list[Any] = []

        def __iadd__(self, fn: Any) -> "_FakeEvent":
            self.handlers.append(fn)
            return self

        def fire(self, sender: Any, args: Any) -> None:
            for fn in list(self.handlers):
                fn(sender, args)

    class _FakeController:
        IsVisible = False

        def NotifyParentWindowPositionChanged(self) -> None:
            wv_events.append("notify_pos")

    class _FakeCore:
        def __init__(self) -> None:
            self.ProcessFailed = _FakeEvent()

    class _FakeWebView2:
        Visible = False

        def __init__(self) -> None:
            self.CoreWebView2Controller = _FakeController()
            self.CoreWebView2 = _FakeCore()

        def PerformLayout(self) -> None:
            wv_events.append("wv_layout")

        def Invalidate(self, recursive: bool = False) -> None:
            wv_events.append(f"wv_invalidate:{recursive}")

        def Update(self) -> None:
            wv_events.append("wv_update")

        def Reload(self) -> None:
            wv_events.append("wv_reload")

    class _FakeForm:
        def __init__(self) -> None:
            self.webview = _FakeWebView2()
            self.Controls = [self.webview]

        def PerformLayout(self) -> None:
            wv_events.append("form_layout")

        def Invalidate(self, recursive: bool = False) -> None:
            wv_events.append(f"form_invalidate:{recursive}")

        def Update(self) -> None:
            wv_events.append("form_update")

    form = _FakeForm()
    assert launcher_mod._refresh_webview2_surface(form) is True
    assert form.webview.CoreWebView2Controller.IsVisible is True
    assert form.webview.Visible is True
    assert "notify_pos" in wv_events
    assert "wv_invalidate:True" in wv_events
    assert "wv_layout" in wv_events
    assert "form_invalidate:True" in wv_events

    attached_ids: set[int] = set()
    handler_refs: list[Any] = []
    assert launcher_mod._attach_webview2_process_failed_handler(form, attached_ids, handler_refs) is True
    assert len(handler_refs) == 1
    form.webview.CoreWebView2.ProcessFailed.fire(form.webview.CoreWebView2, SimpleNamespace(ProcessFailedKind="GpuProcessExited"))
    assert "wv_reload" in wv_events


def test_winws2_debug_log_changes_hash_and_triggers_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = _make_engine(tmp_path)
    base = {
        "winws2_tcp_args": ["--filter-tcp=443"],
        "winws2_udp_args": ["--filter-udp=19294-19344"],
    }
    h_off = NetdoctorEngine._winws2_split_hash({**base, "winws2_debug_log": False})
    h_on = NetdoctorEngine._winws2_split_hash({**base, "winws2_debug_log": True})
    assert h_off != h_on

    # Simulate running winws2-tcp and winws2-udp and verify reload_winws2_if_changed restarts with/without --debug=1.
    reloaded_cmds: dict[str, list[str]] = {}

    class _FakeProc:
        pid = 12345

        def poll(self) -> None:
            return None

    class _FakeSupervisor:
        def reload_process(self, name: str, cmd: list[str], **_kw: Any) -> _FakeProc:
            reloaded_cmds[name] = list(cmd)
            return _FakeProc()

        def stop_process(self, _name: str) -> None:
            pass

        def adopt_persisted_state(self) -> None:
            pass

    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: True)
    eng._supervisor = _FakeSupervisor()  # type: ignore[assignment]
    eng._desired_running = True
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {
            "winws2-tcp": {"running": True, "pid": 101},
            "winws2-udp": {"running": True, "pid": 102},
        },
    )
    applied_off = eng.trigger_apply_configs()
    assert applied_off["winws2_debug_log"] is False
    eng._record_winws2_hashes(applied_off)

    # Unchanged when still False
    r_same = eng.reload_winws2_if_changed(min_interval_sec=0.0)
    assert r_same["skipped"] == "unchanged"

    # Toggle ON -> must NOT skip as unchanged and must launch both services with --debug=1
    eng.set_winws2_debug_log(True)
    assert set(reloaded_cmds.keys()) == {"winws2-tcp", "winws2-udp"}
    for svc, cmd in reloaded_cmds.items():
        if len(cmd) == 2 and cmd[1].startswith("@"):
            at_txt = Path(cmd[1][1:]).read_text(encoding="utf-8")
            assert "--debug=1" in at_txt, f"{svc} @config missing --debug=1"
        else:
            assert "--debug=1" in cmd, f"{svc} cmd missing --debug=1"

    # Toggle OFF -> must reload both without --debug=1
    reloaded_cmds.clear()
    eng.set_winws2_debug_log(False)
    assert set(reloaded_cmds.keys()) == {"winws2-tcp", "winws2-udp"}
    for svc, cmd in reloaded_cmds.items():
        if len(cmd) == 2 and cmd[1].startswith("@"):
            at_txt = Path(cmd[1][1:]).read_text(encoding="utf-8")
            assert "--debug=1" not in at_txt, f"{svc} @config unexpectedly contains --debug=1"
        else:
            assert "--debug=1" not in cmd, f"{svc} cmd unexpectedly contains --debug=1"


def test_game_filter_profile2_ports_and_ipset_excludes_valve_sdr(tmp_path: Path) -> None:
    for label, src_lists in (("real_lists", LISTS_DIR), ("empty_lists", tmp_path / "empty_lists")):
        cfg_dir = tmp_path / f"configs_{label}"
        udp_args = generate_winws2_udp_config(
            decisions=[],
            strategies={},
            lists_dir=src_lists,
            vpn_server_ips=["198.51.100.20"],
            bin_dir=BIN_DIR,
            configs_dir=cfg_dir,
            enable_game_udp_first_packet=True,
        )
        assert "--filter-udp=1024-19293,19345-49999,50101-65535" in udp_args
        assert "--filter-udp=1024-65535" not in udp_args

        p2_idx = udp_args.index("--filter-udp=1024-19293,19345-49999,50101-65535")
        p2_slice = udp_args[p2_idx:]
        assert any(a.startswith("--ipset=") for a in p2_slice), f"{label}: profile 2 missing --ipset"
        assert any(a.startswith("--ipset-exclude=") for a in p2_slice), f"{label}: profile 2 missing --ipset-exclude"

        ipset_file = cfg_dir / "game_udp_ipset.txt"
        assert ipset_file.is_file()
        nets = [
            ipaddress.ip_network(ln.strip(), strict=False)
            for ln in ipset_file.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        # Must cover AWS eu-central-1 (Fortnite)
        for aws_ip in ("18.156.212.216", "18.157.27.120"):
            ip = ipaddress.ip_address(aws_ip)
            assert any(ip in n for n in nets), f"{label}: AWS IP {aws_ip} missing from game_udp_ipset.txt"
        # Must NOT cover Valve SDR (CS2)
        for valve_ip in ("155.133.248.1", "146.66.155.66", "162.254.197.1"):
            ip = ipaddress.ip_address(valve_ip)
            assert not any(ip in n for n in nets), f"{label}: Valve SDR IP {valve_ip} leaked into game_udp_ipset.txt"
