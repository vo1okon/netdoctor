"""pywebview (Edge WebView2) desktop launcher wired to local FastAPI/WS API and Win32 tray."""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.parse
from ctypes import wintypes
from pathlib import Path
from typing import Any

from netdoctor.api.server import ApiServerThread, DEFAULT_DIST_DIR
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.paths import hidden_subprocess_kwargs
from netdoctor.storage import Storage
from netdoctor.tray import NetdoctorTrayIcon, write_app_icon

logger = logging.getLogger(__name__)

_WM_SETICON = 0x0080
_ICON_SMALL = 0
_ICON_BIG = 1
_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_GCLP_HICON = -14
_GCLP_HICONSM = -34
_GW_OWNER = 4


def _resolve_win32_hwnd(window: Any, title: str) -> int:
    native = getattr(window, "native", None)
    if native is not None:
        handle = getattr(native, "Handle", None)
        if handle is not None:
            for attr in ("ToInt64", "ToInt32"):
                fn = getattr(handle, attr, None)
                if callable(fn):
                    try:
                        val = int(fn())
                        if val:
                            return val
                    except Exception:  # noqa: BLE001
                        pass
            try:
                val = int(handle)
                if val:
                    return val
            except Exception:  # noqa: BLE001
                pass
    try:
        user32 = ctypes.windll.user32
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        hwnd = user32.FindWindowW(None, title)
        return int(hwnd or 0)
    except Exception:  # noqa: BLE001
        return 0


def _apply_win32_window_chrome(window: Any, title: str, icon_holders: list[int]) -> bool:
    """Apply Netdoctor .ico via WM_SETICON and enable Windows 10/11 dark titlebar via DWM."""
    if sys.platform != "win32":
        return False
    hwnd = _resolve_win32_hwnd(window, title)
    if not hwnd:
        return False

    applied = False
    try:
        ico_path = Path(__file__).resolve().parent.parent / "netdoctor.ico"
        if not ico_path.is_file():
            write_app_icon(ico_path)
        if ico_path.is_file():
            native = getattr(window, "native", None)
            if native is not None:
                try:
                    import System.Drawing  # type: ignore[import-not-found]

                    native.Icon = System.Drawing.Icon(str(ico_path))
                    if hasattr(native, "ShowIcon"):
                        native.ShowIcon = True
                    applied = True
                except Exception as exc:  # noqa: BLE001
                    logger.debug("WinForms native.Icon assignment skipped: %s", exc)

            user32 = ctypes.windll.user32
            user32.LoadImageW.argtypes = [
                wintypes.HINSTANCE,
                wintypes.LPCWSTR,
                wintypes.UINT,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.UINT,
            ]
            user32.LoadImageW.restype = ctypes.c_void_p
            user32.SendMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p]
            user32.SendMessageW.restype = ctypes.c_void_p
            user32.DestroyIcon.argtypes = [ctypes.c_void_p]
            user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
            user32.GetWindow.restype = wintypes.HWND
            set_class_long = getattr(user32, "SetClassLongPtrW", None) or user32.SetClassLongW
            set_class_long.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            set_class_long.restype = ctypes.c_void_p

            h_small = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, 16, 16, _LR_LOADFROMFILE)
            h_big = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, 48, 48, _LR_LOADFROMFILE)
            if not h_big:
                h_big = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, 32, 32, _LR_LOADFROMFILE)
            new_handles = [int(h) for h in (h_small, h_big) if h]

            targets = [hwnd]
            try:
                owner = int(user32.GetWindow(hwnd, _GW_OWNER) or 0)
                if owner and owner not in targets:
                    targets.append(owner)
            except Exception:  # noqa: BLE001
                pass

            for target_hwnd in targets:
                if h_small:
                    user32.SendMessageW(target_hwnd, _WM_SETICON, _ICON_SMALL, h_small)
                    set_class_long(target_hwnd, _GCLP_HICONSM, h_small)
                if h_big:
                    user32.SendMessageW(target_hwnd, _WM_SETICON, _ICON_BIG, h_big)
                    set_class_long(target_hwnd, _GCLP_HICON, h_big)

            if new_handles:
                old = list(icon_holders)
                icon_holders[:] = new_handles
                for old_h in old:
                    try:
                        user32.DestroyIcon(old_h)
                    except Exception:  # noqa: BLE001
                        pass
                applied = True
    except Exception as exc:  # noqa: BLE001
        logger.debug("Win32 WM_SETICON failed: %s", exc)

    try:
        dwmapi = ctypes.windll.dwmapi
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
        val = ctypes.c_int(1)
        for attr in (20, 19):
            res = dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
            if res == 0:
                applied = True
                break
    except Exception as exc:  # noqa: BLE001
        logger.debug("Win32 DWM dark titlebar failed: %s", exc)
    return applied


class DesktopJsApi:
    """Minimal native Windows bridge exposed as `window.pywebview.api`."""

    def __init__(self) -> None:
        self._window: Any = None

    def attach_window(self, window: Any) -> None:
        self._window = window

    def pick_executable(self) -> str | None:
        """Open native file dialog to pick a Windows executable (.exe)."""
        win = self._window
        if win is None:
            return None
        try:
            import webview

            dialog_type = getattr(getattr(webview, "FileDialog", None), "OPEN", None)
            if dialog_type is None:
                dialog_type = getattr(webview, "OPEN_DIALOG", 10)
            result = win.create_file_dialog(
                dialog_type,
                allow_multiple=False,
                file_types=("Executable files (*.exe)", "All files (*.*)"),
            )
            if result and len(result) > 0:
                return str(result[0])
        except Exception as exc:  # noqa: BLE001
            logger.warning("pick_executable failed: %s", exc)
        return None

    def reveal_path(self, path: str) -> bool:
        """Reveal a file or open a folder in Windows Explorer."""
        raw = str(path or "").strip()
        if not raw:
            return False
        target = Path(raw).resolve()
        if sys.platform == "win32":
            try:
                if target.is_file():
                    subprocess.Popen(["explorer.exe", f"/select,{target}"], **hidden_subprocess_kwargs())
                else:
                    folder = target if target.is_dir() else target.parent
                    subprocess.Popen(["explorer.exe", str(folder)], **hidden_subprocess_kwargs())
                return True
            except OSError as exc:
                logger.warning("reveal_path failed for %s: %s", target, exc)
                return False
        return False


def launch_ui_v2(
    *,
    db_path: str = "netdoctor.db",
    logs_dir: str = "logs",
    configs_dir: str = "configs",
    lists_dir: str = "lists",
    bin_dir: str = "bin",
    headless_check: bool = False,
    minimized: bool = False,
    auto_start_stack: bool = False,
    dist_dir: Path | None = None,
    allow_legacy_fallback: bool = True,
) -> dict[str, Any] | None:
    """Start NetdoctorEngine, local FastAPI/WS server, tray icon, and pywebview WebView2 window."""
    engine = NetdoctorEngine(
        db_path=db_path,
        logs_dir=logs_dir,
        configs_dir=configs_dir,
        lists_dir=lists_dir,
        bin_dir=bin_dir,
    )
    if headless_check:
        return engine.get_status_snapshot()

    def _fallback_to_legacy(exc: Exception) -> dict[str, Any] | None:
        logger.warning(
            "UI v2 (pywebview/WebView2) unavailable (%s); falling back to legacy Tkinter GUI.",
            exc,
        )
        from netdoctor.gui import launch_gui

        return launch_gui(
            db_path=db_path,
            logs_dir=logs_dir,
            configs_dir=configs_dir,
            lists_dir=lists_dir,
            bin_dir=bin_dir,
            headless_check=False,
            minimized=minimized,
            auto_start_stack=auto_start_stack,
        )

    stored_start_minimized = False
    stored_auto_start_prot = False
    try:
        _st = Storage(engine.db_path)
        try:
            stored_start_minimized = _st.get_setting("start_minimized", "0") == "1"
            stored_auto_start_prot = _st.get_setting("auto_start_protection", "0") == "1"
        finally:
            _st.close()
    except Exception as exc:  # noqa: BLE001
        logger.debug("Failed to read startup preferences: %s", exc)
    effective_minimized = bool(minimized or stored_start_minimized)
    effective_auto_start = bool(auto_start_stack or stored_auto_start_prot)

    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("vo1okon.Netdoctor.UI")
        except Exception as exc:  # noqa: BLE001
            logger.debug("SetCurrentProcessExplicitAppUserModelID failed: %s", exc)

    try:
        import webview
    except Exception as exc:  # noqa: BLE001
        if allow_legacy_fallback:
            return _fallback_to_legacy(exc)
        raise

    dev_url = os.environ.get("NETDOCTOR_UI_DEV_URL", "").strip()
    server = ApiServerThread(
        engine,
        dist_dir=dist_dir or DEFAULT_DIST_DIR,
        dev_cors=bool(dev_url),
    )
    server.start()

    if dev_url:
        sep = "&" if "?" in dev_url else "?"
        qs = urllib.parse.urlencode({"api": server.url, "token": server.token})
        target_url = f"{dev_url}{sep}{qs}"
    else:
        target_url = f"{server.url}/"

    js_api = DesktopJsApi()
    exiting = {"flag": False}
    window_ref: dict[str, Any] = {"win": None}
    tray_ref: dict[str, NetdoctorTrayIcon | None] = {"tray": None}
    icon_holders: list[int] = []

    def _destroy_icons() -> None:
        if sys.platform != "win32" or not icon_holders:
            return
        try:
            user32 = ctypes.windll.user32
            user32.DestroyIcon.argtypes = [ctypes.c_void_p]
            for h in list(icon_holders):
                try:
                    user32.DestroyIcon(h)
                except Exception:  # noqa: BLE001
                    pass
        finally:
            icon_holders.clear()

    def _show_window() -> None:
        win = window_ref["win"]
        if win is None:
            return
        try:
            win.show()
            win.restore()
        except Exception:  # noqa: BLE001
            pass
        if sys.platform == "win32":
            hwnd = _resolve_win32_hwnd(win, "Netdoctor")
            if hwnd:
                try:
                    user32 = ctypes.windll.user32
                    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
                    user32.ShowWindow.restype = wintypes.BOOL
                    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
                    user32.SetForegroundWindow.restype = wintypes.BOOL
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    user32.SetForegroundWindow(hwnd)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Win32 show/foreground failed: %s", exc)

    def _toggle_protection() -> None:
        def _work() -> None:
            try:
                snap = engine.get_status_snapshot()
                if snap.get("running"):
                    engine.stop_services()
                else:
                    engine.start_autopilot(force=True)
                server.ctx.notify_status_changed()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Tray toggle protection failed: %s", exc)

        threading.Thread(target=_work, daemon=True).start()

    def _rotate_vpn() -> None:
        threading.Thread(
            target=lambda: (engine.rotate_vpn_node(), server.ctx.notify_status_changed()),
            daemon=True,
        ).start()

    def _flush_dns() -> None:
        threading.Thread(target=engine.flush_windows_dns_cache, daemon=True).start()

    def _exit_app() -> None:
        if exiting["flag"]:
            return
        exiting["flag"] = True
        try:
            engine.stop_services()
        except Exception:  # noqa: BLE001
            pass
        tray = tray_ref["tray"]
        if tray is not None:
            try:
                tray.stop()
            except Exception:  # noqa: BLE001
                pass
        server.stop()
        win = window_ref["win"]
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass

    window = webview.create_window(
        "Netdoctor",
        target_url,
        js_api=js_api,
        width=1080,
        height=700,
        min_size=(900, 580),
        background_color="#09090B",
        hidden=effective_minimized,
    )
    window_ref["win"] = window
    js_api.attach_window(window)

    def _on_closing() -> bool:
        if exiting["flag"]:
            return True
        minimize_to_tray = True
        try:
            _st = Storage(engine.db_path)
            try:
                minimize_to_tray = _st.get_setting("minimize_to_tray", "1") != "0"
            finally:
                _st.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to read minimize_to_tray: %s", exc)
        tray = tray_ref["tray"]
        if minimize_to_tray and tray is not None and tray.icon_added:
            try:
                window.hide()
                return False
            except Exception:  # noqa: BLE001
                return True
        _exit_app()
        return True

    window.events.closing += _on_closing

    def _apply_chrome_async() -> None:
        def _worker() -> None:
            if _apply_win32_window_chrome(window, "Netdoctor", icon_holders):
                return
            time.sleep(0.15)
            _apply_win32_window_chrome(window, "Netdoctor", icon_holders)

        threading.Thread(target=_worker, daemon=True).start()

    window.events.shown += _apply_chrome_async
    window.events.loaded += _apply_chrome_async

    try:
        ico_path = Path(__file__).resolve().parent.parent / "netdoctor.ico"
        tray = NetdoctorTrayIcon(
            on_show=_show_window,
            on_toggle_protection=_toggle_protection,
            on_rotate_vpn=_rotate_vpn,
            on_flush_dns=_flush_dns,
            on_exit=_exit_app,
            icon_path=ico_path,
        )
        tray.start()
        if tray.is_running and tray.icon_added:
            tray_ref["tray"] = tray
        else:
            logger.warning(
                "Tray icon failed to register (is_running=%s, icon_added=%s)",
                tray.is_running,
                tray.icon_added,
            )
            try:
                tray.stop()
            except Exception:  # noqa: BLE001
                pass
            tray_ref["tray"] = None
    except Exception as exc:  # noqa: BLE001
        logger.warning("Tray icon disabled for UI v2: %s", exc, exc_info=True)
        tray_ref["tray"] = None

    if effective_auto_start:
        threading.Thread(
            target=lambda: (engine.start_autopilot(force=True), server.ctx.notify_status_changed()),
            daemon=True,
        ).start()

    try:
        engine.schedule_first_run_dns_pick(on_done=server.ctx.notify_status_changed)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Failed to schedule first-run DNS auto-pick: %s", exc)

    fallback_exc: Exception | None = None
    try:
        webview.start(gui="edgechromium", debug=bool(dev_url))
    except Exception as exc:  # noqa: BLE001
        if not allow_legacy_fallback:
            raise
        fallback_exc = exc
    finally:
        exiting["flag"] = True
        tray = tray_ref["tray"]
        if tray is not None:
            try:
                tray.stop()
            except Exception:  # noqa: BLE001
                pass
        server.stop()
        _destroy_icons()
    if fallback_exc is not None:
        return _fallback_to_legacy(fallback_exc)
    return None
