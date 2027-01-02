"""pywebview (Edge WebView2) desktop launcher wired to local FastAPI/WS API and Win32 tray."""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from collections.abc import Callable
from ctypes import wintypes
from pathlib import Path
from typing import Any

from netdoctor.api.server import ApiServerThread, DEFAULT_DIST_DIR
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.diagnostics_bundle import open_path_in_explorer, validate_explorer_path
from netdoctor.storage import Storage
from netdoctor.tray import (
    NetdoctorTrayIcon,
    acquire_single_instance_mutex,
    activate_existing_instance,
    is_single_instance_running,
    is_windows_taskbar_light,
    release_single_instance_mutex,
    write_app_icon,
)

logger = logging.getLogger(__name__)

APP_TITLE = "Tako"
APP_ICON_FILENAME = "tako.ico"

_WM_CLOSE = 0x0010
_WM_SETICON = 0x0080
_ICON_SMALL = 0
_ICON_BIG = 1
_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_GCLP_HICON = -14
_GCLP_HICONSM = -34
_GW_OWNER = 4
_SM_CXICON = 11
_SM_CYICON = 12
_SM_CXSMICON = 49
_SM_CYSMICON = 50
_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DWMWA_USE_IMMERSIVE_DARK_MODE_LEGACY = 19
_SMTO_NORMAL = 0x0000
_SMTO_ABORTIFHUNG = 0x0002
_SW_MINIMIZE = 6
_SW_RESTORE = 9

_WEBVIEW2_CLIENT_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
_WEBVIEW2_REG_SUBKEYS = (
    rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{_WEBVIEW2_CLIENT_GUID}",
    rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{_WEBVIEW2_CLIENT_GUID}",
)


def is_webview2_runtime_installed() -> bool:
    """Check Windows registry for Microsoft Edge WebView2 Runtime before launching pywebview."""
    if sys.platform != "win32":
        return True
    try:
        import winreg
    except ImportError:
        return False

    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for subkey in _WEBVIEW2_REG_SUBKEYS:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    pv, _ = winreg.QueryValueEx(key, "pv")
                    pv_str = str(pv or "").strip()
                    if pv_str and pv_str != "0.0.0.0":
                        return True
            except OSError:
                continue
    return False


def _send_message_timeout(
    user32: Any,
    hwnd: int,
    msg: int,
    wparam: int,
    lparam: int,
    timeout_ms: int = 500,
) -> bool:
    """Send a Win32 message with SMTO_ABORTIFHUNG | SMTO_NORMAL so background threads never deadlock."""
    try:
        user32.SendMessageTimeoutW.argtypes = [
            ctypes.c_void_p,
            wintypes.UINT,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        user32.SendMessageTimeoutW.restype = ctypes.c_void_p
        result = ctypes.c_size_t(0)
        ok = user32.SendMessageTimeoutW(
            hwnd,
            msg,
            wparam,
            lparam,
            _SMTO_ABORTIFHUNG | _SMTO_NORMAL,
            int(timeout_ms),
            ctypes.byref(result),
        )
        return bool(ok)
    except Exception as exc:  # noqa: BLE001
        logger.debug("SendMessageTimeoutW failed (msg=0x%X): %s", msg, exc)
        return False


def _begin_invoke_winforms(native: Any, action: Callable[[], None]) -> bool:
    """Run a WinForms UI action asynchronously via BeginInvoke when called off the STA UI thread."""
    if native is None:
        return False
    try:
        if getattr(native, "IsDisposed", False):
            return False
        invoke_required = bool(getattr(native, "InvokeRequired", False))
    except Exception as exc:  # noqa: BLE001
        logger.debug("WinForms state check failed: %s", exc)
        return False

    if not invoke_required:
        try:
            action()
            return True
        except Exception as exc:  # noqa: BLE001
            logger.debug("WinForms direct UI action failed: %s", exc)
            return False

    try:
        if not bool(getattr(native, "IsHandleCreated", True)):
            return False
    except Exception as exc:  # noqa: BLE001
        logger.debug("WinForms IsHandleCreated check failed: %s", exc)
        return False

    delegate = None
    try:
        import System  # type: ignore[import-not-found]

        delegate = System.Action(action)
    except Exception:  # noqa: BLE001
        try:
            import System.Windows.Forms  # type: ignore[import-not-found]

            delegate = System.Windows.Forms.MethodInvoker(action)
        except Exception as exc:  # noqa: BLE001
            logger.debug("WinForms delegate creation skipped: %s", exc)
            return False

    try:
        native.BeginInvoke(delegate)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("WinForms BeginInvoke failed: %s", exc)
        return False


def _resolve_win32_hwnd(window: Any, title: str) -> int:
    """Resolve the window HWND without touching WinForms native.Handle across threads."""
    native = getattr(window, "native", None)
    if native is not None:
        try:
            invoke_required = bool(getattr(native, "InvokeRequired", True))
        except Exception:  # noqa: BLE001
            invoke_required = True
        if not invoke_required:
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
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        hwnd = int(user32.FindWindowW(None, title) or 0)
        if not hwnd:
            return 0
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == 0 or pid.value == os.getpid():
            return hwnd
        return 0
    except Exception:  # noqa: BLE001
        return 0


def _tray_state_from_snapshot(snap: dict[str, Any]) -> tuple[str, str]:
    """Map an engine status snapshot to tray icon state and tooltip."""
    if not snap.get("running"):
        return ("stopped", "Tako — Остановлен")
    if str(snap.get("stack_mode") or "").strip().lower() == "dpi_only":
        return ("dpi_only", "Tako — Режим DPI")
    return ("active", "Tako — Защита активна")


def _iter_webview2_controls(native: Any) -> list[Any]:
    """Collect unique WebView2 controls attached to a WinForms host form."""
    if native is None:
        return []
    candidates: list[Any] = []
    seen: set[int] = set()

    def _maybe_add(ctrl: Any) -> None:
        if ctrl is None or id(ctrl) in seen:
            return
        if any(
            hasattr(ctrl, attr)
            for attr in ("CoreWebView2", "CoreWebView2Controller", "_coreWebView2Controller", "Reload")
        ):
            seen.add(id(ctrl))
            candidates.append(ctrl)

    _maybe_add(getattr(native, "webview", None))
    browser = getattr(native, "browser", None)
    if browser is not None:
        _maybe_add(getattr(browser, "webview", None))
    controls = getattr(native, "Controls", None)
    if controls is not None:
        try:
            for ctrl in list(controls):
                _maybe_add(ctrl)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Enumerating WinForms controls failed: %s", exc)
    return candidates


def _get_webview2_controller(wv: Any) -> Any:
    """Resolve CoreWebView2Controller via public property or private WebView2 WinForms field."""
    ctrl = getattr(wv, "CoreWebView2Controller", None)
    if ctrl is not None:
        return ctrl
    get_type = getattr(wv, "GetType", None)
    if get_type is None:
        return None
    try:
        import System.Reflection  # type: ignore[import-not-found]

        flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance
        field = get_type().GetField("_coreWebView2Controller", flags)
        if field is not None:
            return field.GetValue(wv)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Reflecting _coreWebView2Controller failed: %s", exc)
    return None


def _refresh_webview2_surface(native: Any) -> bool:
    """Force WebView2 visibility, position sync, layout, and repaint on the WinForms UI thread."""
    if native is None:
        return False
    refreshed = False
    for wv in _iter_webview2_controls(native):
        ctrl = _get_webview2_controller(wv)
        if ctrl is not None:
            try:
                ctrl.IsVisible = True
                refreshed = True
            except Exception as exc:  # noqa: BLE001
                logger.debug("CoreWebView2Controller.IsVisible failed: %s", exc)
            try:
                if hasattr(ctrl, "NotifyParentWindowPositionChanged"):
                    ctrl.NotifyParentWindowPositionChanged()
                    refreshed = True
            except Exception as exc:  # noqa: BLE001
                logger.debug("NotifyParentWindowPositionChanged failed: %s", exc)
        try:
            if hasattr(wv, "Visible"):
                wv.Visible = True
                refreshed = True
        except Exception as exc:  # noqa: BLE001
            logger.debug("WebView2.Visible failed: %s", exc)
        for method_name in ("PerformLayout", "Invalidate", "Update"):
            fn = getattr(wv, method_name, None)
            if fn is None:
                continue
            try:
                if method_name == "Invalidate":
                    try:
                        fn(True)
                    except TypeError:
                        fn()
                else:
                    fn()
                refreshed = True
            except Exception as exc:  # noqa: BLE001
                logger.debug("WebView2.%s failed: %s", method_name, exc)
    for method_name in ("PerformLayout", "Invalidate", "Update"):
        fn = getattr(native, method_name, None)
        if fn is None:
            continue
        try:
            if method_name == "Invalidate":
                try:
                    fn(True)
                except TypeError:
                    fn()
            else:
                fn()
            refreshed = True
        except Exception as exc:  # noqa: BLE001
            logger.debug("Form.%s failed: %s", method_name, exc)
    return refreshed


def _attach_webview2_process_failed_handler(
    native: Any,
    attached_ids: set[int],
    handler_refs: list[Any],
) -> bool:
    """Subscribe to CoreWebView2.ProcessFailed and reload instead of staying stuck on a black screen."""
    attached_any = False
    for wv in _iter_webview2_controls(native):
        core = getattr(wv, "CoreWebView2", None)
        if core is None or id(core) in attached_ids:
            continue

        def _on_process_failed(_sender: Any, args: Any, _wv: Any = wv, _core: Any = core) -> None:
            kind = getattr(args, "ProcessFailedKind", "unknown")
            logger.warning("WebView2 process failed (%s); reloading UI", kind)
            try:
                if hasattr(_wv, "Reload"):
                    _wv.Reload()
                elif hasattr(_core, "Reload"):
                    _core.Reload()
            except Exception as exc:  # noqa: BLE001
                logger.warning("WebView2 reload after ProcessFailed failed: %s", exc)

        try:
            core.ProcessFailed += _on_process_failed
            attached_ids.add(id(core))
            handler_refs.append(_on_process_failed)
            attached_any = True
        except Exception as exc:  # noqa: BLE001
            logger.debug("Subscribing to CoreWebView2.ProcessFailed failed: %s", exc)
    return attached_any


def _minimize_window_to_taskbar(window: Any, title: str = APP_TITLE) -> bool:
    """Minimize window to the taskbar without killing Tako or active VPN/DPI services."""
    if window is None:
        return False
    native = getattr(window, "native", None)
    if native is not None:

        def _do_minimize() -> None:
            import System.Windows.Forms  # type: ignore[import-not-found]

            native.WindowState = System.Windows.Forms.FormWindowState.Minimized

        if _begin_invoke_winforms(native, _do_minimize):
            return True
    minimize_fn = getattr(window, "minimize", None)
    if callable(minimize_fn):
        try:
            minimize_fn()
            return True
        except Exception as exc:  # noqa: BLE001
            logger.debug("pywebview window.minimize() failed: %s", exc)
    if sys.platform == "win32":
        hwnd = _resolve_win32_hwnd(window, title)
        if hwnd:
            try:
                user32 = ctypes.windll.user32
                user32.ShowWindowAsync.argtypes = [wintypes.HWND, ctypes.c_int]
                user32.ShowWindowAsync.restype = wintypes.BOOL
                return bool(user32.ShowWindowAsync(hwnd, _SW_MINIMIZE))
            except Exception as exc:  # noqa: BLE001
                logger.debug("Win32 ShowWindowAsync(SW_MINIMIZE) failed: %s", exc)
    return False


def _handle_window_closing(
    window: Any,
    tray: Any,
    *,
    exiting: bool,
    minimize_to_tray: bool,
    exit_app: Callable[[], None],
    title: str = APP_TITLE,
) -> bool:
    """Keep Tako alive when closing with minimize-to-tray enabled, even if the tray icon is temporarily absent."""
    if exiting:
        return True
    if minimize_to_tray:
        if tray is not None and bool(getattr(tray, "icon_added", False)):
            try:
                window.hide()
                return False
            except Exception as exc:  # noqa: BLE001
                logger.debug("window.hide() failed; minimizing to taskbar instead: %s", exc)
        _minimize_window_to_taskbar(window, title=title)
        if tray is not None and hasattr(tray, "ensure_icon"):
            try:
                tray.ensure_icon()
            except Exception as exc:  # noqa: BLE001
                logger.debug("tray.ensure_icon() failed on close fallback: %s", exc)
        logger.info("ui_v2: tray icon unavailable on close; minimized to taskbar instead of exiting")
        return False
    exit_app()
    return True


def _apply_win32_window_chrome(window: Any, title: str, icon_holders: list[int]) -> bool:
    """Apply Tako .ico asynchronously (BeginInvoke / SendMessageTimeoutW) and enable DWM dark titlebar."""
    if sys.platform != "win32":
        return False
    hwnd = _resolve_win32_hwnd(window, title)
    if not hwnd:
        return False

    applied = False
    try:
        ico_path = Path(__file__).resolve().parent.parent / APP_ICON_FILENAME
        if not ico_path.is_file():
            write_app_icon(ico_path)
        if ico_path.is_file():
            user32 = ctypes.windll.user32
            user32.GetSystemMetrics.argtypes = [ctypes.c_int]
            user32.GetSystemMetrics.restype = ctypes.c_int
            user32.LoadImageW.argtypes = [
                wintypes.HINSTANCE,
                wintypes.LPCWSTR,
                wintypes.UINT,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.UINT,
            ]
            user32.LoadImageW.restype = ctypes.c_void_p
            user32.DestroyIcon.argtypes = [ctypes.c_void_p]
            user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
            user32.GetWindow.restype = wintypes.HWND
            set_class_long = getattr(user32, "SetClassLongPtrW", None) or user32.SetClassLongW
            set_class_long.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            set_class_long.restype = ctypes.c_void_p

            raw_cx_sm = int(user32.GetSystemMetrics(_SM_CXSMICON) or 16)
            raw_cy_sm = int(user32.GetSystemMetrics(_SM_CYSMICON) or raw_cx_sm)
            cx_sm = raw_cx_sm if 16 <= raw_cx_sm <= 64 else 16
            cy_sm = raw_cy_sm if 16 <= raw_cy_sm <= 64 else 16

            raw_cx_big = int(user32.GetSystemMetrics(_SM_CXICON) or 32)
            raw_cy_big = int(user32.GetSystemMetrics(_SM_CYICON) or raw_cx_big)
            cx_big = raw_cx_big if 16 <= raw_cx_big <= 128 else 32
            cy_big = raw_cy_big if 16 <= raw_cy_big <= 128 else 32

            h_small = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, cx_sm, cy_sm, _LR_LOADFROMFILE)
            if not h_small and (cx_sm, cy_sm) != (16, 16):
                h_small = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, 16, 16, _LR_LOADFROMFILE)
            h_big = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, cx_big, cy_big, _LR_LOADFROMFILE)
            if not h_big and (cx_big, cy_big) != (32, 32):
                h_big = user32.LoadImageW(None, str(ico_path), _IMAGE_ICON, 32, 32, _LR_LOADFROMFILE)
            new_handles = [int(h) for h in (h_small, h_big) if h]

            targets = [hwnd]
            try:
                owner = int(user32.GetWindow(hwnd, _GW_OWNER) or 0)
                if owner and owner not in targets:
                    targets.append(owner)
            except Exception:  # noqa: BLE001
                pass

            def _apply_win32_icons() -> bool:
                ok_any = False
                for target_hwnd in targets:
                    if h_small:
                        if _send_message_timeout(user32, target_hwnd, _WM_SETICON, _ICON_SMALL, h_small, timeout_ms=500):
                            ok_any = True
                        set_class_long(target_hwnd, _GCLP_HICONSM, h_small)
                    if h_big:
                        if _send_message_timeout(user32, target_hwnd, _WM_SETICON, _ICON_BIG, h_big, timeout_ms=500):
                            ok_any = True
                        set_class_long(target_hwnd, _GCLP_HICON, h_big)
                return ok_any

            if new_handles:
                old = list(icon_holders)
                icon_holders[:] = new_handles
                for old_h in old:
                    try:
                        user32.DestroyIcon(old_h)
                    except Exception:  # noqa: BLE001
                        pass

            native = getattr(window, "native", None)
            if native is not None:
                ico_str = str(ico_path)

                def _set_native_icon() -> None:
                    import System.Drawing  # type: ignore[import-not-found]

                    try:
                        native.Icon = System.Drawing.Icon(ico_str, cx_big, cy_big)
                    except Exception:  # noqa: BLE001
                        native.Icon = System.Drawing.Icon(ico_str)
                    if hasattr(native, "ShowIcon"):
                        native.ShowIcon = True
                    # Re-apply Win32 ICON_SMALL/ICON_BIG after WinForms sets native.Icon so the crisp micro layer is preserved.
                    if new_handles and all(h in icon_holders for h in new_handles):
                        _apply_win32_icons()

                if _begin_invoke_winforms(native, _set_native_icon):
                    applied = True

            msg_ok = _apply_win32_icons()
            if new_handles and msg_ok:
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
        dwm_targets = [hwnd]
        try:
            owner = int(ctypes.windll.user32.GetWindow(hwnd, _GW_OWNER) or 0)
            if owner and owner not in dwm_targets:
                dwm_targets.append(owner)
        except Exception:  # noqa: BLE001
            pass
        for target_hwnd in dwm_targets:
            for attr in (_DWMWA_USE_IMMERSIVE_DARK_MODE, _DWMWA_USE_IMMERSIVE_DARK_MODE_LEGACY):
                res = dwmapi.DwmSetWindowAttribute(target_hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
                if res == 0:
                    applied = True
                    break
    except Exception as exc:  # noqa: BLE001
        logger.debug("Win32 DWM dark titlebar failed: %s", exc)
    return applied


class DesktopJsApi:
    """Minimal native Windows bridge exposed as `window.pywebview.api`."""

    def __init__(self, *, allowed_roots: tuple[Path, ...] = ()) -> None:
        self._window: Any = None
        self._allowed_roots: tuple[Path, ...] = tuple(Path(r).resolve() for r in allowed_roots)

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
        try:
            if not self._allowed_roots:
                return False
            target = validate_explorer_path(path, self._allowed_roots)
            res = open_path_in_explorer(target)
            return bool(res.get("ok"))
        except Exception as exc:  # noqa: BLE001
            logger.warning("reveal_path failed for %s: %s", path, exc)
            return False


def _has_console_window() -> bool:
    """Return True if the current Windows process has an attached console window."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.kernel32.GetConsoleWindow())
    except Exception:  # noqa: BLE001
        return False


def _show_error_dialog(title: str, message: str) -> None:
    """Display a native Windows error dialog without importing tkinter."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.user32.MessageBoxW(None, str(message), str(title), 0x10)
    except Exception:  # noqa: BLE001
        pass


def launch_ui_v2(
    *,
    db_path: str = "netdoctor.db",
    logs_dir: str = "logs",
    configs_dir: str = "configs",
    lists_dir: str = "lists",
    bin_dir: str = "bin",
    headless_check: bool = False,
    minimized: bool = False,
    autostart: bool = False,
    auto_start_stack: bool = False,
    replace_pid: int | None = None,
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

    mutex_handle: Any = None
    acquired = False
    if sys.platform == "win32" or replace_pid is not None:
        acquired, mutex_handle = acquire_single_instance_mutex()
        if not acquired and replace_pid is not None:
            deadline = time.monotonic() + 2.5
            while not acquired and time.monotonic() < deadline:
                time.sleep(0.15)
                acquired, mutex_handle = acquire_single_instance_mutex()
    else:
        acquired, mutex_handle = acquire_single_instance_mutex()
    if not acquired:
        activated = False
        if not minimized:
            activated = bool(activate_existing_instance())
        return {"already_running": True, "activated": activated}

    mutex_released = {"done": False}
    teardown_lock = threading.Lock()
    services_stopped = {"done": False}
    teardown_thread_ref: dict[str, threading.Thread | None] = {"t": None}

    def _release_mutex_once() -> None:
        if mutex_released["done"]:
            return
        mutex_released["done"] = True
        try:
            release_single_instance_mutex(mutex_handle)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to release single-instance mutex: %s", exc, exc_info=True)

    def _stop_engine_once() -> None:
        with teardown_lock:
            if services_stopped["done"]:
                return
            services_stopped["done"] = True
        try:
            engine.stop_services()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to stop engine services during exit: %s", exc, exc_info=True)

    def _fallback_to_browser(exc: Exception) -> dict[str, Any] | None:
        logger.warning(
            "UI v2 (pywebview/WebView2) unavailable (%s); falling back to system browser or native error dialog.",
            exc,
        )
        effective_dist = Path(dist_dir) if dist_dir is not None else DEFAULT_DIST_DIR
        try:
            fb_server = ApiServerThread(engine, dist_dir=effective_dist)
            fb_server.start()
            url = f"{fb_server.url}/"
            opened = False
            try:
                opened = bool(webbrowser.open(url))
            except Exception as b_exc:  # noqa: BLE001
                logger.warning("Failed to open UI v2 in system browser: %s", b_exc)
            if opened:
                logger.info("Opened UI v2 in system browser at %s", fb_server.url)
                stop_event = threading.Event()
                fb_tray: NetdoctorTrayIcon | None = None

                def _fb_show() -> None:
                    try:
                        webbrowser.open(url)
                    except Exception as open_exc:  # noqa: BLE001
                        logger.warning("Failed to reopen UI v2 in system browser: %s", open_exc)

                def _fb_toggle() -> None:
                    def _work() -> None:
                        try:
                            snap = engine.get_status_snapshot()
                            if snap.get("running"):
                                engine.stop_services()
                            else:
                                engine.start_autopilot(force=True)
                            fb_server.ctx.notify_status_changed()
                        except Exception as t_exc:  # noqa: BLE001
                            logger.warning("Tray toggle protection failed: %s", t_exc)

                    threading.Thread(target=_work, daemon=True).start()

                def _fb_rotate() -> None:
                    def _work() -> None:
                        try:
                            engine.rotate_vpn_node()
                            fb_server.ctx.notify_status_changed()
                        except Exception as r_exc:  # noqa: BLE001
                            logger.warning("Tray rotate VPN failed: %s", r_exc)

                    threading.Thread(target=_work, daemon=True).start()

                def _fb_flush_dns() -> None:
                    def _work() -> None:
                        try:
                            engine.flush_windows_dns_cache()
                        except Exception as f_exc:  # noqa: BLE001
                            logger.warning("Tray flush DNS failed: %s", f_exc)

                    threading.Thread(target=_work, daemon=True).start()

                def _fb_sync_tray_loop(tray_obj: NetdoctorTrayIcon) -> None:
                    last_key: tuple[str, str, bool] | None = None
                    while not stop_event.is_set():
                        try:
                            snap = engine.get_status_snapshot()
                            state, tip = _tray_state_from_snapshot(snap)
                            light_theme = is_windows_taskbar_light()
                            key = (state, tip, light_theme)
                            if key != last_key:
                                tray_obj.set_icon_state(state, light_theme=light_theme)
                                tray_obj.update_tooltip(tip)
                                last_key = key
                        except Exception as s_exc:  # noqa: BLE001
                            logger.debug("Tray state sync skipped: %s", s_exc)
                        stop_event.wait(2.0)

                try:
                    ico_path = Path(__file__).resolve().parent.parent / APP_ICON_FILENAME
                    cand_tray = NetdoctorTrayIcon(
                        on_show=_fb_show,
                        on_toggle_protection=_fb_toggle,
                        on_rotate_vpn=_fb_rotate,
                        on_flush_dns=_fb_flush_dns,
                        on_exit=stop_event.set,
                        icon_path=ico_path,
                    )
                    cand_tray.start()
                    if cand_tray.is_running and cand_tray.icon_added:
                        fb_tray = cand_tray
                        threading.Thread(
                            target=_fb_sync_tray_loop,
                            args=(fb_tray,),
                            name="netdoctor-browser-tray-sync",
                            daemon=True,
                        ).start()
                    else:
                        try:
                            cand_tray.stop()
                        except Exception as st_exc:  # noqa: BLE001
                            logger.debug("Fallback tray stop failed: %s", st_exc)
                except Exception as tr_exc:  # noqa: BLE001
                    logger.warning("Tray icon disabled for browser fallback: %s", tr_exc, exc_info=True)

                try:
                    while not stop_event.wait(0.5):
                        pass
                except KeyboardInterrupt:
                    stop_event.set()
                finally:
                    stop_event.set()
                    if fb_tray is not None:
                        try:
                            fb_tray.stop()
                        except Exception as st_exc:  # noqa: BLE001
                            logger.debug("Fallback tray stop failed: %s", st_exc)
                    try:
                        fb_server.stop()
                    except Exception as srv_exc:  # noqa: BLE001
                        logger.warning("Fallback server stop failed: %s", srv_exc, exc_info=True)
                    _stop_engine_once()
                return {"fallback": "browser", "url": fb_server.url}
            try:
                fb_server.stop()
            except Exception as srv_exc:  # noqa: BLE001
                logger.warning("Fallback server stop failed: %s", srv_exc, exc_info=True)
        except Exception as s_exc:  # noqa: BLE001
            logger.warning("Failed to start browser fallback server: %s", s_exc)
        finally:
            _release_mutex_once()
        _show_error_dialog(
            APP_TITLE,
            "Не удалось открыть окно WebView2.\n"
            "Установите Microsoft Edge WebView2 Runtime и повторите запуск.\n\n"
            f"Подробности: {exc}",
        )
        return {"fallback": "dialog", "error": str(exc)}

    if not is_webview2_runtime_installed():
        msg = "Microsoft Edge WebView2 Runtime not found in Windows registry; falling back to system browser."
        logger.warning(msg)
        exc = RuntimeError("Microsoft Edge WebView2 Runtime is not installed")
        if allow_legacy_fallback:
            return _fallback_to_browser(exc)
        _release_mutex_once()
        raise exc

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
    effective_minimized = bool(minimized or (autostart and stored_start_minimized))
    effective_auto_start = bool(auto_start_stack or stored_auto_start_prot)

    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("vo1okon.Tako.UI")
        except Exception as exc:  # noqa: BLE001
            logger.debug("SetCurrentProcessExplicitAppUserModelID failed: %s", exc)

    try:
        import webview
    except Exception as exc:  # noqa: BLE001
        if allow_legacy_fallback:
            return _fallback_to_browser(exc)
        _release_mutex_once()
        raise

    dev_url = os.environ.get("NETDOCTOR_UI_DEV_URL", "").strip()
    server = ApiServerThread(
        engine,
        dist_dir=dist_dir or DEFAULT_DIST_DIR,
        dev_cors=bool(dev_url),
    )
    server.start(timeout=5.0)
    logger.info("ui_v2: api_ready url=%s", server.url)

    if dev_url:
        sep = "&" if "?" in dev_url else "?"
        qs = urllib.parse.urlencode({"api": server.url, "token": server.token})
        target_url = f"{dev_url}{sep}{qs}"
    else:
        target_url = f"{server.url}/"

    storage_dir = Path(engine.db_path).resolve().parent / "webview2_profile"
    storage_dir.mkdir(parents=True, exist_ok=True)

    js_api = DesktopJsApi(
        allowed_roots=(
            Path(engine.db_path).resolve().parent,
            Path(engine.logs_dir).resolve(),
            Path(engine.configs_dir).resolve(),
        )
    )
    exiting = {"flag": False}
    window_ref: dict[str, Any] = {"win": None}
    tray_ref: dict[str, NetdoctorTrayIcon | None] = {"tray": None}
    icon_holders: list[int] = []
    process_failed_ids: set[int] = set()
    process_failed_handlers: list[Any] = []
    chrome_lock = threading.Lock()
    chrome_state = {"scheduled": False, "applied": False}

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
        if win is None or exiting["flag"]:
            return
        native = getattr(win, "native", None)
        invoked_winforms = False
        if native is not None:

            def _do_show() -> None:
                try:
                    import System.Windows.Forms  # type: ignore[import-not-found]

                    native.Show()
                    native.WindowState = System.Windows.Forms.FormWindowState.Normal
                    if hasattr(native, "BringToFront"):
                        native.BringToFront()
                    prev_top = bool(getattr(native, "TopMost", False))
                    native.TopMost = True
                    native.Activate()
                    native.TopMost = prev_top
                    if hasattr(native, "ShowIcon"):
                        native.ShowIcon = True
                    _refresh_webview2_surface(native)
                    _attach_webview2_process_failed_handler(
                        native,
                        process_failed_ids,
                        process_failed_handlers,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.debug("WinForms async show failed: %s", exc)

            invoked_winforms = _begin_invoke_winforms(native, _do_show)

        # Only use direct Win32 ShowWindowAsync when WinForms UI marshaling is unavailable.
        if not invoked_winforms and sys.platform == "win32":
            hwnd = _resolve_win32_hwnd(win, APP_TITLE)
            if hwnd:
                try:
                    user32 = ctypes.windll.user32
                    user32.ShowWindowAsync.argtypes = [wintypes.HWND, ctypes.c_int]
                    user32.ShowWindowAsync.restype = wintypes.BOOL
                    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
                    user32.SetForegroundWindow.restype = wintypes.BOOL
                    user32.ShowWindowAsync(hwnd, _SW_RESTORE)
                    user32.SetForegroundWindow(hwnd)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Win32 show/foreground failed: %s", exc)

        if not chrome_state["applied"]:
            _apply_chrome_async()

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

        def _teardown() -> None:
            _stop_engine_once()
            tray = tray_ref["tray"]
            if tray is not None:
                try:
                    tray.stop()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Tray stop failed during exit teardown: %s", exc)
            try:
                server.stop()
            except Exception as exc:  # noqa: BLE001
                logger.debug("Server stop failed during exit teardown: %s", exc)

        teardown_thread = threading.Thread(target=_teardown, name="netdoctor-exit-teardown", daemon=True)
        teardown_thread_ref["t"] = teardown_thread
        teardown_thread.start()

        win = window_ref["win"]
        if win is not None:
            native = getattr(win, "native", None)
            invoked = False
            if native is not None:
                invoked = _begin_invoke_winforms(native, lambda: native.Close())
            if not invoked and sys.platform == "win32":
                hwnd = _resolve_win32_hwnd(win, APP_TITLE)
                if hwnd:
                    try:
                        user32 = ctypes.windll.user32
                        user32.PostMessageW.argtypes = [
                            wintypes.HWND,
                            wintypes.UINT,
                            wintypes.WPARAM,
                            wintypes.LPARAM,
                        ]
                        user32.PostMessageW.restype = wintypes.BOOL
                        user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Win32 PostMessageW(WM_CLOSE) failed: %s", exc)

    window = webview.create_window(
        APP_TITLE,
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
    logger.info("ui_v2: window_created")

    def _on_closing() -> bool:
        minimize_to_tray = True
        try:
            _st = Storage(engine.db_path)
            try:
                minimize_to_tray = _st.get_setting("minimize_to_tray", "1") != "0"
            finally:
                _st.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to read minimize_to_tray: %s", exc)
        return _handle_window_closing(
            window,
            tray_ref["tray"],
            exiting=exiting["flag"],
            minimize_to_tray=minimize_to_tray,
            exit_app=_exit_app,
            title=APP_TITLE,
        )

    window.events.closing += _on_closing

    def _apply_chrome_async() -> None:
        with chrome_lock:
            if chrome_state["applied"] or chrome_state["scheduled"] or exiting["flag"]:
                return
            chrome_state["scheduled"] = True

        def _worker() -> None:
            try:
                time.sleep(0.2)
                if exiting["flag"]:
                    return
                ok = _apply_win32_window_chrome(window, APP_TITLE, icon_holders)
                if not ok:
                    time.sleep(0.15)
                    if exiting["flag"]:
                        return
                    ok = _apply_win32_window_chrome(window, APP_TITLE, icon_holders)
                if ok:
                    with chrome_lock:
                        chrome_state["applied"] = True
                    logger.info("ui_v2: icon_applied")
            finally:
                with chrome_lock:
                    chrome_state["scheduled"] = False

        threading.Thread(target=_worker, name="netdoctor-icon-apply", daemon=True).start()

    def _on_shown() -> None:
        logger.info("ui_v2: shown")
        _apply_chrome_async()
        if not effective_minimized:
            _show_window()

    def _on_loaded() -> None:
        _apply_chrome_async()
        native = getattr(window, "native", None)
        if native is not None:
            _begin_invoke_winforms(
                native,
                lambda: _attach_webview2_process_failed_handler(
                    native,
                    process_failed_ids,
                    process_failed_handlers,
                ),
            )

    window.events.shown += _on_shown
    window.events.loaded += _on_loaded

    def _sync_tray_state_loop(tray: NetdoctorTrayIcon) -> None:
        last_key: tuple[str, str, bool] | None = None
        while not exiting["flag"]:
            try:
                snap = engine.get_fast_status_snapshot()
                state, tip = _tray_state_from_snapshot(snap)
                light_theme = is_windows_taskbar_light()
                key = (state, tip, light_theme)
                if key != last_key:
                    tray.set_icon_state(state, light_theme=light_theme)
                    tray.update_tooltip(tip)
                    last_key = key
            except Exception as exc:  # noqa: BLE001
                logger.debug("Tray state sync skipped: %s", exc)
            time.sleep(2.0)

    def _init_tray() -> None:
        if exiting["flag"]:
            return
        try:
            ico_path = Path(__file__).resolve().parent.parent / APP_ICON_FILENAME
            tray = NetdoctorTrayIcon(
                on_show=_show_window,
                on_toggle_protection=_toggle_protection,
                on_rotate_vpn=_rotate_vpn,
                on_flush_dns=_flush_dns,
                on_exit=_exit_app,
                icon_path=ico_path,
            )
            tray.start()
            if exiting["flag"]:
                try:
                    tray.stop()
                except Exception:  # noqa: BLE001
                    pass
                return
            if tray.is_running:
                tray_ref["tray"] = tray
                threading.Thread(
                    target=_sync_tray_state_loop,
                    args=(tray,),
                    name="netdoctor-tray-sync",
                    daemon=True,
                ).start()
                if tray.icon_added:
                    logger.info("ui_v2: tray_started")
                else:
                    logger.info("ui_v2: tray_started (icon_retry_pending)")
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

    threading.Thread(target=_init_tray, name="netdoctor-tray-init", daemon=True).start()

    if effective_auto_start:
        threading.Thread(
            target=lambda: (engine.start_autopilot(force=True), server.ctx.notify_status_changed()),
            daemon=True,
        ).start()

    def _init_first_run_dns() -> None:
        try:
            engine.schedule_first_run_dns_pick(on_done=server.ctx.notify_status_changed)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to schedule first-run DNS auto-pick: %s", exc)

    threading.Thread(target=_init_first_run_dns, name="netdoctor-dns-pick-init", daemon=True).start()

    logger.info("ui_v2: webview_starting storage_path=%s", storage_dir)
    fallback_exc: Exception | None = None
    try:
        webview.start(gui="edgechromium", storage_path=str(storage_dir), debug=bool(dev_url))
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
            except Exception as exc:  # noqa: BLE001
                logger.debug("Tray stop failed in finally: %s", exc)
        try:
            server.stop()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Server stop failed in finally: %s", exc)
        _destroy_icons()
        if fallback_exc is None:
            teardown_thread = teardown_thread_ref["t"]
            if teardown_thread is not None:
                teardown_thread.join(timeout=15.0)
                if teardown_thread.is_alive():
                    logger.warning("Timed out waiting for exit teardown thread to finish.")
            _stop_engine_once()
            _release_mutex_once()
    if fallback_exc is not None:
        return _fallback_to_browser(fallback_exc)
    return None


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `netdoctor-gui` / `python -m netdoctor.ui_v2.launcher`."""
    import json
    from netdoctor.core.engine import elevate_gui
    from netdoctor.paths import resolve_app_paths
    from netdoctor.selector import _is_admin
    from netdoctor.tray import terminate_pid_gracefully

    parser = argparse.ArgumentParser(description="Launch Tako desktop control panel")
    parser.add_argument("--db", default="netdoctor.db")
    parser.add_argument("--logs-dir", default="logs")
    parser.add_argument("--configs-dir", default="configs")
    parser.add_argument("--lists-dir", default="lists")
    parser.add_argument("--bin-dir", default="bin")
    parser.add_argument("--headless-check", action="store_true")
    parser.add_argument("--minimized", action="store_true")
    parser.add_argument("--tray", action="store_true")
    parser.add_argument("--autostart", action="store_true")
    parser.add_argument("--auto-start", action="store_true")
    parser.add_argument("--replace-pid", type=int, default=None)
    parser.add_argument("--no-elevate", action="store_true")
    args = parser.parse_args(argv)

    req_minimized = bool(args.minimized or args.tray)

    if args.headless_check:
        snap = launch_ui_v2(
            db_path=args.db,
            logs_dir=args.logs_dir,
            configs_dir=args.configs_dir,
            lists_dir=args.lists_dir,
            bin_dir=args.bin_dir,
            headless_check=True,
            minimized=req_minimized,
            autostart=bool(args.autostart),
            auto_start_stack=args.auto_start,
        )
        print(json.dumps(snap, indent=2, ensure_ascii=False))
        return 0

    if sys.platform == "win32" and args.replace_pid is None and is_single_instance_running():
        if not req_minimized:
            activate_existing_instance()
        return 0

    app_paths = resolve_app_paths(
        db_path=args.db,
        configs_dir=args.configs_dir,
        lists_dir=args.lists_dir,
        logs_dir=args.logs_dir,
        bin_dir=args.bin_dir,
    )
    if sys.platform == "win32" and not args.no_elevate and not _is_admin():
        res = elevate_gui(
            db_path=app_paths.db_path,
            configs_dir=app_paths.configs_dir,
            lists_dir=app_paths.lists_dir,
            logs_dir=app_paths.logs_dir,
            working_dir=app_paths.root,
            bin_dir=app_paths.bin_dir,
            replace_pid=args.replace_pid,
            auto_start=args.auto_start,
            autostart=bool(args.autostart),
            minimized=req_minimized,
        )
        if res.get("ok") or res.get("cancelled"):
            return 0
        _show_error_dialog(APP_TITLE, f"Не удалось запустить от имени администратора: {res.get('error')}")
        return 1

    if args.replace_pid is not None:
        terminate_pid_gracefully(args.replace_pid)

    launch_ui_v2(
        db_path=str(app_paths.db_path),
        logs_dir=str(app_paths.logs_dir),
        configs_dir=str(app_paths.configs_dir),
        lists_dir=str(app_paths.lists_dir),
        bin_dir=str(app_paths.bin_dir),
        headless_check=False,
        minimized=req_minimized,
        autostart=bool(args.autostart),
        auto_start_stack=args.auto_start,
        replace_pid=args.replace_pid,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
