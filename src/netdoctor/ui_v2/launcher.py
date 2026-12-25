"""pywebview (Edge WebView2) desktop launcher wired to local FastAPI/WS API and Win32 tray."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from netdoctor.api.server import ApiServerThread, DEFAULT_DIST_DIR
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.paths import hidden_subprocess_kwargs
from netdoctor.tray import NetdoctorTrayIcon

logger = logging.getLogger(__name__)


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

    import webview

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

    def _show_window() -> None:
        win = window_ref["win"]
        if win is None:
            return
        try:
            win.show()
            win.restore()
        except Exception:  # noqa: BLE001
            pass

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
        hidden=bool(minimized),
    )
    window_ref["win"] = window
    js_api.attach_window(window)

    def _on_closing() -> bool:
        if exiting["flag"]:
            return True
        if tray_ref["tray"] is not None:
            try:
                window.hide()
                return False
            except Exception:  # noqa: BLE001
                return True
        _exit_app()
        return True

    window.events.closing += _on_closing

    try:
        tray = NetdoctorTrayIcon(
            on_show=_show_window,
            on_toggle_protection=_toggle_protection,
            on_rotate_vpn=_rotate_vpn,
            on_flush_dns=_flush_dns,
            on_exit=_exit_app,
        )
        tray.start()
        tray_ref["tray"] = tray
    except Exception as exc:  # noqa: BLE001
        logger.debug("Tray icon disabled for UI v2: %s", exc)
        tray_ref["tray"] = None

    if auto_start_stack:
        threading.Thread(
            target=lambda: (engine.start_autopilot(force=True), server.ctx.notify_status_changed()),
            daemon=True,
        ).start()

    try:
        webview.start(gui="edgechromium", debug=bool(dev_url))
    finally:
        exiting["flag"] = True
        tray = tray_ref["tray"]
        if tray is not None:
            try:
                tray.stop()
            except Exception:  # noqa: BLE001
                pass
        server.stop()
    return None
