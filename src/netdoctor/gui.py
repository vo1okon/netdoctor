"""Modern, user-friendly ZAPRET // NETDOCTOR desktop GUI built with clear visual hierarchy."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
from datetime import datetime
import gc
import json
import logging
import math
import os
import queue
import re
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
import traceback
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from netdoctor import __version__
from netdoctor.config_gen import parse_process_list
from netdoctor.core.engine import NetdoctorEngine, elevate_gui, merge_domain_and_live_rows
from netdoctor.core.services import get_atomic_cluster_domains
from netdoctor.hang_watchdog import UiHangWatchdog
from netdoctor.orchestrators import is_filtered_dns_server, is_smartdns_server
from netdoctor.paths import resolve_workspace_root
from netdoctor.supervisor import _is_admin
from netdoctor.tray import (
    NetdoctorTrayIcon,
    acquire_single_instance_mutex,
    release_single_instance_mutex,
    terminate_pid_gracefully,
    write_app_icon,
)
from netdoctor.updater import GITHUB_REPO_URL, find_missing_python_deps, is_newer_version
from netdoctor.ui.tab_dns import build_dns_tab
from netdoctor.ui.tab_home import build_home_tab, dismiss_onboarding
from netdoctor.ui.tab_logs import build_logs_tab
from netdoctor.ui.tab_monitor import (
    build_conns_subview,
    build_inspector,
    build_monitor_tab,
    render_bundles_subview,
)
from netdoctor.ui.tab_presets import build_presets_tab
from netdoctor.ui.tab_settings import build_settings_tab
from netdoctor.ui.tab_vpn import build_vpn_tab, sync_telegram_mode_ui
from netdoctor.ui.theme import (
    ACCENT,
    BG,
    BORDER,
    BORDER_LIGHT,
    CARD,
    CARD_ACTIVE,
    CARD_ALT,
    CONN_COLUMNS,
    CYAN_BORDER,
    DARK_PALETTE,
    DIM,
    DOMAIN_COLUMNS,
    ERR,
    ERR_BG,
    ERR_BTN,
    ERR_BTN_HOVER,
    ERR_TEXT,
    FG,
    FG_SOFT,
    FONT_H2,
    FONT_HERO,
    FONT_MICRO,
    FONT_MONO,
    FONT_MONO_S,
    FONT_SMALL,
    FONT_SMALL_B,
    FONT_TITLE,
    FONT_UI,
    FONT_UI_B,
    HEADER_BG,
    INFO_BG,
    INPUT,
    INPUT_HOVER,
    LAVENDER,
    LAVENDER_DARK,
    LAVENDER_HOVER,
    LAYER_FILTER_LABELS,
    LAYER_FILTERS,
    LIGHT_PALETTE,
    LOG_FILES,
    MUTED,
    OK,
    OK_BG,
    OK_BTN,
    OK_BTN_HOVER,
    OK_TEXT,
    OVERRIDE_LAYER_HINTS,
    OVERRIDE_LAYERS,
    PILL_ACTIVE_BG,
    PILL_ACTIVE_BORDER,
    PRESET_COLUMNS,
    PRIMARY_BG,
    PRIMARY_HOVER,
    PROCESS_LEDS,
    PURPLE,
    PURPLE_BG,
    SELECT_BG,
    SERVICE_ACTIONS,
    SIDEBAR_BG,
    VERDICT_EXPLANATIONS,
    VPN_MODE_AUTO_LABEL,
    VPN_MODE_PRIORITY_LABEL,
    WARN,
    WARN_BG,
    WARN_BTN,
    WARN_BTN_HOVER,
    WARN_TEXT,
    _num,
    conn_iid,
    detect_log_alert,
    dumps_pretty,
    format_probe_lines,
    format_updated,
    lerp_hex,
    normalize_domain,
    row_iid,
    row_matches,
    row_tag,
    strip_ansi,
    verdict_human_label,
)
from netdoctor.ui.widgets import (
    ActivityBar,
    AnimatedToggle,
    HoverTooltip,
    LiveSparklineCanvas,
    RoundedButton,
    RoundedCard,
    draw_rounded_rect,
)
from netdoctor.vpn import (
    CLEAN_EGRESS_PROBE_VERSION,
    is_ai_ru_tainted,
    is_auto_select_node,
    is_egress_ru_tainted,
    is_placeholder_node,
)

GuiBackend = NetdoctorEngine


def format_connection_route_display(conn: dict[str, Any]) -> str:
    """Return effective display route for active connection, preferring 'dpi' over raw 'direct'."""
    eff = str(conn.get("effective_layer") or "").strip()
    raw_route = str(conn.get("route_display") or "").strip()
    layer = str(conn.get("layer") or conn.get("outbound") or "").strip()
    if eff:
        if eff.lower() == "dpi":
            return "dpi"
        if raw_route and raw_route.lower() not in ("direct", "direct-out"):
            return raw_route
        return eff
    if raw_route and not (raw_route.lower() in ("direct", "direct-out") and layer.lower() == "dpi"):
        return raw_route
    return layer or "direct"


class NetdoctorController:
    """Controller bridging GUI actions and the underlying netdoctor storage/config/supervisor API."""

    def __init__(
        self,
        db_path: str | Path = "netdoctor.db",
        configs_dir: str | Path = "configs",
        lists_dir: str | Path = "lists",
        logs_dir: str | Path = "logs",
        bin_dir: str | Path = "bin",
    ) -> None:
        self.db_path = Path(db_path)
        self.configs_dir = Path(configs_dir)
        self.lists_dir = Path(lists_dir)
        self.logs_dir = Path(logs_dir)
        self.bin_dir = Path(bin_dir)
        self.backend = NetdoctorEngine(
            db_path=self.db_path,
            configs_dir=self.configs_dir,
            lists_dir=self.lists_dir,
            logs_dir=self.logs_dir,
            bin_dir=self.bin_dir,
        )

    def get_status_snapshot(self) -> dict[str, Any]:
        return self.backend.get_status_snapshot()

    def trigger_apply_configs(self) -> dict[str, Any]:
        return self.backend.trigger_apply_configs()

    def force_apply_pending_changes(self, iface: int | None = None) -> dict[str, Any]:
        return self.backend.force_apply_pending_changes(iface=iface)

    def trigger_stop(self) -> list[str]:
        return self.backend.stop_services()


def _safe_stop_tray(tray_obj: Any) -> None:
    try:
        tray_obj.stop()
    except Exception:  # noqa: BLE001
        pass


def format_clean_egress_status(node: dict[str, Any] | None) -> tuple[str, str]:
    """Return `(short_status, detail_reason)` describing a VPN node's Gemini / clean_egress result."""
    if not isinstance(node, dict):
        return "AI не проверен", ""
    tcaps = node.get("target_caps") if isinstance(node.get("target_caps"), dict) else {}
    clean_val = node.get("clean_egress")
    if clean_val is None:
        clean_val = tcaps.get("clean_egress")
    raw_reason = str(node.get("clean_egress_reason") or tcaps.get("clean_egress_reason") or "").strip()
    try:
        probe_v = int(tcaps.get("clean_egress_probe_v") or 0)
    except (TypeError, ValueError):
        probe_v = 0
    if raw_reason.startswith("gemini_google_geo="):
        cc = raw_reason.split("=", 1)[1].strip().upper()
        reason_lbl = f"Google GeoIP={cc}"
    elif raw_reason.startswith("gemini_http_"):
        reason_lbl = f"HTTP {raw_reason.removeprefix('gemini_http_')}"
    elif raw_reason == "gemini_sorry_captcha":
        reason_lbl = "капча /sorry"
    elif raw_reason == "gemini_unavailable_redirect":
        reason_lbl = "геоблок редирект"
    elif raw_reason == "gemini_region_blocked":
        reason_lbl = "регион недоступен"
    elif raw_reason == "gemini_unverified":
        reason_lbl = "vXmutd не найден"
    elif raw_reason == "egress_geo=RU":
        reason_lbl = "RU-выход"
    elif raw_reason.startswith("gemini_ok(") and raw_reason.endswith(")"):
        cc = raw_reason[len("gemini_ok("):-1].strip().upper()
        reason_lbl = f"vXmutd={cc}" if cc else ""
    elif raw_reason.startswith("gemini_ok"):
        reason_lbl = ""
    elif raw_reason.startswith("gemini_err:"):
        reason_lbl = raw_reason.removeprefix("gemini_err:")
    else:
        reason_lbl = raw_reason

    if clean_val is False or is_ai_ru_tainted(node):
        return "AI блок", reason_lbl or ("RU-выход" if is_egress_ru_tainted(node) else "капча/геоблок")
    if clean_val is True:
        if probe_v >= CLEAN_EGRESS_PROBE_VERSION or raw_reason.startswith("gemini_ok("):
            return "Gemini OK", reason_lbl
        return "AI не проверен", "требуется перепроверка"
    return "AI не проверен", reason_lbl


def format_active_route_header(snap: dict[str, Any]) -> str:
    """Format compact 2-line header displaying both MAIN (`vpn-select`) and AI (`vpn-ai`) roles."""
    vpn_orch = (snap.get("orchestrators") or {}).get("vpn") or {}
    vpn_policy = snap.get("vpn_policy") or {}
    nodes_list = snap.get("vpn_nodes") or []

    def _find_node(tag: str, flag_key: str) -> dict[str, Any] | None:
        return next(
            (n for n in nodes_list if isinstance(n, dict) and (n.get(flag_key) or (tag and n.get("tag") == tag))),
            None,
        )

    main_tag = str(vpn_orch.get("best_node") or "").strip()
    main_node = _find_node(main_tag, "is_active")
    if not main_tag and isinstance(main_node, dict):
        main_tag = str(main_node.get("tag") or "").strip()
    main_mode = "вручную" if str(vpn_policy.get("mode") or vpn_orch.get("selection_mode") or "auto") == "priority" else "авто"
    main_geo = str((main_node or {}).get("effective_geo") or (main_node or {}).get("egress_country") or "—")
    main_ping = (main_node or {}).get("ping_ms") if (isinstance(main_node, dict) and main_node.get("ping_ms") is not None) else vpn_orch.get("best_ping_ms")
    main_ping_txt = f"{int(round(float(main_ping)))} ms" if isinstance(main_ping, (int, float)) else "—"

    ai_pref = str(vpn_policy.get("ai_node") or "").strip()
    ai_tag = str(vpn_orch.get("ai_node") or ai_pref or "").strip()
    ai_node = _find_node(ai_tag, "is_ai_active")
    if not ai_tag and isinstance(ai_node, dict):
        ai_tag = str(ai_node.get("tag") or "").strip()
    ai_mode = "вручную" if (ai_pref or str(vpn_orch.get("ai_mode") or "") == "manual") else "авто"
    ai_geo = str((ai_node or {}).get("effective_geo") or (ai_node or {}).get("egress_country") or "—")
    ai_status, ai_reason = format_clean_egress_status(ai_node)
    ai_clean_txt = f"{ai_status} ({ai_reason})" if ai_reason else ai_status
    if ai_mode == "авто" and ai_status != "Gemini OK":
        ai_mode = "авто • фолбэк"

    main_line = f"Main: {main_tag or '—'} [{main_mode}] | {main_geo} | {main_ping_txt}"
    ai_line = f"AI: {ai_tag or '—'} [{ai_mode}] | {ai_geo} | {ai_clean_txt}"
    return f"{main_line}\n{ai_line}"


def classify_vpn_node_display(
    node: dict[str, Any],
    *,
    is_active: bool = False,
    is_ai_active: bool = False,
) -> tuple[str, str, int]:
    """Return `(health_txt, row_tag, sort_tier)` separating VPN liveness from AI eligibility."""
    is_ph = bool(node["is_placeholder"]) if "is_placeholder" in node else is_placeholder_node(node)
    enabled = bool(node.get("enabled", True))
    cb_state = str(node.get("cb_state") or "closed")
    proto_ok = node.get("protocol_ok", True)
    consec_fails = int(node.get("consecutive_fails") or 0)
    last_err = str(node.get("last_error") or node.get("probe_result") or "").strip()
    eff_geo = str(node.get("effective_geo") or "").strip().upper()
    orig_reg = str(node.get("region") or "other").strip().upper()
    is_ru_exit = is_egress_ru_tainted(node) or orig_reg == "RU"
    active_tier = 0 if (is_active and is_ai_active) else (1 if is_active else (2 if is_ai_active else 3))

    if is_ph:
        return "ℹ Служебный (не сервер)", "muted", 5
    if not enabled:
        return "⏸ Отключён", "muted", 5
    if "bridge_unavailable" in last_err.lower():
        return "🟠 Мост Xray перезапускается", "warn", 4

    effective_alive = bool(node.get("alive") is True) or (
        (is_active or is_ai_active) and node.get("alive") is not False and node.get("ping_ms") is not None
    )
    if effective_alive:
        ai_st, ai_rsn = format_clean_egress_status(node)
        tcaps = node.get("target_caps") if isinstance(node.get("target_caps"), dict) else {}
        ai_blocked = is_ru_exit or node.get("clean_egress") is False or tcaps.get("clean_egress") is False
        if ai_st == "Gemini OK":
            ok_lbl = f"Gemini OK ({ai_rsn})" if ai_rsn else "Gemini OK"
            health_txt = f"🟢 Активен ({ok_lbl})" if is_active else f"🟢 {ok_lbl}"
        elif ai_blocked:
            reason_txt = ai_rsn or ("RU-выход" if is_ru_exit else "капча/геоблок")
            health_txt = (
                f"🟢 Активен • {ai_st} ({reason_txt})"
                if is_active
                else f"🟢 Доступен • {ai_st} ({reason_txt})"
            )
        elif ai_rsn:
            health_txt = f"🟢 Активен ({ai_st}: {ai_rsn})" if is_active else f"🟢 Доступен ({ai_st}: {ai_rsn})"
        else:
            health_txt = "🟢 Активен" if is_active else "🟢 Доступен"
        return health_txt, "ok", active_tier

    if cb_state == "open":
        if "x509" in last_err.lower() or "cert" in last_err.lower():
            short_err = last_err[:42] + ("…" if len(last_err) > 42 else "")
            return f"🔴 Мёртв ({short_err})", "bad", 6
        if not proto_ok:
            return "🔴 Мёртв / Карантин (block)", "bad", 6
        if "timeout" in last_err.lower():
            return "🔴 Мёртв / Карантин (таймаут)", "bad", 6
        return "🔴 Мёртв / Карантин", "bad", 6
    if cb_state == "half_open":
        return "🟡 Проверка восстановления", "warn", 4
    if "transient_timeout" in last_err.lower():
        return "🟡 Временный таймаут", "warn", 4
    if node.get("alive") is False or (consec_fails > 0 and node.get("alive") is not True):
        short_err = last_err[:28] if last_err and last_err != "ok" else "таймаут"
        return f"🔴 Недоступен ({short_err})", "bad", 6

    ai_st, ai_rsn = format_clean_egress_status(node)
    if ai_st == "Gemini OK":
        ok_lbl = f"Gemini OK ({ai_rsn})" if ai_rsn else "Gemini OK"
        return (f"🟢 Активен ({ok_lbl})" if is_active else f"🟢 {ok_lbl}"), "ok", active_tier
    if is_active or is_ai_active:
        return "🟢 Активен", "ok", active_tier
    tcaps = node.get("target_caps") if isinstance(node.get("target_caps"), dict) else {}
    ai_blocked = is_ru_exit or node.get("clean_egress") is False or tcaps.get("clean_egress") is False
    if ai_blocked:
        reason_txt = ai_rsn or ("RU-выход" if is_ru_exit else "капча/геоблок")
        return f"⚪ {ai_st} ({reason_txt})", "muted", 4
    if ai_rsn:
        return f"⚪ {ai_st} ({ai_rsn})", "muted", 4
    return f"⚪ {ai_st}", "muted", 4


def _ensure_windows_tcl_env() -> None:
    """Resolve non-ASCII Windows TCL_LIBRARY / TK_LIBRARY paths to 8.3 short paths.

    Prevents intermittent ``tk.TclError: couldn't read file ".../init.tcl"`` on
    repeated Tk root creations under Windows user profiles with non-ASCII chars.
    """
    gc.collect()
    if os.name != "nt":
        return
    tcl_root = Path(sys.base_prefix) / "tcl"
    if not tcl_root.is_dir():
        return
    try:
        get_short = ctypes.windll.kernel32.GetShortPathNameW
    except Exception:  # noqa: BLE001
        return

    def _to_short(p: Path) -> str:
        raw = str(p)
        buf = ctypes.create_unicode_buffer(32768)
        res = get_short(raw, buf, len(buf))
        return buf.value if res else raw

    for env_key, subdir in (("TCL_LIBRARY", "tcl8.6"), ("TK_LIBRARY", "tk8.6")):
        candidate = tcl_root / subdir
        if candidate.is_dir():
            os.environ[env_key] = _to_short(candidate)


class NetdoctorGuiApp(tk.Tk):
    """Modern, self-explanatory ZAPRET // NETDOCTOR desktop control panel.

    ``auto_start=False`` skips background refresh timers and initial snapshot loading
    (used in unit tests).
    """

    SNAPSHOT_INTERVAL_MS = 5000
    LOG_INTERVAL_MS = 2000
    REALTIME_INTERVAL_MS = 1500

    def __init__(
        self,
        backend: NetdoctorEngine | None = None,
        *,
        auto_start: bool = True,
        minimized: bool = False,
        auto_start_stack: bool = False,
        enable_tray: bool | None = None,
        release_mutex_cb: Callable[[], None] | None = None,
        reacquire_mutex_cb: Callable[[], bool] | None = None,
        db_path: str | Path = "netdoctor.db",
        configs_dir: str | Path = "configs",
        lists_dir: str | Path = "lists",
        logs_dir: str | Path = "logs",
        bin_dir: str | Path = "bin",
    ) -> None:
        _ensure_windows_tcl_env()
        super().__init__()
        self.backend = backend or NetdoctorEngine(
            db_path=db_path,
            configs_dir=configs_dir,
            lists_dir=lists_dir,
            logs_dir=logs_dir,
            bin_dir=bin_dir,
        )
        self.title(f"ZAPRET // NETDOCTOR v{__version__}")
        self.geometry("1280x840")
        self.minsize(1040, 700)
        self.configure(bg=BG)

        self.all_rows: list[dict[str, Any]] = []
        self._db_domain_rows: list[dict[str, Any]] = []
        self.rows_by_iid: dict[str, dict[str, Any]] = {}
        self.selected_row: dict[str, Any] | None = None
        self._inspector_sig: tuple[Any, ...] | None = None
        self.live_connections: list[dict[str, Any]] = []
        self.conns_by_iid: dict[str, dict[str, Any]] = {}
        self.selected_conn: dict[str, Any] | None = None
        self._last_conn_events: list[dict[str, Any]] | None = None
        self.conn_health_filter: str = "ALL"
        self.catalog: list[dict[str, Any]] = []
        self.dns_catalog: list[dict[str, Any]] = []
        self.active_dns_id: str = "cloudflare"
        self.dns_selection_mode: str = "auto"
        self.smartdns_enabled: bool = True
        self.smartdns_disabled_ids: set[str] = set()
        self.smartdns_summary: dict[str, Any] = {"enabled": True, "providers_count": 0, "domains_count": 0}
        self._smartdns_provider_vars: dict[str, tk.BooleanVar] = {}
        self._dns_signature = ""
        self._domain_filter_buttons: dict[str, tk.Button] = {}
        self._conn_filter_buttons: dict[str, tk.Button] = {}
        self._preset_filter_buttons: dict[str, tk.Button] = {}
        self._nav_items: dict[str, tuple[tk.Frame, tk.Frame, tk.Label, tk.Label, tk.Label]] = {}
        self._expert_tabs: tuple[ttk.Frame, ...] = ()
        self._expert_mode: bool = False
        self._onboarding_dismissed: bool = False
        self._notified_bundle_alerts: set[str] = set()
        self.last_snapshot: dict[str, Any] = {}
        self.config_previews: dict[str, str] = {}
        self._vpn_signature = ""
        self._vpn_subs_signature: str | None = None
        self._vpn_subs_syncing: bool = False
        self._vpn_nodes_by_iid: dict[str, dict[str, Any]] = {}
        self._vpn_policy: dict[str, Any] = {"mode": "auto", "priority_node": "", "priorities": {}}
        self._vpn_mode_syncing: bool = False
        self._preset_cb_syncing: bool = False
        self._stack_mode_syncing: bool = False
        self.zapret_presets: list[dict[str, Any]] = []
        self.presets_by_iid: dict[str, dict[str, Any]] = {}
        self.selected_preset: dict[str, Any] | None = None
        self.active_preset_id: str = "auto"
        self.active_preset_name: str = "Авто-оркестратор (подбор по доменам)"
        self.preset_filter: str = "ALL"
        self._home_preset_label_to_id: dict[str, str] = {}
        self._home_preset_id_to_label: dict[str, str] = {}
        self._domains_subview_mode: str = "domains"
        self._vpn_processes: list[str] = []
        self._base_dns: dict[str, Any] | None = None
        self._busy = 0
        self._closed = False
        self._exiting = False
        self._theme_is_light = False
        self._release_mutex_cb = release_mutex_cb
        self._reacquire_mutex_cb = reacquire_mutex_cb
        self._unlocker_custom_synced = False
        self._refreshing = False
        self._log_refreshing = False
        self._rt_busy = False
        self.radar_enabled = True
        self._sort_state: tuple[str, bool] = ("domain", False)
        self._sock_counts: dict[str, int] = {}
        self._last_preset_err_shown: str = ""
        self._last_update_info: dict[str, Any] = {}
        self._post_queue: queue.Queue[tuple[Callable[..., Any], tuple[Any, ...]]] = queue.Queue()
        self._active_bg_labels: set[str] = set()
        self._tray: NetdoctorTrayIcon | None = None
        self._icon_image: tk.PhotoImage | None = None
        self._win32_hicons: list[int] = []
        self._guide_visible = True
        self._extra_visible = False
        self._tooltips: list[HoverTooltip] = []
        self._anim_jobs: dict[int, str] = {}
        self._pulse_job: str | None = None
        self._fade_job: str | None = None
        self._pulse_phase: float = 0.0
        self._initial_loaded: bool = False
        self._power_transition: str | None = None
        self._spinner_idx: int = 0

        self.minimize_to_tray_var = tk.BooleanVar(value=True)
        self.autostart_var = tk.BooleanVar(value=False)
        self.autostart_protection_var = tk.BooleanVar(value=False)
        self.byedpi_var = tk.BooleanVar(value=False)
        self.debug_log_var = tk.BooleanVar(value=False)
        self.dpi_only_var = tk.BooleanVar(value=False)
        self.game_filter_var = tk.BooleanVar(value=False)
        self.expert_mode_var = tk.BooleanVar(value=False)
        self.tun_stack_var = tk.StringVar(value="mixed")
        self._auto_start_stack = bool(auto_start_stack)
        self._minimized = bool(minimized)
        self._auto_start_enabled = bool(auto_start)

        if auto_start and not minimized:
            try:
                self.attributes("-alpha", 0.0)
            except tk.TclError:
                pass

        initial_theme = "dark"
        if hasattr(self.backend, "get_ui_theme"):
            try:
                initial_theme = str(self.backend.get_ui_theme() or "dark").strip().lower()
            except Exception:
                initial_theme = "dark"
        self._apply_window_chrome(enable_dark=(initial_theme != "light"))
        self._build_style()
        self._build_statusbar()
        self._build_shell()
        if initial_theme == "light" and hasattr(self, "theme_mode_var"):
            self.theme_mode_var.set("Светлая")
            self.on_toggle_theme(persist=False)
        self._progress_update()

        use_tray = enable_tray if enable_tray is not None else auto_start
        if use_tray:
            try:
                self._tray = NetdoctorTrayIcon(
                    on_show=lambda: self._post(self.show_from_tray),
                    on_toggle_protection=lambda: self._post(self.on_toggle_autopilot),
                    on_rotate_vpn=lambda: self._post(self.on_rotate_vpn_node),
                    on_flush_dns=lambda: self._post(self.on_flush_dns),
                    on_exit=lambda: self._post(self.on_exit_app),
                )
                self._tray.start()
            except Exception:  # noqa: BLE001
                self._tray = None

        self.protocol("WM_DELETE_WINDOW", self.on_window_delete)
        self.bind("<F5>", lambda _e: self.refresh_async())
        self.bind("<Control-f>", self._on_shortcut_search)
        self.bind("<Control-F>", self._on_shortcut_search)
        self.bind_all("<Control-KeyPress>", self._on_ctrl_keypress_non_ascii, add="+")
        self._bug_report_running: bool = False
        self._hang_watchdog = UiHangWatchdog(self.backend.logs_dir / "netdoctor_hang.log", threshold_sec=5.0)
        if auto_start or use_tray:
            self.after(40, self._drain_post_queue)
        if auto_start:
            self._hang_watchdog.start()
            self._hang_hb_job = self.after(1000, self._hang_heartbeat_tick)
            if minimized:
                self.withdraw()
            else:
                self._start_entrance_fade()
            self.refresh_async()
            self.load_catalog_async()
            self.load_zapret_presets_async()
            self.load_dns_catalog_async()
            self.refresh_previews_async()
            self.refresh_realtime_async()
            self._load_autostart_async()
            self._snapshot_job = self.after(self.SNAPSHOT_INTERVAL_MS, self._snapshot_tick)
            self._log_job = self.after(self.LOG_INTERVAL_MS, self._log_tick)
            self._realtime_job = self.after(self.REALTIME_INTERVAL_MS, self._realtime_tick)
            self._pulse_job = self.after(70, self._pulse_tick)
            self._ensure_deps_on_startup_async()
            self.after(2500, self._check_updates_on_startup)
            delay_ms = 1500 if (minimized and auto_start_stack) else 350
            self.after(delay_ms, self._maybe_auto_start_protection_async)

    # ---------------------------------------------------------------- window chrome & lifecycle

    def _apply_win32_taskbar_icon(self, ico_path: Path | None = None) -> bool:
        """Apply multi-size .ico via Win32 WM_SETICON so Windows taskbar shows crisp icon instead of blank space."""
        if sys.platform != "win32":
            return False
        target_ico = ico_path or Path(__file__).with_name("netdoctor.ico")
        try:
            if not target_ico.is_file():
                write_app_icon(target_ico)
            self.update_idletasks()
            user32 = ctypes.windll.user32
            user32.GetParent.argtypes = [ctypes.c_void_p]
            user32.GetParent.restype = ctypes.c_void_p
            user32.LoadImageW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_wchar_p,
                ctypes.c_uint,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
            ]
            user32.LoadImageW.restype = ctypes.c_void_p
            user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
            user32.SendMessageW.restype = ctypes.c_void_p
            user32.DestroyIcon.argtypes = [ctypes.c_void_p]

            tk_hwnd = self.winfo_id()
            top_hwnd = user32.GetParent(tk_hwnd) or tk_hwnd
            hwnds = list(dict.fromkeys(h for h in (top_hwnd, tk_hwnd) if h))
            h_small = user32.LoadImageW(None, str(target_ico.resolve()), 1, 16, 16, 0x0010)
            h_big = user32.LoadImageW(None, str(target_ico.resolve()), 1, 32, 32, 0x0010)
            new_icons = [h for h in (h_small, h_big) if h]
            if not new_icons or not hwnds:
                for h in new_icons:
                    user32.DestroyIcon(h)
                return False
            for hwnd in hwnds:
                if h_big:
                    user32.SendMessageW(hwnd, 0x0080, 1, h_big)
                if h_small:
                    user32.SendMessageW(hwnd, 0x0080, 0, h_small)
            old_icons = list(self._win32_hicons)
            self._win32_hicons = new_icons
            for old_h in old_icons:
                try:
                    user32.DestroyIcon(old_h)
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception:  # noqa: BLE001
            return False

    def _apply_window_chrome(self, *, enable_dark: bool) -> None:
        ico_path = Path(__file__).with_name("netdoctor.ico")
        ico_loaded = False
        if sys.platform == "win32":
            if not ico_path.is_file():
                try:
                    write_app_icon(ico_path)
                except OSError:
                    pass
            if ico_path.is_file():
                try:
                    self.iconbitmap(str(ico_path))
                    self.iconbitmap(default=str(ico_path))
                    ico_loaded = self._apply_win32_taskbar_icon(ico_path)
                except tk.TclError:
                    ico_loaded = self._apply_win32_taskbar_icon(ico_path)

        # Fallback 16x16 shield-dot icon on non-Windows or when .ico cannot be loaded (never overwrite Win32 ICON_BIG)
        if not ico_loaded:
            try:
                img = tk.PhotoImage(width=16, height=16)
                img.put(BG, to=(0, 0, 16, 16))
                for y in range(2, 14):
                    half = 5 if y < 8 else max(1, 13 - y)
                    x0, x1 = 8 - half, 8 + half
                    img.put(PRIMARY_BG, to=(x0, y, x1, y + 1))
                img.put(ACCENT, to=(6, 5, 10, 9))
                img.put(OK, to=(7, 6, 9, 8))
                self._icon_image = img
                self.iconphoto(True, img)
            except tk.TclError:
                pass

        if sys.platform == "win32":
            self._set_win32_dark_titlebar(enable_dark)

    def _set_win32_dark_titlebar(self, enable_dark: bool) -> None:
        if sys.platform != "win32":
            return
        try:
            self.update_idletasks()
            user32 = ctypes.windll.user32
            user32.GetParent.argtypes = [ctypes.wintypes.HWND]
            user32.GetParent.restype = ctypes.wintypes.HWND
            dwmapi = ctypes.windll.dwmapi
            dwmapi.DwmSetWindowAttribute.argtypes = [
                ctypes.wintypes.HWND,
                ctypes.wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.wintypes.DWORD,
            ]
            dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
            hwnd = user32.GetParent(self.winfo_id()) or self.winfo_id()
            if hwnd:
                val = ctypes.c_int(1 if enable_dark else 0)
                for attr in (20, 19):
                    dwmapi.DwmSetWindowAttribute(
                        hwnd, attr, ctypes.byref(val), ctypes.sizeof(val)
                    )
        except Exception:  # noqa: BLE001
            pass

    def _is_window_hidden(self) -> bool:
        try:
            return self.state() == "withdrawn"
        except tk.TclError:
            return False

    def show_from_tray(self) -> None:
        if self._closed:
            return
        try:
            self.deiconify()
            self._apply_win32_taskbar_icon()
            self.lift()
            self.focus_force()
        except tk.TclError:
            pass
        self.refresh_async()

    def on_window_delete(self) -> None:
        if self._tray is not None and self.minimize_to_tray_var.get():
            try:
                self.withdraw()
                self.set_status("netdoctor свёрнут в системный трей — защита продолжает работать", ACCENT)
            except tk.TclError:
                pass
            return
        self.on_exit_app()

    def on_exit_app(self) -> None:
        """Stop all supervised bypass services and exit completely (invoked from tray / Exit button)."""
        if self._exiting or self._closed:
            return
        self._exiting = True
        self._busy += 1
        try:
            self.set_status("Остановка служб и выход…", WARN_TEXT)
        except tk.TclError:
            pass

        def _stop_then_close() -> None:
            try:
                self.backend.stop_services()
            except Exception:  # noqa: BLE001
                pass
            self._post(self.on_close)

        threading.Thread(target=_stop_then_close, name="gui-exit", daemon=True).start()

    def _on_shortcut_search(self, _event: Any = None) -> str:
        try:
            if not self._expert_mode:
                self.set_expert_mode(True, persist=False)
            self._select_tab(self.tab_domains)
            if hasattr(self, "search_entry"):
                self.search_entry.focus_set()
                self.search_entry.select_range(0, "end")
        except tk.TclError:
            pass
        return "break"

    @staticmethod
    def _is_widget_readonly_or_disabled(widget: Any) -> bool:
        if isinstance(widget, ttk.Widget):
            try:
                return bool(widget.instate(["disabled"]) or widget.instate(["readonly"]))
            except tk.TclError:
                return False
        try:
            return str(widget.cget("state")) in ("disabled", "readonly")
        except tk.TclError:
            return False

    def _on_ctrl_keypress_non_ascii(self, event: Any) -> str | None:
        """Handle standard Ctrl shortcuts (V/C/X/A/Z/Y/F) when a non-Latin layout (e.g. Russian) is active."""
        if self._closed:
            return None
        state = int(getattr(event, "state", 0) or 0)
        # Skip Alt/AltGr combos
        if state & 0x20000:
            return None
        keysym = str(getattr(event, "keysym", "") or "")
        # Let Tk's native ASCII bindings handle English/Latin layouts to avoid double-triggering
        if len(keysym) == 1 and keysym.isascii():
            return None

        kc = int(getattr(event, "keycode", 0) or 0)
        if kc == 70:  # Ctrl+F
            return self._on_shortcut_search(event)

        widget = getattr(event, "widget", None)
        if not isinstance(widget, (tk.Entry, ttk.Entry, ttk.Combobox, tk.Text)):
            return None

        ro = self._is_widget_readonly_or_disabled(widget)
        is_text = isinstance(widget, tk.Text)

        if kc == 86:  # Ctrl+V (Paste)
            if not ro:
                try:
                    clip = str(widget.clipboard_get() or "")
                except tk.TclError:
                    clip = ""
                if clip:
                    if is_text:
                        try:
                            widget.delete("sel.first", "sel.last")
                        except tk.TclError:
                            pass
                        widget.insert("insert", clip)
                        widget.see("insert")
                    else:
                        clean_clip = clip.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
                        try:
                            if widget.selection_present():
                                widget.delete("sel.first", "sel.last")
                        except tk.TclError:
                            pass
                        widget.insert("insert", clean_clip)
            return "break"

        if kc == 67:  # Ctrl+C (Copy — works on readonly/disabled widgets too)
            try:
                if is_text:
                    sel_text = widget.get("sel.first", "sel.last")
                elif widget.selection_present():
                    first = int(widget.index("sel.first"))
                    last = int(widget.index("sel.last"))
                    sel_text = str(widget.get())[first:last]
                else:
                    sel_text = ""
                if sel_text:
                    widget.clipboard_clear()
                    widget.clipboard_append(sel_text)
            except tk.TclError:
                pass
            return "break"

        if kc == 88:  # Ctrl+X (Cut)
            if not ro:
                try:
                    if is_text:
                        sel_text = widget.get("sel.first", "sel.last")
                        if sel_text:
                            widget.clipboard_clear()
                            widget.clipboard_append(sel_text)
                            widget.delete("sel.first", "sel.last")
                    elif widget.selection_present():
                        first = int(widget.index("sel.first"))
                        last = int(widget.index("sel.last"))
                        sel_text = str(widget.get())[first:last]
                        if sel_text:
                            widget.clipboard_clear()
                            widget.clipboard_append(sel_text)
                            widget.delete("sel.first", "sel.last")
                except tk.TclError:
                    pass
            return "break"

        if kc == 65:  # Ctrl+A (Select All)
            try:
                if is_text:
                    widget.tag_add("sel", "1.0", "end-1c")
                    widget.mark_set("insert", "end-1c")
                else:
                    widget.select_range(0, "end")
                    widget.icursor("end")
            except tk.TclError:
                pass
            return "break"

        if kc in (89, 90) and is_text:  # Ctrl+Z / Ctrl+Y / Ctrl+Shift+Z (Undo / Redo)
            if not ro:
                try:
                    if kc == 89 or (kc == 90 and bool(state & 0x1)):
                        widget.edit_redo()
                    else:
                        widget.edit_undo()
                except tk.TclError:
                    pass
            return "break"

        return None

    def _start_entrance_fade(self) -> None:
        if self._closed or self._exiting:
            return
        steps = 6

        def _step(idx: int) -> None:
            if self._closed:
                return
            try:
                alpha = min(1.0, idx / steps)
                self.attributes("-alpha", alpha)
                if idx < steps:
                    self._fade_job = self.after(28, lambda: _step(idx + 1))
                else:
                    self._fade_job = None
            except tk.TclError:
                self._fade_job = None

        self._fade_job = self.after(15, lambda: _step(1))

    def on_close(self) -> None:
        self._closed = True
        for attr in ("_fade_job", "_pulse_job", "_snapshot_job", "_log_job", "_realtime_job"):
            job = getattr(self, attr, None)
            if job is not None:
                try:
                    self.after_cancel(job)
                except tk.TclError:
                    pass
                setattr(self, attr, None)
        for job_id in list(self._anim_jobs.values()):
            try:
                self.after_cancel(job_id)
            except tk.TclError:
                pass
        self._anim_jobs.clear()
        for tip in list(self._tooltips):
            tip.hide()
        self._tooltips.clear()
        if HoverTooltip._pending is not None:
            HoverTooltip._pending._cancel_timers()
        if HoverTooltip._active is not None:
            HoverTooltip._active.hide()
        wd = getattr(self, "_hang_watchdog", None)
        if wd is not None:
            wd.stop()
        hb_job = getattr(self, "_hang_hb_job", None)
        if hb_job is not None:
            try:
                self.after_cancel(hb_job)
            except tk.TclError:
                pass
            self._hang_hb_job = None
        if self._tray is not None:
            tray_obj = self._tray
            self._tray = None
            threading.Thread(target=lambda: _safe_stop_tray(tray_obj), name="tray-stop", daemon=True).start()
        try:
            self.dns_canvas.unbind_all("<MouseWheel>")
            self.unbind_all("<Control-KeyPress>")
        except tk.TclError:
            pass
        self._icon_image = None
        if sys.platform == "win32" and getattr(self, "_win32_hicons", None):
            try:
                user32 = ctypes.windll.user32
                user32.DestroyIcon.argtypes = [ctypes.c_void_p]
                for hicon in self._win32_hicons:
                    user32.DestroyIcon(hicon)
            except Exception:  # noqa: BLE001
                pass
            self._win32_hicons = []
        try:
            self.destroy()
        except tk.TclError:
            pass
        gc.collect()

    def _hang_heartbeat_tick(self) -> None:
        if self._closed or self._exiting:
            return
        wd = getattr(self, "_hang_watchdog", None)
        if wd is not None:
            wd.beat()
        self._hang_hb_job = self.after(1000, self._hang_heartbeat_tick)

    def _drain_post_queue(self) -> None:
        if self._closed:
            return
        while True:
            try:
                fn, args = self._post_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn(*args)
            except Exception:  # noqa: BLE001
                pass
        if not self._closed:
            try:
                self.after(40, self._drain_post_queue)
            except tk.TclError:
                pass

    def _post(self, fn: Callable[..., Any], *args: Any) -> None:
        """Marshal a call onto the Tk main loop from any thread safely via queue."""
        if self._closed:
            return
        if threading.current_thread() is threading.main_thread():
            try:
                fn(*args)
            except tk.TclError:
                pass
            return
        self._post_queue.put((fn, args))

    def run_bg(
        self,
        label: str,
        work: Callable[[], Any],
        on_ok: Callable[[Any], None] | None = None,
        on_err: Callable[[Exception], None] | None = None,
    ) -> threading.Thread:
        """Run ``work`` in a daemon thread; deduplicate identical in-flight tasks."""
        if label in self._active_bg_labels:
            self.set_status(f"Уже выполняется: {label}…", WARN_TEXT)
            t = threading.Thread(target=lambda: None, daemon=True)
            t.start()
            return t

        self._active_bg_labels.add(label)
        self._busy += 1
        self.set_status(f"Выполняется: {label}…", ACCENT)
        self._progress_update()

        def runner() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                self._post(self._bg_failed, label, exc, on_err)
            else:
                self._post(self._bg_done, label, result, on_ok)

        thread = threading.Thread(target=runner, name=f"gui-{label[:20]}", daemon=True)
        thread.start()
        return thread

    def _bg_done(self, label: str, result: Any, on_ok: Callable[[Any], None] | None) -> None:
        self._active_bg_labels.discard(label)
        self._busy = max(0, self._busy - 1)
        self._progress_update()
        self.set_status(f"Готово: {label}", OK_TEXT)
        if on_ok is not None:
            try:
                on_ok(result)
            except Exception as exc:  # noqa: BLE001
                logger.exception("GUI callback failed (%s): %s", label, exc)
                self.set_status(f"Ошибка обработки ({label}): {exc}", ERR_TEXT)
                self.log_console(f"[ERROR] {label} (обработка результата): {exc}\n{traceback.format_exc()}")

    def _bg_failed(self, label: str, exc: Exception, on_err: Callable[[Exception], None] | None) -> None:
        self._active_bg_labels.discard(label)
        self._busy = max(0, self._busy - 1)
        self._progress_update()
        logger.error(
            "GUI background task failed (%s): %s",
            label,
            exc,
            exc_info=(type(exc), exc, exc.__traceback__),
        )
        self.set_status(f"Ошибка ({label}): {exc}", ERR_TEXT)
        self.log_console(f"[ERROR] {label}: {exc}")
        if on_err is not None:
            try:
                on_err(exc)
            except Exception as cb_exc:  # noqa: BLE001
                logger.exception("GUI on_err callback failed (%s): %s", label, cb_exc)
                self.log_console(f"[ERROR] {label} (on_err): {cb_exc}")

    def _progress_update(self) -> None:
        is_busy = self._busy > 0 or not self._initial_loaded or self._power_transition is not None
        if hasattr(self, "activity_bar"):
            self.activity_bar.set_active(is_busy)
        if self._busy > 0:
            if not self.progress.winfo_manager():
                self.progress.pack(side="right", padx=12, pady=5)
            self.progress.start(12)
        else:
            self.progress.stop()
            self.progress.pack_forget()

    def set_status(self, text: str, color: str = FG_SOFT) -> None:
        self.status_var.set(text)
        self.status_label.configure(fg=color)

    def log_console(self, text: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.console.configure(state="normal")
        self.console.insert("end", f"[{stamp}] ", "muted")
        tag = "bad" if "[ERROR]" in text or "ошибка" in text.lower() else ("ok" if "готово" in text.lower() else "")
        self.console.insert("end", f"{text}\n", tag)
        # Keep console bounded (~1000 lines) during long tray sessions
        line_count = int(self.console.index("end-1c").split(".")[0])
        if line_count > 1001:
            self.console.delete("1.0", f"{line_count - 1000}.0")
        self.console.see("end")
        self.console.configure(state="disabled")

    # ---------------------------------------------------------------- style & reusable primitives

    def _active_palette(self) -> dict[str, str]:
        return LIGHT_PALETTE if getattr(self, "_theme_is_light", False) else DARK_PALETTE

    def _build_style(self, pal: dict[str, str] | None = None) -> None:
        p = pal or self._active_palette()
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=p["BG"], foreground=p["FG"], fieldbackground=p["INPUT"], bordercolor=p["BORDER"], font=FONT_UI)
        style.configure("TFrame", background=p["BG"])
        style.configure("TLabel", background=p["BG"], foreground=p["FG"])

        # Hidden-tab notebook so left sidebar drives navigation cleanly while preserving ttk.Notebook API
        style.layout("NavHidden.TNotebook", [("Notebook.client", {"sticky": "nswe"})])
        style.layout("NavHidden.TNotebook.Tab", [])
        style.configure(
            "NavHidden.TNotebook",
            background=p["BG"],
            borderwidth=0,
            tabmargins=0,
            lightcolor=p["BG"],
            darkcolor=p["BG"],
            bordercolor=p["BG"],
        )

        style.configure(
            "Treeview",
            background=p["CARD"],
            fieldbackground=p["CARD"],
            foreground=p["FG"],
            rowheight=30,
            bordercolor=p["BORDER"],
            borderwidth=0,
            lightcolor=p["CARD"],
            darkcolor=p["CARD"],
            font=FONT_UI,
        )
        style.configure(
            "Treeview.Heading",
            background=p["SIDEBAR_BG"],
            foreground=p["FG_SOFT"],
            relief="flat",
            font=FONT_SMALL_B,
            padding=(8, 7),
            bordercolor=p["BORDER"],
            lightcolor=p["SIDEBAR_BG"],
            darkcolor=p["SIDEBAR_BG"],
        )
        style.map(
            "Treeview",
            background=[("selected", p["SELECT_BG"])],
            foreground=[("selected", p["SELECT_FG"])],
        )
        style.map("Treeview.Heading", background=[("active", p["INPUT"])])

        for orient in ("Vertical", "Horizontal"):
            style.configure(
                f"{orient}.TScrollbar",
                background=p["INPUT"],
                troughcolor=p["BG"],
                bordercolor=p["BG"],
                arrowcolor=p["MUTED"],
                lightcolor=p["INPUT"],
                darkcolor=p["INPUT"],
                gripcount=0,
            )
            style.map(f"{orient}.TScrollbar", background=[("active", p["BORDER_LIGHT"])])

        style.configure(
            "TCombobox",
            fieldbackground=p["INPUT"],
            background=p["INPUT"],
            foreground=p["FG"],
            arrowcolor=p["ACCENT"],
            bordercolor=p["BORDER"],
            lightcolor=p["INPUT"],
            darkcolor=p["INPUT"],
            selectbackground=p["INPUT"],
            selectforeground=p["FG"],
            padding=5,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", p["INPUT"])],
            foreground=[("readonly", p["FG"])],
            selectbackground=[("readonly", p["INPUT"])],
            selectforeground=[("readonly", p["FG"])],
        )
        style.configure("TPanedwindow", background=p["BG"])
        style.configure("Sash", sashthickness=6, background=p["BG"], lightcolor=p["BORDER"], darkcolor=p["BORDER"])
        style.configure(
            "Horizontal.TProgressbar",
            background=p["ACCENT"],
            troughcolor=p["INPUT"],
            bordercolor=p["BG"],
            lightcolor=p["ACCENT"],
            darkcolor=p["ACCENT"],
        )

        self.option_add("*TCombobox*Listbox.background", p["INPUT"])
        self.option_add("*TCombobox*Listbox.foreground", p["FG"])
        self.option_add("*TCombobox*Listbox.selectBackground", p["SELECT_BG"])
        self.option_add("*TCombobox*Listbox.selectForeground", p["SELECT_FG"])
        self.option_add("*TCombobox*Listbox.font", FONT_UI)

    @staticmethod
    def _button_palette(kind: str, pal: dict[str, str] | None = None) -> tuple[str, str, str, str, str]:
        p = pal or DARK_PALETTE
        palettes: dict[str, tuple[str, str, str, str, str]] = {
            "neutral": (p["INPUT"], p["FG"], p["INPUT_HOVER"], p["BORDER"], p["BORDER_LIGHT"]),
            "ghost": (p["CARD"], p["FG_SOFT"], p["CARD_ALT"], p["BORDER"], p["BORDER_LIGHT"]),
            "primary": (p["PILL_ACTIVE_BG"], p["PRIMARY_FG"], p["PRIMARY_HOVER"], p["PILL_ACTIVE_BORDER"], p["LAVENDER"]),
            "pill_active": (p["PILL_ACTIVE_BG"], p["PRIMARY_FG"], p["PILL_ACTIVE_HOVER"], p["PILL_ACTIVE_BORDER"], p["LAVENDER"]),
            "hero": (p["LAVENDER"], p["LAVENDER_DARK"], p["LAVENDER_HOVER"], p["HERO_BORDER"], p["HERO_BORDER_HOVER"]),
            "hero_active": (p["HERO_ACTIVE_BG"], p["LAVENDER_DARK"], p["HERO_ACTIVE_HOVER"], p["CYAN_BORDER"], p["ACCENT"]),
            "cyan_ghost": (p["CYAN_GHOST_BG"], p["ACCENT"], p["CYAN_GHOST_HOVER"], p["CYAN_GHOST_BORDER"], p["ACCENT"]),
            "success": (p["OK_BTN"], "#FFFFFF", p["OK_BTN_HOVER"], p["OK_BTN_HOVER"], p["ACCENT"]),
            "danger": (p["ERR_BTN"], p["ERR_TEXT"] if p is DARK_PALETTE else "#FFFFFF", p["ERR_BTN_HOVER"], p["ERR"], p["ERR"]),
            "warn": (p["WARN_BTN"], "#FFFFFF", p["WARN_BTN_HOVER"], p["WARN"], p["WARN_TEXT"]),
        }
        return palettes.get(kind, palettes["neutral"])

    def attach_tooltip(self, widget: tk.Misc, text: str, title: str | None = None) -> HoverTooltip:
        tip = HoverTooltip(widget, text, title=title)
        self._tooltips.append(tip)
        return tip

    def _pulse_tick(self) -> None:
        if self._closed or self._exiting:
            return
        self._pulse_phase = (self._pulse_phase + 0.16) % (2.0 * math.pi)
        self._spinner_idx = (self._spinner_idx + 1) % 8
        spin = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧")[self._spinner_idx]
        dots = "." * ((self._spinner_idx // 2) % 4)
        try:
            hidden = self._is_window_hidden()
            if not hidden:
                if hasattr(self, "activity_bar"):
                    self.activity_bar.set_active(
                        self._busy > 0 or self._refreshing or not self._initial_loaded or self._power_transition is not None
                    )
                    self.activity_bar.step()

                if not self._initial_loaded:
                    pal = self._active_palette()
                    if hasattr(self, "hero_state_pill"):
                        self.hero_state_pill.configure(text=f"{spin} ЗАГРУЗКА{dots}", fg=pal["ACCENT"], bg=pal["INFO_BG"])
                    if hasattr(self, "network_label"):
                        self.network_label.configure(text=f"Сеть: определение{dots}")
                elif self._power_transition == "starting" and hasattr(self, "autopilot_btn"):
                    self.autopilot_btn.configure(text=f"{spin} ЗАПУСК ЗАЩИТЫ{dots}")
                elif self._power_transition == "stopping" and hasattr(self, "autopilot_btn"):
                    self.autopilot_btn.configure(text=f"{spin} ОСТАНОВКА{dots}")

                if self.last_snapshot.get("running"):
                    pal = self._active_palette()
                    wave = 0.5 + 0.5 * math.sin(self._pulse_phase)
                    glow_col = lerp_hex(pal["GLOW_START"], pal["ACCENT"], wave)
                    if glow_col != getattr(self, "_last_glow_col", None):
                        self._last_glow_col = glow_col
                        if hasattr(self, "hero_state_pill"):
                            self.hero_state_pill.configure(fg=glow_col)
                        if hasattr(self, "_home_zapret_card"):
                            self._home_zapret_card.configure(highlightbackground=lerp_hex(pal["CARD_GLOW_START"], pal["CYAN_BORDER"], wave))
                        for key, (canvas, oval, _lbl) in self.leds.items():
                            running = bool(((self.last_snapshot.get("processes") or {}).get(key) or {}).get("running"))
                            if running:
                                canvas.itemconfigure(oval, fill=glow_col)
                if self.radar_enabled and hasattr(self, "sparkline_canvas"):
                    try:
                        on_domains_tab = hasattr(self, "tab_domains") and self.notebook.select() == str(self.tab_domains)
                    except tk.TclError:
                        on_domains_tab = False
                    if on_domains_tab:
                        self.sparkline_canvas.set_pulse(self._pulse_phase)
        except tk.TclError:
            pass
        if self._auto_start_enabled:
            self._pulse_job = self.after(70, self._pulse_tick)

    def make_button(
        self,
        parent: tk.Misc,
        text: str,
        command: Callable[[], Any],
        kind: str = "neutral",
        width: int | None = None,
        font: tuple[Any, ...] = FONT_UI_B,
        padx: int = 12,
        pady: int = 6,
        radius: int | None = None,
        tooltip: str | None = None,
    ) -> RoundedButton:
        pal = self._button_palette(kind, self._active_palette())
        if radius is None:
            radius = 12 if kind in ("hero", "hero_active") else (11 if kind in ("pill_active", "primary") else 9)
        btn = RoundedButton(
            parent,
            text=text,
            command=command,
            palette=pal,
            width=width,
            font=font,
            padx=padx,
            pady=pady,
            radius=radius,
        )
        btn._netdoc_kind = kind  # type: ignore[attr-defined]
        if tooltip:
            self.attach_tooltip(btn, tooltip)
        return btn

    def make_toggle_row(
        self,
        parent: tk.Misc,
        text: str,
        variable: tk.BooleanVar,
        command: Callable[[], Any] | None = None,
        *,
        bg: str = CARD,
        font: tuple[Any, ...] = FONT_SMALL,
        fg: str = FG_SOFT,
        tooltip: str | None = None,
        slider_width: int = 38,
        slider_height: int = 18,
    ) -> tk.Frame:
        """Create a soft slider-switch row replacing legacy square checkboxes."""
        row = tk.Frame(parent, bg=bg, cursor="hand2")
        lbl = tk.Label(row, text=text, bg=bg, fg=fg, font=font, anchor="w", justify="left", cursor="hand2")
        lbl.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tog = AnimatedToggle(row, variable=variable, command=command, bg=bg, width=slider_width, height=slider_height)
        tog.pack(side="right")

        def _toggle_from_label(_e: Any = None) -> None:
            tog._on_click()

        lbl.bind("<Button-1>", _toggle_from_label)
        lbl.bind("<Enter>", lambda _e: lbl.configure(fg=FG), add="+")
        lbl.bind("<Leave>", lambda _e: lbl.configure(fg=fg), add="+")
        if tooltip:
            for w in (row, lbl, tog):
                self.attach_tooltip(w, tooltip)
        return row

    def _restyle_button(self, btn: Any, text: str, kind: str) -> None:
        pal_dict = self._active_palette() if hasattr(self, "_theme_is_light") else DARK_PALETTE
        bg, fg, hover, border, border_hover = self._button_palette(kind, pal_dict)
        btn._netdoc_kind = kind
        btn._netdoc_palette = (bg, fg, hover, border, border_hover)
        btn.configure(
            text=text,
            bg=bg,
            fg=fg,
            activebackground=hover,
            activeforeground=fg,
            highlightbackground=border,
        )

    def make_entry(self, parent: tk.Misc, textvariable: tk.StringVar, width: int = 24) -> tk.Entry:
        return tk.Entry(
            parent,
            textvariable=textvariable,
            width=width,
            bg=INPUT,
            fg=FG,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            font=FONT_UI,
            disabledbackground=INPUT,
        )

    def make_text(self, parent: tk.Misc, height: int = 10, wrap: str = "none") -> tk.Text:
        return tk.Text(
            parent,
            width=30,
            height=height,
            wrap=wrap,
            bg=SIDEBAR_BG,
            fg=FG_SOFT,
            insertbackground=ACCENT,
            relief="flat",
            highlightthickness=0,
            font=FONT_MONO,
            padx=10,
            pady=8,
            selectbackground=SELECT_BG,
            selectforeground=DARK_PALETTE["SELECT_FG"],
            state="disabled",
        )

    def make_tree(self, parent: tk.Misc, columns: tuple[str, ...], height: int = 10) -> ttk.Treeview:
        return ttk.Treeview(parent, columns=columns, show="headings", selectmode="browse", height=height)

    def _scrolled(self, parent: tk.Misc, widget: Any, horizontal: bool = False) -> None:
        vsb = ttk.Scrollbar(parent, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        if horizontal:
            hsb = ttk.Scrollbar(parent, orient="horizontal", command=widget.xview)
            widget.configure(xscrollcommand=hsb.set)
            hsb.pack(side="bottom", fill="x")
        widget.pack(side="left", fill="both", expand=True)

    @staticmethod
    def _set_text(widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _make_page_header(self, parent: tk.Misc, title: str, subtitle: str) -> tk.Frame:
        hdr = tk.Frame(parent, bg=BG)
        hdr.pack(fill="x", pady=(2, 6))
        tk.Label(hdr, text=title, bg=BG, fg=FG, font=FONT_HERO, anchor="w").pack(anchor="w")
        sub_lbl = tk.Label(hdr, text=subtitle, bg=BG, fg=MUTED, font=FONT_SMALL, anchor="w", justify="left")
        sub_lbl.pack(fill="x", anchor="w", pady=(2, 0))
        self._bind_responsive_wrap(sub_lbl, min_wrap=260, pad=16)
        return hdr

    def _bind_card_hover(
        self,
        card: tk.Frame,
        bg_widgets: list[tk.Misc],
        normal_bg: str,
        hover_bg: str,
        normal_border: str = BORDER,
        hover_border: str = ACCENT,
    ) -> None:
        def _set_state(hovered: bool) -> None:
            try:
                bg = hover_bg if hovered else normal_bg
                brd = hover_border if hovered else normal_border
                card.configure(bg=bg, highlightbackground=brd)
                for w in bg_widgets:
                    if w is not card:
                        w.configure(bg=bg)
            except tk.TclError:
                pass

        def _on_leave(_e: Any) -> None:
            try:
                px, py = self.winfo_pointerxy()
                under = self.winfo_containing(px, py)
                cur = under
                while cur is not None:
                    if cur == card:
                        return
                    cur = cur.master  # type: ignore[assignment]
            except tk.TclError:
                pass
            _set_state(False)

        for w in [card, *bg_widgets]:
            w.bind("<Enter>", lambda _e: _set_state(True), add="+")
            w.bind("<Leave>", _on_leave, add="+")

    @staticmethod
    def _bind_responsive_wrap(label: tk.Label, min_wrap: int = 160, pad: int = 28) -> None:
        def _on_cfg(event: Any) -> None:
            w = getattr(event, "width", 0)
            if w and w > 60:
                try:
                    label.configure(wraplength=max(min_wrap, w - pad))
                except tk.TclError:
                    pass

        label.bind("<Configure>", _on_cfg, add="+")

    # ---------------------------------------------------------------- statusbar & shell layout

    def _build_statusbar(self) -> None:
        bar = tk.Frame(self, bg=SIDEBAR_BG, highlightthickness=1, highlightbackground=BORDER)
        bar.pack(side="bottom", fill="x")
        self.status_var = tk.StringVar(value="Готово к работе")
        self.status_label = tk.Label(bar, textvariable=self.status_var, bg=SIDEBAR_BG, fg=FG_SOFT, font=FONT_SMALL, anchor="w")
        self.status_label.pack(side="left", fill="x", expand=True, padx=14, pady=5)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=140)

    def _build_shell(self) -> None:
        shell = tk.Frame(self, bg=BG)
        shell.pack(fill="both", expand=True)

        self._build_sidebar(shell)

        right_col = tk.Frame(shell, bg=BG)
        right_col.pack(side="left", fill="both", expand=True)

        self._build_header(right_col)
        self._build_notebook(right_col)

    def _build_sidebar(self, parent: tk.Misc) -> None:
        sidebar = tk.Frame(parent, bg=SIDEBAR_BG, width=168)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._sidebar_frame = sidebar

        # Subtle vertical divider on the right edge of sidebar
        tk.Frame(parent, bg=BORDER, width=1).pack(side="left", fill="y")

        # Top brand emblem + app title
        brand = tk.Frame(sidebar, bg=SIDEBAR_BG)
        brand.pack(fill="x", pady=(12, 8), padx=10)
        emblem = tk.Label(
            brand,
            text="◈  netdoctor",
            bg=SIDEBAR_BG,
            fg=ACCENT,
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        )
        emblem.pack(fill="x")
        self.attach_tooltip(emblem, f"ZAPRET // NETDOCTOR v{__version__}\nАдаптивный обход блокировок")

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=12, pady=(2, 8))

        self._nav_container = tk.Frame(sidebar, bg=SIDEBAR_BG)
        self._nav_container.pack(fill="x", padx=6)

        # Bottom compact service status LEDs (visible in Expert mode)
        stack_card = tk.Frame(sidebar, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        self._sidebar_leds_card = stack_card
        stack_card.pack(side="bottom", fill="x", padx=8, pady=10)
        tk.Label(stack_card, text="МОДУЛИ", bg=CARD, fg=DIM, font=("Segoe UI", 7, "bold"), anchor="center").pack(
            fill="x", pady=(5, 2)
        )

        self.leds: dict[str, tuple[tk.Canvas, int, tk.Label]] = {}
        for key, title, tip_text in PROCESS_LEDS:
            row = tk.Frame(stack_card, bg=CARD)
            row.pack(fill="x", padx=8, pady=1)
            canvas = tk.Canvas(row, width=10, height=10, bg=CARD, highlightthickness=0)
            canvas.pack(side="left", padx=(0, 5), pady=2)
            oval = canvas.create_oval(1, 1, 9, 9, fill=ERR, outline="")
            lbl = tk.Label(row, text=title, bg=CARD, fg=MUTED, font=FONT_MICRO, anchor="w")
            lbl.pack(side="left", fill="x", expand=True)
            self.leds[key] = (canvas, oval, lbl)
            for w in (row, canvas, lbl):
                self.attach_tooltip(w, tip_text)
        tk.Frame(stack_card, bg=CARD, height=4).pack()

    def _build_header(self, parent: tk.Misc) -> None:
        banner = tk.Frame(parent, bg=HEADER_BG)
        banner.pack(fill="x")
        self.activity_bar = ActivityBar(parent, bg=BG)
        self.activity_bar.pack(fill="x")

        inner = tk.Frame(banner, bg=HEADER_BG)
        inner.pack(fill="x", padx=16, pady=8)

        # Right: Metadata readouts + conditional badges + single Refresh icon
        ctrl = tk.Frame(inner, bg=HEADER_BG)
        ctrl.pack(side="right", padx=(14, 0))

        refresh_btn = self.make_button(
            ctrl,
            "↻",
            self.refresh_async,
            kind="ghost",
            width=3,
            pady=5,
            tooltip="Обновить состояние сети и всех служб (F5)",
        )
        refresh_btn.pack(side="right", padx=(8, 0))

        bug_btn = self.make_button(
            ctrl,
            "Баг-репорт",
            self.on_create_bug_report,
            kind="neutral",
            font=FONT_SMALL_B,
            padx=10,
            pady=5,
            tooltip="Собрать санитайзнутый .zip-отчёт и скопировать файл в буфер обмена (Ctrl+V в чат)",
        )
        bug_btn.pack(side="right", padx=(8, 0))

        meta_box = tk.Frame(ctrl, bg=HEADER_BG)
        meta_box.pack(side="right", padx=(8, 4))

        ver_col = tk.Frame(meta_box, bg=HEADER_BG)
        ver_col.pack(side="left", padx=(0, 12))
        tk.Label(ver_col, text="ВЕРСИЯ", bg=HEADER_BG, fg=DIM, font=("Segoe UI", 7, "bold"), anchor="e").pack(anchor="e")
        tk.Label(ver_col, text=f"v{__version__}", bg=HEADER_BG, fg=LAVENDER, font=FONT_SMALL_B, anchor="e").pack(anchor="e")

        priv_col = tk.Frame(meta_box, bg=HEADER_BG)
        priv_col.pack(side="left")
        tk.Label(priv_col, text="ДОСТУП", bg=HEADER_BG, fg=DIM, font=("Segoe UI", 7, "bold"), anchor="e").pack(anchor="e")
        self.priv_label = tk.Label(
            priv_col,
            text="Проверка…",
            bg=INPUT,
            fg=MUTED,
            font=FONT_MICRO,
            anchor="e",
            padx=6,
            pady=1,
        )
        self.priv_label.pack(anchor="e")
        self.attach_tooltip(
            self.priv_label,
            "Права администратора необходимы для запуска драйвера обхода блокировок и VPN-туннеля.",
        )

        self._priv_btn_slot = tk.Frame(ctrl, bg=HEADER_BG)
        self._priv_btn_slot.pack(side="right")
        self.priv_btn = self.make_button(
            self._priv_btn_slot,
            "Права Admin",
            self.on_elevate,
            "warn",
            font=FONT_SMALL_B,
            padx=10,
            pady=5,
            tooltip="Перезапустить программу с правами администратора (UAC) для полноценной работы защиты.",
        )
        self._pending_btn_slot = tk.Frame(ctrl, bg=HEADER_BG)
        self._pending_btn_slot.pack(side="right")
        self.apply_pending_btn = self.make_button(
            self._pending_btn_slot,
            "Применить изменения",
            self.on_force_apply_pending,
            "primary",
            font=FONT_SMALL_B,
            padx=10,
            pady=5,
        )
        self._apply_pending_tip = self.attach_tooltip(
            self.apply_pending_btn,
            "Применить отложенные изменения правил прямо сейчас.",
        )
        self._update_btn_slot = tk.Frame(ctrl, bg=HEADER_BG)
        self._update_btn_slot.pack(side="right")
        self.update_badge_btn = self.make_button(
            self._update_btn_slot,
            "↑ Обновление",
            lambda: self._select_tab(self.tab_service),
            "primary",
            font=FONT_SMALL_B,
            padx=10,
            pady=5,
            tooltip="Доступна новая версия NetDoctor — нажмите чтобы перейти к обновлению.",
        )

        # Left: App Title + live status pill + network fingerprint
        left = tk.Frame(inner, bg=HEADER_BG)
        left.pack(side="left", fill="x", expand=True)

        brand_row = tk.Frame(left, bg=HEADER_BG)
        brand_row.pack(fill="x", anchor="w")
        tk.Label(brand_row, text="NETDOCTOR", bg=HEADER_BG, fg=LAVENDER, font=FONT_TITLE).pack(side="left")
        tk.Label(brand_row, text="  adaptive bypass", bg=HEADER_BG, fg=DIM, font=FONT_SMALL).pack(side="left", pady=(2, 0))

        status_row = tk.Frame(left, bg=HEADER_BG)
        status_row.pack(fill="x", anchor="w", pady=(3, 0))
        self.hero_state_pill = tk.Label(
            status_row,
            text="● ОСТАНОВЛЕНО",
            bg=INPUT,
            fg=MUTED,
            font=FONT_MICRO,
            padx=8,
            pady=2,
        )
        self.hero_state_pill.pack(side="left", padx=(0, 10))
        self.attach_tooltip(self.hero_state_pill, "Текущее состояние системы обхода блокировок и активный режим.")

        self.network_label = tk.Label(
            status_row, text="Сеть: определение…", bg=HEADER_BG, fg=MUTED, font=FONT_SMALL, anchor="w", justify="left"
        )
        self.network_label.pack(side="left", fill="x", expand=True)
        self._bind_responsive_wrap(self.network_label, min_wrap=150, pad=8)

        self.bypass_label = tk.Label(
            left,
            text="",
            bg=WARN_BG,
            fg=WARN_TEXT,
            font=FONT_SMALL_B,
            anchor="w",
            justify="left",
            padx=8,
            pady=2,
        )
        self._bind_responsive_wrap(self.bypass_label, min_wrap=220, pad=16)

        route_strip = tk.Frame(banner, bg=SIDEBAR_BG, highlightthickness=1, highlightbackground=BORDER_LIGHT)
        route_strip.pack(fill="x", padx=16, pady=(0, 6))
        self.active_route_lbl = tk.Label(
            route_strip,
            text="Main: — [авто] | — | —\nAI: — [авто] | — | не проверен",
            bg=SIDEBAR_BG,
            fg=FG_SOFT,
            font=FONT_MICRO,
            anchor="w",
            justify="left",
            padx=8,
            pady=3,
        )
        self.active_route_lbl.pack(fill="x", anchor="w")

    def _build_notebook(self, parent: tk.Misc) -> None:
        wrap = tk.Frame(parent, bg=BG)
        wrap.pack(fill="both", expand=True, padx=14, pady=(8, 8))

        self.notebook = ttk.Notebook(wrap, style="NavHidden.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        # Basic tabs (always visible — strictly 3 tabs)
        self.tab_home = ttk.Frame(self.notebook)
        self.tab_vpn = ttk.Frame(self.notebook)
        self.tab_settings = ttk.Frame(self.notebook)
        self.tab_service = self.tab_settings

        # Expert tabs (visible when expert_mode == True — total 7 tabs)
        self.tab_domains = ttk.Frame(self.notebook)
        self.tab_presets = ttk.Frame(self.notebook)
        self.tab_dns = ttk.Frame(self.notebook)
        self.tab_logs = ttk.Frame(self.notebook)
        self.tab_realtime = self.tab_domains
        self._expert_tabs = (self.tab_domains, self.tab_presets, self.tab_dns, self.tab_logs)

        self.notebook.add(self.tab_home, text="Главная")
        self.notebook.add(self.tab_vpn, text="VPN")
        self.notebook.add(self.tab_settings, text="Настройки")
        self.notebook.add(self.tab_domains, text="Монитор и правила")
        self.notebook.add(self.tab_presets, text="Пресеты Zapret")
        self.notebook.add(self.tab_dns, text="Каталог DNS")
        self.notebook.add(self.tab_logs, text="Логи и конфиги")

        nav_defs: tuple[tuple[ttk.Frame, str, str, str, str], ...] = (
            (self.tab_home, "⌂", "Главная", "", "Главная — статус защиты, быстрое включение и лечение сбоев"),
            (self.tab_vpn, "☁", "VPN", "0", "VPN и Telegram — подписки, серверы и режим Telegram"),
            (self.tab_settings, "⚙", "Настройки", "", "Настройки — автозапуск, тема, сброс сети и режим эксперта"),
            (self.tab_domains, "📊", "Монитор", "0/0", "Монитор и правила — сайты, программы/игры и подключения"),
            (self.tab_presets, "⚡", "Пресеты", "0", "Пресеты Zapret — стратегии обхода DPI"),
            (self.tab_dns, "◉", "DNS", "43", "Каталог DNS — защищённый DNS и нейросети"),
            (self.tab_logs, "📜", "Логи", "", "Логи и конфиги служб"),
        )
        for tab, icon, title, badge, tip_text in nav_defs:
            self._add_nav_item(tab, icon, title, badge, tooltip=tip_text)

        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self._sync_sidebar_selection())

        self._build_home_tab()
        self._build_vpn_tab()
        self._build_service_tab()
        self._build_domains_tab()
        self._build_presets_tab()
        self._build_dns_tab()
        self._build_logs_tab()

        initial_expert = bool(self.backend.get_expert_mode()) if hasattr(self.backend, "get_expert_mode") else False
        self.set_expert_mode(initial_expert, persist=False)
        if hasattr(self.backend, "get_telegram_mode"):
            try:
                sync_telegram_mode_ui(self, self.backend.get_telegram_mode())
            except Exception:
                pass
        self._sync_sidebar_selection()

    def _add_nav_item(
        self,
        tab: ttk.Frame,
        icon: str,
        title: str,
        badge_text: str,
        *,
        tooltip: str = "",
    ) -> None:
        tab_key = str(tab)
        row = tk.Frame(self._nav_container, bg=SIDEBAR_BG, cursor="hand2")
        row.pack(fill="x", pady=3)

        indicator = tk.Frame(row, bg=SIDEBAR_BG, width=3)
        indicator.pack(side="left", fill="y", padx=(0, 3))

        box = tk.Frame(row, bg=SIDEBAR_BG)
        box.pack(side="left", fill="both", expand=True, padx=(0, 4), pady=5)

        icon_lbl = tk.Label(box, text=icon, bg=SIDEBAR_BG, fg=MUTED, font=("Segoe UI", 11, "bold"), anchor="center", width=2)
        icon_lbl.pack(side="left", padx=(4, 5))

        text_lbl = tk.Label(box, text=title, bg=SIDEBAR_BG, fg=FG_SOFT, font=FONT_SMALL, anchor="w")
        text_lbl.pack(side="left", fill="x", expand=True)

        badge_lbl = tk.Label(
            box,
            text=badge_text,
            bg=INPUT if badge_text else SIDEBAR_BG,
            fg=MUTED,
            font=("Segoe UI", 7, "bold"),
            padx=5 if badge_text else 0,
            pady=0,
        )
        if badge_text:
            badge_lbl.pack(side="right", padx=(3, 4))

        self._nav_items[tab_key] = (row, indicator, icon_lbl, text_lbl, badge_lbl)

        for w in (row, indicator, box, icon_lbl, text_lbl, badge_lbl):
            w.bind("<Button-1>", lambda _e, t=tab: self._select_tab(t))
            w.bind("<Enter>", lambda _e, k=tab_key: self._hover_nav_item(k, True))
            w.bind("<Leave>", lambda _e, k=tab_key: self._hover_nav_item(k, False))
            if tooltip:
                self.attach_tooltip(w, tooltip)

    def get_visible_nav_tabs(self) -> list[ttk.Frame]:
        """Return currently visible sidebar navigation tab frames in order."""
        all_tabs = [
            self.tab_home,
            self.tab_vpn,
            self.tab_settings,
            self.tab_domains,
            self.tab_presets,
            self.tab_dns,
            self.tab_logs,
        ]
        visible: list[ttk.Frame] = []
        for t in all_tabs:
            item = self._nav_items.get(str(t))
            if item and item[0].winfo_manager():
                visible.append(t)
        return visible

    def set_expert_mode(self, enabled: bool, *, persist: bool = True) -> None:
        """Toggle Progressive Disclosure between Basic (3 tabs) and Expert (7 tabs) without restart."""
        self._expert_mode = bool(enabled)
        self.expert_mode_var.set(self._expert_mode)
        ordered_tabs = (
            self.tab_home,
            self.tab_vpn,
            self.tab_settings,
            self.tab_domains,
            self.tab_presets,
            self.tab_dns,
            self.tab_logs,
        )
        for tab in self._expert_tabs:
            item = self._nav_items.get(str(tab))
            if self._expert_mode:
                try:
                    self.notebook.add(tab)
                except tk.TclError:
                    pass
                if item and not item[0].winfo_manager():
                    item[0].pack(fill="x", pady=3)
            else:
                if item and item[0].winfo_manager():
                    item[0].pack_forget()
                try:
                    if self.notebook.select() == str(tab):
                        self.notebook.select(self.tab_home)
                except tk.TclError:
                    pass
                try:
                    self.notebook.hide(tab)
                except tk.TclError:
                    pass

        if self._expert_mode:
            for tab in ordered_tabs:
                item = self._nav_items.get(str(tab))
                if item:
                    item[0].pack_forget()
                    item[0].pack(fill="x", pady=3)

        if hasattr(self, "_sidebar_leds_card"):
            if self._expert_mode:
                if not self._sidebar_leds_card.winfo_manager():
                    self._sidebar_leds_card.pack(side="bottom", fill="x", padx=8, pady=10)
            elif self._sidebar_leds_card.winfo_manager():
                self._sidebar_leds_card.pack_forget()

        if hasattr(self, "network_label"):
            if self._expert_mode:
                if not self.network_label.winfo_manager():
                    self.network_label.pack(side="left", fill="x", expand=True)
            elif self.network_label.winfo_manager():
                self.network_label.pack_forget()

        if hasattr(self, "_home_expert_strip"):
            if self._expert_mode:
                if not self._home_expert_strip.winfo_manager():
                    self._home_expert_strip.pack(fill="x", padx=18, pady=(0, 6))
            elif self._home_expert_strip.winfo_manager():
                self._home_expert_strip.pack_forget()

        if hasattr(self, "_expert_settings_frame"):
            if self._expert_mode:
                if not self._expert_settings_frame.winfo_manager():
                    self._expert_settings_frame.pack(fill="x", pady=(0, 10))
            elif self._expert_settings_frame.winfo_manager():
                self._expert_settings_frame.pack_forget()

        if persist and hasattr(self.backend, "set_expert_mode"):
            val = self._expert_mode

            def _save_expert() -> None:
                try:
                    self.backend.set_expert_mode(val)
                except Exception:
                    pass

            threading.Thread(target=_save_expert, name="gui-expert-save", daemon=True).start()
        self._sync_sidebar_selection()

    def _select_tab(self, tab: ttk.Frame) -> None:
        self.notebook.select(tab)
        self._sync_sidebar_selection()

    def _hover_nav_item(self, tab_key: str, entering: bool) -> None:
        try:
            active_key = str(self.notebook.select())
        except tk.TclError:
            active_key = ""
        if tab_key == active_key or tab_key not in self._nav_items:
            return
        row, indicator, icon_lbl, text_lbl, badge_lbl = self._nav_items[tab_key]
        if not entering:
            try:
                px, py = self.winfo_pointerxy()
                cur = self.winfo_containing(px, py)
                while cur is not None:
                    if cur == row:
                        return
                    cur = cur.master  # type: ignore[assignment]
            except tk.TclError:
                pass
        pal = self._active_palette()
        bg = pal["CARD"] if entering else pal["SIDEBAR_BG"]
        fg = pal["FG"] if entering else pal["FG_SOFT"]
        try:
            row.configure(bg=bg)
            indicator.configure(bg=bg)
            icon_lbl.master.configure(bg=bg)
            icon_lbl.configure(bg=bg, fg=pal["ACCENT"] if entering else pal["MUTED"])
            text_lbl.configure(bg=bg, fg=fg)
            if not badge_lbl.cget("text"):
                badge_lbl.configure(bg=bg)
        except tk.TclError:
            pass

    def _sync_sidebar_selection(self) -> None:
        pal = self._active_palette()
        try:
            active_key = str(self.notebook.select())
        except tk.TclError:
            active_key = ""
        for tab_key, (row, indicator, icon_lbl, text_lbl, badge_lbl) in self._nav_items.items():
            active = tab_key == active_key
            bg = pal["PILL_ACTIVE_BG"] if active else pal["SIDEBAR_BG"]
            try:
                row.configure(bg=bg)
                indicator.configure(bg=pal["ACCENT"] if active else bg)
                icon_lbl.master.configure(bg=bg)
                icon_lbl.configure(bg=bg, fg=pal["ACCENT"] if active else pal["MUTED"])
                text_lbl.configure(bg=bg, fg=pal["FG"] if active else pal["FG_SOFT"], font=FONT_UI_B if active else FONT_UI)
                has_badge = bool(badge_lbl.cget("text"))
                badge_lbl.configure(
                    bg=pal["INFO_BG"] if (active and has_badge) else (pal["INPUT"] if has_badge else bg),
                    fg=pal["ACCENT"] if active else pal["MUTED"],
                )
            except tk.TclError:
                pass

    def _update_nav_badge(self, tab: ttk.Frame, text: str) -> None:
        item = self._nav_items.get(str(tab))
        if not item:
            return
        _row, _ind, _ic, _tx, badge_lbl = item
        try:
            badge_lbl.configure(text=text, padx=5 if text else 0)
            if text and not badge_lbl.winfo_manager():
                badge_lbl.pack(side="right", padx=(3, 4))
            elif not text and badge_lbl.winfo_manager():
                badge_lbl.pack_forget()
            self._sync_sidebar_selection()
        except tk.TclError:
            pass

    def _build_home_tab(self) -> None:
        build_home_tab(self)

    def _toggle_home_guide(self) -> None:
        if self._guide_visible:
            dismiss_onboarding(self)
            self._guide_visible = False

    def _toggle_home_extra(self) -> None:
        if self._extra_visible:
            if hasattr(self, "_home_extra_frame") and self._home_extra_frame.winfo_manager():
                self._home_extra_frame.pack_forget()
            self._extra_visible = False
            if hasattr(self, "_extra_toggle_lbl"):
                self._extra_toggle_lbl.configure(text="Детали трафика ⌄")
        else:
            if hasattr(self, "_home_extra_frame"):
                self._home_extra_frame.pack(fill="x")
            self._extra_visible = True
            if hasattr(self, "_extra_toggle_lbl"):
                self._extra_toggle_lbl.configure(text="Скрыть детали ⌃")

    # ---------------------------------------------------------------- Tab 2: Монитор трафика и сайты (Unified)

    def _build_domains_tab(self) -> None:
        build_monitor_tab(self)

    def _switch_domains_subview(self, mode: str) -> None:
        clean = mode if mode in ("domains", "bundles", "connections") else "domains"
        self._domains_subview_mode = clean
        for sub_attr in ("_domains_subview", "_bundles_subview", "_conns_subview"):
            frame = getattr(self, sub_attr, None)
            if frame is not None and frame.winfo_manager():
                frame.pack_forget()
        target_frame = {
            "domains": getattr(self, "_domains_subview", None),
            "bundles": getattr(self, "_bundles_subview", None),
            "connections": getattr(self, "_conns_subview", None),
        }.get(clean)
        if target_frame is not None:
            target_frame.pack(fill="both", expand=True)
        for btn_attr, btn_mode in (
            ("_subtab_domains_btn", "domains"),
            ("_subtab_bundles_btn", "bundles"),
            ("_subtab_conns_btn", "connections"),
        ):
            btn = getattr(self, btn_attr, None)
            if btn is not None:
                self._restyle_button(btn, btn.cget("text"), "pill_active" if clean == btn_mode else "neutral")

    def _open_domains_subview(self, mode: str) -> None:
        self._select_tab(self.tab_domains)
        self._switch_domains_subview(mode)

    def _set_domain_layer_filter(self, layer: str) -> None:
        self.layer_filter_var.set(layer)
        self.populate_domain_table()

    def _sync_domain_filter_pills(self) -> None:
        cur = self.layer_filter_var.get() or "ALL"
        for lid, btn in self._domain_filter_buttons.items():
            self._restyle_button(btn, LAYER_FILTER_LABELS.get(lid, lid), "pill_active" if lid == cur else "neutral")

    def _on_domain_context_menu(self, event: Any) -> None:
        iid = self.domain_tree.identify_row(event.y)
        if iid:
            self.domain_tree.selection_set(iid)
            self.on_domain_select()
            try:
                self._domain_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self._domain_menu.grab_release()

    def _quick_pin_selected(self, layer: str, strategy: str | None) -> None:
        if not self.selected_row:
            return
        self.override_layer_var.set(layer)
        self._refresh_strategy_choices(str(self.selected_row.get("protocol", "")))
        self.override_strategy_var.set(strategy or "")
        self.on_pin()

    def _copy_selected_domain(self) -> None:
        if not self.selected_row:
            return
        dom = str(self.selected_row.get("domain") or "")
        if dom:
            self.clipboard_clear()
            self.clipboard_append(dom)
            self.set_status(f"Скопировано в буфер: {dom}", ACCENT)

    def _build_inspector(self, parent: tk.Misc) -> tk.Frame:
        return build_inspector(self, parent)

    def _on_rule_mousewheel(self, event: Any) -> str | None:
        if self._closed or not hasattr(self, "rule_canvas"):
            return None
        is_combo = isinstance(getattr(event, "widget", None), ttk.Combobox)
        try:
            if not self.rule_canvas.winfo_viewable():
                return "break" if is_combo else None
            first, last = self.rule_canvas.yview()
            if float(first) <= 0.001 and float(last) >= 0.999:
                return "break" if is_combo else None
        except tk.TclError:
            return None
        delta = getattr(event, "delta", 0)
        if delta:
            step = -2 if delta > 0 else 2
            if abs(delta) >= 120:
                step = int(-delta / 120) * 2
            if (step < 0 and float(first) <= 0.0) or (step > 0 and float(last) >= 1.0):
                return "break"
            self.rule_canvas.yview_scroll(step, "units")
            return "break"
        return "break" if is_combo else None

    def _bind_rule_mousewheel(self, widget: tk.Misc) -> None:
        """Recursively attach <MouseWheel> handler to rule management panel widgets (also stops Combobox accidental wheel changes)."""
        widget.bind("<MouseWheel>", self._on_rule_mousewheel, add="+")
        for child in widget.winfo_children():
            self._bind_rule_mousewheel(child)

    # ---------------------------------------------------------------- Tab 3: Стратегии обхода (Zapret)

    def _build_presets_tab(self) -> None:
        build_presets_tab(self)

    def _build_dns_tab(self) -> None:
        build_dns_tab(self)

    def _on_dns_mousewheel(self, event: Any) -> str | None:
        if self._closed:
            return None
        try:
            if not self.dns_canvas.winfo_viewable():
                return None
        except tk.TclError:
            return None
        delta = getattr(event, "delta", 0)
        if delta:
            step = -1 if delta > 0 else 1
            if abs(delta) >= 120:
                step = int(-delta / 120)
            self.dns_canvas.yview_scroll(step, "units")
            return "break"
        return None

    def _bind_dns_mousewheel(self, widget: tk.Misc) -> None:
        """Recursively attach <MouseWheel> handler to all card sub-widgets for Windows scrolling."""
        widget.bind("<MouseWheel>", self._on_dns_mousewheel)
        for child in widget.winfo_children():
            self._bind_dns_mousewheel(child)

    def load_dns_catalog_async(self) -> None:
        def done(data: dict[str, Any]) -> None:
            self.dns_catalog = list(data.get("servers") or [])
            self.active_dns_id = str(data.get("active_dns_id") or "cloudflare")
            self._base_dns = data.get("base_dns")
            self.dns_selection_mode = str(data.get("dns_selection_mode") or self.dns_selection_mode or "auto")
            if "smartdns_enabled" in data:
                self.smartdns_enabled = bool(data["smartdns_enabled"])
            if "smartdns_disabled_ids" in data:
                self.smartdns_disabled_ids = {str(x) for x in (data.get("smartdns_disabled_ids") or []) if str(x).strip()}
            if isinstance(data.get("smartdns_summary"), dict):
                self.smartdns_summary = dict(data["smartdns_summary"])
            self.render_dns_grid(self.dns_catalog, self.active_dns_id)

        def runner() -> None:
            try:
                data = self.backend.get_dns_catalog()
            except Exception:  # noqa: BLE001
                return
            self._post(done, data)

        threading.Thread(target=runner, name="gui-dns-cat", daemon=True).start()

    def render_dns_grid(self, servers: list[dict[str, Any]], active_dns_id: str) -> None:
        """Render Section 1 (DoH for DPI bypass) and Section 2 (SmartDNS proxy pool)."""
        self.dns_catalog = list(servers)
        self.active_dns_id = active_dns_id
        self.notebook.tab(self.tab_dns, text=f"DNS и SmartDNS ({len(servers)})")
        self._update_nav_badge(self.tab_dns, str(len(servers)))

        is_auto = self.dns_selection_mode != "manual"
        if hasattr(self, "dns_mode_auto_btn") and hasattr(self, "dns_mode_manual_btn"):
            self._restyle_button(
                self.dns_mode_auto_btn,
                self.dns_mode_auto_btn.cget("text"),
                "pill_active" if is_auto else "neutral",
            )
            self._restyle_button(
                self.dns_mode_manual_btn,
                self.dns_mode_manual_btn.cget("text"),
                "neutral" if is_auto else "pill_active",
            )

        active_srv = next((s for s in servers if s.get("id") == active_dns_id), None)
        if active_srv:
            srv_name = str(active_srv.get("name", active_dns_id))
            srv_ip = str(active_srv.get("ip", ""))
            ping_val = active_srv.get("ping_ms")
            ping_part = f" • {ping_val:.0f} мс" if ping_val is not None else (f" ({srv_ip})" if srv_ip else "")
            mode_lbl = "Авто" if is_auto else "Ручной"
            self.active_dns_pill.configure(text=f"DoH ({mode_lbl}): {srv_name}{ping_part}", bg=INFO_BG, fg=ACCENT)
            if hasattr(self, "doh_status_lbl"):
                self.doh_status_lbl.configure(
                    text=f"Активный DoH: {srv_name} ({srv_ip}){ping_part}",
                    fg=OK_TEXT if active_srv.get("alive") is not False else WARN_TEXT,
                )

        if hasattr(self, "smartdns_enabled_var"):
            self.smartdns_enabled_var.set(bool(self.smartdns_enabled))

        std_servers = [s for s in servers if not is_smartdns_server(s)]
        smart_servers = [s for s in servers if is_smartdns_server(s)]

        if hasattr(self, "smartdns_status_lbl"):
            if not self.smartdns_enabled:
                self.smartdns_status_lbl.configure(text="Отключено — домены идут через VPN", fg=MUTED)
            else:
                enabled_cnt = sum(
                    1
                    for s in smart_servers
                    if (s.get("pool_enabled", str(s.get("id")) not in self.smartdns_disabled_ids))
                )
                dom_cnt = sum(
                    len(s.get("assigned_domains") or [])
                    for s in smart_servers
                    if (s.get("pool_enabled", str(s.get("id")) not in self.smartdns_disabled_ids))
                )
                self.smartdns_status_lbl.configure(
                    text=f"В пуле: {enabled_cnt}/{len(smart_servers)} • доменов: {dom_cnt}",
                    fg=OK_TEXT if enabled_cnt else WARN_TEXT,
                )

        sig = repr(
            (
                self.dns_selection_mode,
                self.smartdns_enabled,
                sorted(self.smartdns_disabled_ids),
                active_dns_id,
                [
                    (
                        s.get("id"),
                        s.get("ping_ms"),
                        s.get("alive"),
                        s.get("proxy_valid"),
                        s.get("pool_enabled"),
                        tuple(s.get("assigned_domains") or []),
                    )
                    for s in servers
                ],
            )
        )
        if sig == self._dns_signature:
            return
        self._dns_signature = sig

        doh_host = getattr(self, "doh_grid_frame", self.dns_grid_frame)
        pool_host = getattr(self, "smartdns_pool_frame", None)
        for child in doh_host.winfo_children():
            child.destroy()
        if pool_host is not None:
            for child in pool_host.winfo_children():
                child.destroy()

        # Section 1 grid: standard + custom DoH servers
        for c_idx in range(3):
            doh_host.columnconfigure(c_idx, weight=1, uniform="dns_doh_grid")
        for idx, srv in enumerate(std_servers):
            r_idx, c_idx = divmod(idx, 3)
            sid = str(srv.get("id") or "")
            role = "active" if sid == active_dns_id else None
            accent = "#FB923C" if srv.get("category") == "custom" else (OK_TEXT if is_filtered_dns_server(srv) else ACCENT)
            self._make_dns_card(doh_host, r_idx, c_idx, srv, accent, role=role)

        # Section 2 list: SmartDNS proxy pool
        if pool_host is not None:
            self._smartdns_provider_vars.clear()
            for srv in smart_servers:
                self._make_smartdns_pool_row(pool_host, srv)

        self._bind_dns_mousewheel(self.dns_grid_frame)

    def _make_smartdns_pool_row(self, parent: tk.Misc, srv: dict[str, Any]) -> None:
        sid = str(srv.get("id") or "")
        pool_on = bool(srv.get("pool_enabled", sid not in self.smartdns_disabled_ids))
        var = tk.BooleanVar(value=pool_on)
        self._smartdns_provider_vars[sid] = var

        row_bg = CARD_ACTIVE if (self.smartdns_enabled and pool_on) else CARD_ALT
        row = tk.Frame(
            parent,
            bg=row_bg,
            highlightthickness=1,
            highlightbackground=CYAN_BORDER if (self.smartdns_enabled and pool_on) else BORDER,
        )
        row.pack(fill="x", padx=4, pady=3)

        chk = tk.Checkbutton(
            row,
            variable=var,
            command=lambda p=sid, v=var: self.on_toggle_smartdns_provider(p, bool(v.get())),
            bg=row_bg,
            activebackground=row_bg,
            selectcolor=INPUT,
            fg=ACCENT,
            cursor="hand2",
        )
        chk.pack(side="left", padx=(8, 4), pady=6)

        info = tk.Frame(row, bg=row_bg)
        info.pack(side="left", fill="x", expand=True, pady=5)
        top_line = tk.Frame(info, bg=row_bg)
        top_line.pack(fill="x")
        tk.Label(top_line, text=str(srv.get("name") or sid), bg=row_bg, fg=FG, font=FONT_SMALL_B).pack(side="left")
        tk.Label(top_line, text=f"  {srv.get('ip', '')}", bg=row_bg, fg=FG_SOFT, font=FONT_MONO_S).pack(side="left")
        proto_txt = "DoH" if str(srv.get("doh_url") or "").startswith("https://") else "UDP/53"
        tk.Label(top_line, text=proto_txt, bg=INFO_BG, fg=ACCENT, font=FONT_MICRO, padx=5, pady=1).pack(
            side="left", padx=(6, 0)
        )
        if srv.get("description"):
            tk.Label(info, text=str(srv["description"]), bg=row_bg, fg=MUTED, font=FONT_MICRO, anchor="w").pack(
                fill="x"
            )

        right = tk.Frame(row, bg=row_bg)
        right.pack(side="right", padx=(8, 10), pady=5)

        assigned = list(srv.get("assigned_domains") or [])
        dom_cnt = len(assigned)
        dom_preview = ", ".join(assigned[:2]) + (f" (+{dom_cnt - 2})" if dom_cnt > 2 else "")
        cnt_txt = f"Доменов: {dom_cnt}" + (f" ({dom_preview})" if dom_preview else "")
        tk.Label(
            right,
            text=cnt_txt,
            bg=OK_BG if dom_cnt else INPUT,
            fg=OK_TEXT if dom_cnt else MUTED,
            font=FONT_MICRO,
            padx=6,
            pady=2,
        ).pack(side="left", padx=(0, 8))

        alive = srv.get("alive")
        proxy_ok = srv.get("proxy_valid")
        ping_val = srv.get("ping_ms")
        if alive is True and proxy_ok is not False:
            p_txt = f"● живой ({float(ping_val):.0f} мс)" if ping_val is not None else "● живой"
            p_col = OK_TEXT
        elif alive is False or proxy_ok is False:
            p_txt = "● недоступен"
            p_col = ERR_TEXT
        else:
            p_txt = "● не проверен"
            p_col = DIM
        tk.Label(right, text=p_txt, bg=row_bg, fg=p_col, font=FONT_SMALL).pack(side="left")

    def _make_dns_card(
        self,
        parent: tk.Misc,
        row: int,
        col: int,
        srv: dict[str, Any],
        accent_color: str,
        role: str | None = None,
    ) -> None:
        is_marked = role is not None
        if role == "active":
            card_bg = CARD_ACTIVE
            hover_bg = CARD_ACTIVE
            border_col = CYAN_BORDER
            border_w = 2
            badge_text = "✔ Активный"
            badge_bg, badge_fg = INFO_BG, ACCENT
        else:
            card_bg = CARD
            hover_bg = CARD_ALT
            border_col = BORDER
            border_w = 1
            badge_text = ""
            badge_bg, badge_fg = INFO_BG, ACCENT

        card = tk.Frame(
            parent,
            bg=card_bg,
            highlightthickness=border_w,
            highlightbackground=border_col,
            cursor="hand2",
        )
        card.grid(row=row, column=col, sticky="nsew", padx=4, pady=4)

        top = tk.Frame(card, bg=card_bg)
        top.pack(fill="x", padx=8, pady=(8, 2))
        clickable: list[tk.Misc] = [card, top]
        hover_widgets: list[tk.Misc] = [top]

        if badge_text:
            chk = tk.Label(top, text=badge_text, bg=badge_bg, fg=badge_fg, font=FONT_MICRO, padx=5, pady=1)
            chk.pack(side="right", padx=(4, 0))
            clickable.append(chk)

        if not srv.get("builtin", True):
            del_btn = tk.Label(top, text="✕", bg=card_bg, fg=ERR_TEXT, font=FONT_SMALL_B, cursor="hand2", padx=4)
            del_btn.pack(side="right", padx=(0, 4))
            del_btn.bind("<Button-1>", lambda _e, sid=srv["id"]: self.on_delete_custom_dns(sid))
            hover_widgets.append(del_btn)

        dot = tk.Label(top, text="●", bg=card_bg, fg=accent_color, font=FONT_SMALL_B)
        dot.pack(side="left", padx=(0, 4))
        name_lbl = tk.Label(top, text=str(srv.get("name", "")), bg=card_bg, fg=FG, font=FONT_SMALL_B, anchor="w")
        name_lbl.pack(side="left", fill="x", expand=True)
        clickable.extend([dot, name_lbl])
        hover_widgets.extend([dot, name_lbl])

        desc_lbl = tk.Label(
            card,
            text=str(srv.get("description") or ""),
            bg=card_bg,
            fg=MUTED,
            font=FONT_SMALL,
            anchor="w",
            justify="left",
            wraplength=175,
        )
        desc_lbl.pack(fill="x", padx=8, pady=(0, 4))
        self._bind_responsive_wrap(desc_lbl, min_wrap=150, pad=18)
        clickable.append(desc_lbl)
        hover_widgets.append(desc_lbl)

        assigned = list(srv.get("assigned_domains") or [])
        if assigned:
            preview_doms = ", ".join(assigned[:3]) + (f" (+{len(assigned) - 3})" if len(assigned) > 3 else "")
            asg_lbl = tk.Label(
                card,
                text=f"Персонально: {preview_doms}",
                bg=OK_BG,
                fg=OK_TEXT,
                font=FONT_MICRO,
                anchor="w",
                justify="left",
                wraplength=175,
                padx=6,
                pady=2,
            )
            asg_lbl.pack(fill="x", padx=8, pady=(0, 4))
            self._bind_responsive_wrap(asg_lbl, min_wrap=150, pad=18)
            clickable.append(asg_lbl)

        meta_row = tk.Frame(card, bg=card_bg)
        meta_row.pack(fill="x", padx=8, pady=(2, 4 if srv.get("badges") else 8))

        ping_val = srv.get("ping_ms")
        alive = srv.get("alive")
        if alive is True and ping_val is not None:
            p_ms = float(ping_val)
            p_color = OK_TEXT if p_ms < 120 else (WARN_TEXT if p_ms < 260 else ERR_TEXT)
            p_text = f"● {p_ms:.0f} мс"
        elif alive is False:
            p_color = MUTED
            p_text = "● нет ответа"
        else:
            p_color = DIM
            p_text = "● не проверен"

        ping_lbl = tk.Label(meta_row, text=p_text, bg=card_bg, fg=p_color, font=FONT_SMALL)
        ping_lbl.pack(side="right", padx=(6, 0))
        ip_lbl = tk.Label(meta_row, text=str(srv.get("ip", "")), bg=card_bg, fg=FG_SOFT, font=FONT_MONO_S, anchor="w")
        ip_lbl.pack(side="left", fill="x", expand=True)
        clickable.extend([meta_row, ip_lbl, ping_lbl])
        hover_widgets.extend([meta_row, ip_lbl, ping_lbl])

        is_filt = is_filtered_dns_server(srv)
        badges_list = list(srv.get("badges") or [])[: (2 if is_filt else 3)]
        if badges_list or is_filt:
            badges_row = tk.Frame(card, bg=card_bg)
            badges_row.pack(fill="x", padx=8, pady=(0, 8))
            clickable.append(badges_row)
            hover_widgets.append(badges_row)
            first_b = True
            if is_filt:
                filt_txt = "Фильтрация"
                f_lbl = tk.Label(badges_row, text=filt_txt, bg=WARN_BG, fg=WARN_TEXT, font=FONT_MICRO, padx=5, pady=1)
                f_lbl.pack(side="left", padx=(0, 3))
                clickable.append(f_lbl)
                first_b = False
            for badge in badges_list:
                b_str = str(badge)
                if b_str == "блокируется":
                    b_bg, b_fg = ERR_BG, ERR_TEXT
                elif b_str == "под угрозой":
                    b_bg, b_fg = WARN_BG, WARN_TEXT
                elif b_str == "DoH":
                    b_bg, b_fg = INFO_BG, ACCENT
                else:
                    b_bg, b_fg = INPUT, MUTED
                b_lbl = tk.Label(badges_row, text=b_str, bg=b_bg, fg=b_fg, font=FONT_MICRO, padx=5, pady=1)
                b_lbl.pack(side="left", padx=(0 if first_b else 3, 0))
                clickable.append(b_lbl)
                first_b = False

        if not is_marked:
            self._bind_card_hover(card, hover_widgets, card_bg, hover_bg, border_col, accent_color)

        sid = str(srv["id"])
        for widget in clickable:
            widget.bind("<Button-1>", lambda _e, s_id=sid: self.on_select_dns(s_id))

    # ---------------------------------------------------------------- Live Connections helpers (unified inside tab_domains)

    def _on_conn_context_menu(self, event: Any) -> None:
        iid = self.conn_tree.identify_row(event.y)
        if iid:
            self.conn_tree.selection_set(iid)
            self.on_conn_select()
            proc = str((self.selected_conn or {}).get("process") or "").strip()
            proc_name = Path(proc.replace("\\", "/")).name
            vpn_idx = getattr(self, "_conn_menu_vpn_idx", 4)
            if proc_name and proc_name.lower() not in ("—", "sing-box", "sing-box.exe", "winws2.exe", "winws2", "system"):
                cur_procs = {p.lower() for p in self._vpn_processes}
                in_vpn = proc_name.lower() in cur_procs
                self._conn_menu.entryconfigure(
                    vpn_idx,
                    state="normal",
                    label=f"Убрать {proc_name} из VPN" if in_vpn else f"Направить {proc_name} через VPN",
                )
            else:
                self._conn_menu.entryconfigure(vpn_idx, state="disabled", label="Направить приложение через VPN")
            try:
                self._conn_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self._conn_menu.grab_release()

    def _toggle_selected_conn_process_vpn(self) -> None:
        if not self.selected_conn:
            self.set_status("Выберите соединение в таблице Live-Радара", WARN_TEXT)
            return
        raw_proc = str(self.selected_conn.get("process") or "").strip()
        proc_name = Path(raw_proc.replace("\\", "/")).name
        if not proc_name or proc_name.lower() in ("—", "sing-box", "sing-box.exe", "winws2.exe", "winws2", "system"):
            self.set_status("Этот процесс нельзя направить через VPN", WARN_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            procs = list(res.get("vpn_processes") or [])
            self._vpn_processes = procs
            verb = "направлен через VPN" if res.get("enabled") else "убран из VPN"
            self.log_console(f"Процесс {proc_name} {verb} (сеть {res.get('network_key', '')}). В VPN: {', '.join(procs) if procs else '(пусто)'}")
            self.set_status(f"Процесс {proc_name} {verb} (sing-box обновлён)", OK_TEXT)
            self._sync_conn_vpn_btn()
            self._after_change()

        self.run_bg(f"VPN для {proc_name}", lambda: self.backend.toggle_vpn_process(proc_name), done)

    def _open_selected_conn_domain(self) -> None:
        if not self.selected_conn:
            return
        matched = normalize_domain(str(self.selected_conn.get("matched_domain") or ""))
        dom = normalize_domain(str(self.selected_conn.get("domain") or ""))
        target = matched or dom
        if not target:
            return
        self.layer_filter_var.set("ALL")
        if target not in {str(r.get("domain") or "").lower() for r in self.all_rows}:
            self.populate_domain_table(
                merge_domain_and_live_rows(self._db_domain_rows or self.all_rows, self.live_connections)
            )
        self.search_var.set(target)
        self._open_domains_subview("domains")
        for iid, row in self.rows_by_iid.items():
            if str(row.get("domain") or "").lower() == target:
                self.domain_tree.selection_set(iid)
                self.on_domain_select()
                break

    def _copy_selected_conn_domain(self) -> None:
        if not self.selected_conn:
            return
        dom = str(self.selected_conn.get("domain") or "").strip()
        if dom and dom != "—":
            self.clipboard_clear()
            self.clipboard_append(dom)
            self.set_status(f"Скопировано в буфер: {dom}", ACCENT)

    def _set_conn_health_filter(self, health: str) -> None:
        self.conn_health_filter = health
        for fid, btn in self._conn_filter_buttons.items():
            self._restyle_button(btn, btn.cget("text"), "pill_active" if fid == health else "neutral")
        self.populate_connections_table(self.live_connections, events=self._last_conn_events)

    # ---------------------------------------------------------------- Tab 5: VPN и журналы

    def _build_vpn_tab(self) -> None:
        build_vpn_tab(self)

    def _build_service_tab(self) -> None:
        build_settings_tab(self)

    def _build_logs_tab(self) -> None:
        build_logs_tab(self)

    # ---------------------------------------------------------------- snapshot / cards / header updates

    def refresh_async(self, *, run_watchdog: bool = False) -> None:
        """Quietly reload the full status snapshot in a background thread (and run winws2 watchdog on ticks)."""
        if self._refreshing or self._closed:
            return
        self._refreshing = True

        def done(payload: tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]) -> None:
            self._refreshing = False
            snap, wd, vpn_rec = payload
            self.apply_snapshot(snap)
            if isinstance(wd, dict) and wd.get("restarted"):
                restarted_list = [str(s) for s in (wd.get("restarted") or []) if str(s)]
                winws_restarted = any(s.startswith("winws2") for s in restarted_list)
                crash_reason = str(wd.get("crash_reason") or "").strip()
                if winws_restarted and crash_reason:
                    cnt = wd.get("restarts_count", 1)
                    self.log_console(f"[WATCHDOG] winws2.exe автоматически перезапущен (#{cnt}): {crash_reason}")
                    self.set_status(f"Watchdog восстановил winws2.exe после сбоя (#{cnt})", WARN_TEXT)
                else:
                    svc_txt = ", ".join(restarted_list)
                    self.log_console(f"[WATCHDOG] Перезапущен сервис: {svc_txt}")
                    self.set_status(f"Watchdog восстановил {svc_txt}", WARN_TEXT)
            elif isinstance(wd, dict) and wd.get("fallback_switched_to"):
                fb_id = wd.get("fallback_switched_to")
                self.log_console(f"[WATCHDOG] Автооткат пресета после повторных сбоев -> {fb_id}")
                self.set_status(f"Watchdog откатил пресет на безопасный ({fb_id})", WARN_TEXT)
            elif isinstance(wd, dict) and wd.get("capped"):
                self.log_console(
                    f"[WATCHDOG] winws2.exe падал слишком часто ({wd.get('restarts_count', 0)} раз) — "
                    f"проверьте лог winws2.log: {wd.get('last_crash_reason', '')}"
                )
            if isinstance(vpn_rec, dict):
                act = str(vpn_rec.get("action") or "")
                if act in ("failover", "failover_priority", "failback_priority", "return_to_auto"):
                    self.log_console(
                        f"[VPN] Автопереключение ({act}): {vpn_rec.get('previous') or '—'} -> {vpn_rec.get('selected')}"
                    )
                elif act == "all_unavailable":
                    self.log_console("[VPN] Все настроенные VPN-серверы сейчас недоступны")

        def failed(exc: Exception) -> None:
            self._refreshing = False
            self.set_status(f"Снимок состояния: {exc}", ERR_TEXT)

        def runner() -> None:
            try:
                wd_res: dict[str, Any] | None = None
                vpn_rec: dict[str, Any] | None = None
                if run_watchdog and hasattr(self.backend, "ensure_services_healthy"):
                    try:
                        wd_res = self.backend.ensure_services_healthy()
                    except Exception:  # noqa: BLE001
                        wd_res = None
                if run_watchdog and hasattr(self.backend, "reconcile_vpn_health"):
                    try:
                        vpn_rec = self.backend.reconcile_vpn_health(min_interval_sec=30.0)
                    except Exception:  # noqa: BLE001
                        vpn_rec = None
                snap = self.backend.get_status_snapshot()
            except Exception as exc:  # noqa: BLE001
                self._post(failed, exc)
            else:
                self._post(done, (snap, wd_res, vpn_rec))

        threading.Thread(target=runner, name="gui-snapshot", daemon=True).start()

    def _watchdog_only_async(self) -> None:
        """Lightweight tray-mode watchdog tick including active-node VPN heartbeat without full UI redraws."""
        if self._refreshing or self._closed or self._exiting or not hasattr(self.backend, "ensure_services_healthy"):
            return
        self._refreshing = True

        def done(payload: tuple[dict[str, Any] | None, dict[str, Any] | None]) -> None:
            wd, vpn_rec = payload
            self._refreshing = False
            if isinstance(wd, dict) and wd.get("restarted"):
                cnt = wd.get("restarts_count", 1)
                self.log_console(f"[WATCHDOG/tray] Перезапуск {', '.join(wd['restarted'])} (#{cnt})")
            elif isinstance(wd, dict) and wd.get("fallback_switched_to"):
                self.log_console(f"[WATCHDOG/tray] Автооткат пресета -> {wd.get('fallback_switched_to')}")
            if isinstance(vpn_rec, dict) and not vpn_rec.get("skipped"):
                act = str(vpn_rec.get("action") or "")
                if act in ("failover", "failover_priority", "failback_priority", "return_to_auto"):
                    self.log_console(f"[VPN/tray] {act}: {vpn_rec.get('previous')} -> {vpn_rec.get('selected')}")

        def runner() -> None:
            wd: dict[str, Any] | None = None
            vpn_rec: dict[str, Any] | None = None
            try:
                wd = self.backend.ensure_services_healthy()
            except Exception:  # noqa: BLE001
                wd = None
            if hasattr(self.backend, "reconcile_vpn_health"):
                try:
                    vpn_rec = self.backend.reconcile_vpn_health(min_interval_sec=30.0)
                except Exception:  # noqa: BLE001
                    vpn_rec = None
            self._post(done, (wd, vpn_rec))

        threading.Thread(target=runner, name="gui-watchdog", daemon=True).start()

    def _snapshot_tick(self) -> None:
        if self._closed or self._exiting:
            return
        if self._busy == 0:
            if self._is_window_hidden():
                self._watchdog_only_async()
            else:
                self.refresh_async(run_watchdog=True)
        self._snapshot_job = self.after(self.SNAPSHOT_INTERVAL_MS, self._snapshot_tick)

    def apply_snapshot(self, snap: dict[str, Any]) -> None:
        """Update header, layer cards, preset bar, test pills, domain table, and VPN table from snapshot."""
        self.last_snapshot = snap
        first_load = not self._initial_loaded
        self._initial_loaded = True
        if first_load:
            self._progress_update()
        asn = snap.get("network_asn", 0)
        kind = snap.get("network_kind", "unknown")
        isp = str(snap.get("network_isp") or "")
        net_text = f"Сеть: AS{asn} • {kind}"
        if isp and isp != "unknown":
            isp_short = f"{isp[:14].rstrip()}…" if len(isp) > 16 else isp
            net_text += f" ({isp_short})"
        self.network_label.configure(text=net_text)

        is_admin = bool(snap.get("is_admin"))
        if is_admin:
            self.priv_label.configure(text="ADMIN ✔", bg=OK_BG, fg=OK_TEXT)
            self.priv_btn.pack_forget()
        else:
            self.priv_label.configure(text="Нужны права Admin", bg=WARN_BG, fg=WARN_TEXT)
            if not self.priv_btn.winfo_manager():
                self.priv_btn.pack(side="right", padx=(0, 8))

        ext_bypass = snap["external_bypass_active"] if "external_bypass_active" in snap else snap.get("bypass_active")
        if ext_bypass:
            self.bypass_label.configure(text="⚠ Обнаружен сторонний обход/VPN")
            if not self.bypass_label.winfo_manager():
                self.bypass_label.pack(fill="x", anchor="w", pady=(3, 0))
        else:
            self.bypass_label.configure(text="")
            if self.bypass_label.winfo_manager():
                self.bypass_label.pack_forget()

        dns_alert = snap.get("dns_alert")
        preflight = snap.get("preflight") if isinstance(snap.get("preflight"), dict) else {}
        preflight_issues = [
            iss for iss in (preflight.get("issues") or []) if isinstance(iss, dict)
        ]
        bin_dir = getattr(getattr(self, "backend", None), "bin_dir", None)
        has_bin_dir = bool(bin_dir and Path(bin_dir).is_dir())
        err_issue = next(
            (
                iss for iss in preflight_issues
                if iss.get("severity") == "error"
                and (iss.get("id") != "missing_binaries" or has_bin_dir)
            ),
            None,
        )
        tg_warn_issue = next((iss for iss in preflight_issues if iss.get("id") == "tg_port_changed"), None)
        vpn_degraded = bool(snap.get("vpn_degraded"))
        vpn_degraded_reason = str(snap.get("vpn_degraded_reason") or "").strip()
        banner_issue = err_issue or tg_warn_issue
        if dns_alert:
            self._home_alert_lbl.configure(text=f"⚠ {dns_alert}")
            if hasattr(self, "_home_alert_dns_btn") and not self._home_alert_dns_btn.winfo_manager():
                self._home_alert_dns_btn.pack(side="right")
            if not self._home_alert_frame.winfo_manager():
                self._home_alert_frame.pack(fill="x", padx=16, pady=(0, 5), before=self._home_section1_lbl)
        elif banner_issue:
            self._home_alert_lbl.configure(text=f"⚠ {banner_issue.get('detail') or banner_issue.get('title') or ''}")
            if hasattr(self, "_home_alert_dns_btn") and self._home_alert_dns_btn.winfo_manager():
                self._home_alert_dns_btn.pack_forget()
            if not self._home_alert_frame.winfo_manager():
                self._home_alert_frame.pack(fill="x", padx=16, pady=(0, 5), before=self._home_section1_lbl)
        elif vpn_degraded:
            self._home_alert_lbl.configure(
                text=f"⚠ {vpn_degraded_reason or 'VPN-серверы не отвечают — включён безопасный режим без VPN'}"
            )
            if hasattr(self, "_home_alert_dns_btn") and self._home_alert_dns_btn.winfo_manager():
                self._home_alert_dns_btn.pack_forget()
            if not self._home_alert_frame.winfo_manager():
                self._home_alert_frame.pack(fill="x", padx=16, pady=(0, 5), before=self._home_section1_lbl)
        elif self._home_alert_frame.winfo_manager():
            self._home_alert_frame.pack_forget()

        if "active_preset_id" in snap:
            self.active_preset_id = str(snap.get("active_preset_id") or "auto")
            self.active_preset_name = str(snap.get("active_preset_name") or "Авто-оркестратор (подбор по доменам)")
            self._sync_active_preset_indicators()
        if "zapret_presets_count" in snap:
            self._update_nav_badge(self.tab_presets, str(snap.get("zapret_presets_count") or 0))

        processes = snap.get("processes") or {}
        has_split_winws = ("winws2-tcp" in processes) or ("winws2-udp" in processes)
        for key, (canvas, oval, lbl) in self.leds.items():
            if key == "winws2" and has_split_winws and not bool((processes.get("winws2") or {}).get("running")):
                running = bool((processes.get("winws2-tcp") or {}).get("running")) and bool(
                    (processes.get("winws2-udp") or {}).get("running")
                )
            else:
                running = bool((processes.get(key) or {}).get("running"))
            canvas.itemconfigure(oval, fill=OK if running else ERR)
            lbl.configure(fg=FG if running else MUTED)

        stack_running = bool(snap.get("running"))
        pending = snap.get("pending_changes") or {}
        pending_details = snap.get("pending_changes_details") or {}
        p_cnt = int(pending.get("count") or 0)
        pending_core = bool(snap.get("pending_core_reload"))
        if p_cnt > 0 or pending_core:
            p_items = [str(x).strip() for x in (pending_details.get("items") or []) if str(x).strip()]
            p_summary = str(pending_details.get("summary") or "").strip()
            if pending_core and any("Обновлены серверы" in x for x in p_items):
                btn_lbl = "Обновлены серверы — перезапустить ядро"
            elif p_summary:
                if len(p_summary) > 30:
                    p_summary = p_summary[:29].rstrip() + "…"
                btn_lbl = f"Применить: {p_summary}"
            else:
                btn_lbl = f"Применить ({max(1, p_cnt)})"
            self._restyle_button(self.apply_pending_btn, btn_lbl, "warn")
            if hasattr(self, "_apply_pending_tip"):
                self._apply_pending_tip.text = (
                    "Будет применено:\n• " + "\n• ".join(p_items)
                    if p_items
                    else "Применить отложенные изменения правил прямо сейчас."
                )
            if not self.apply_pending_btn.winfo_manager():
                self.apply_pending_btn.pack(side="right", padx=(0, 8))
        elif self.apply_pending_btn.winfo_manager():
            self.apply_pending_btn.pack_forget()

        preset_locked = self.active_preset_id != "auto"
        wd = snap.get("watchdog") or {}
        wd_cnt = int(wd.get("restarts_count") or 0)
        wd_note = f"  •  Перезапусков модуля: {wd_cnt}" if wd_cnt > 0 else ""

        if stack_running:
            if self._power_transition is None:
                self._restyle_button(self.autopilot_btn, "ОТКЛЮЧИТЬ ЗАЩИТУ  ⏻", "hero_active")
            self.hero_state_pill.configure(text="● ЗАЩИТА АКТИВНА", bg=OK_BG, fg=OK_TEXT)
            self._home_zapret_pill.configure(text="● ПОДКЛЮЧЕНО", bg=OK_BG, fg=OK_TEXT)
            self._home_zapret_card.configure(highlightbackground=CYAN_BORDER)
            if preset_locked:
                self.hint_label.configure(
                    text=f"Активен пресет «{self.active_preset_name}» — защита работает.{wd_note}",
                    fg=OK_TEXT,
                )
            elif self.radar_enabled:
                self.hint_label.configure(
                    text=f"Защита активна + Монитор включён — правила подбираются автоматически.{wd_note}",
                    fg=OK_TEXT,
                )
            else:
                self.hint_label.configure(
                    text=f"Защита активна. Монитор на паузе — можете включить его на вкладке «Монитор».{wd_note}",
                    fg=ACCENT,
                )
        else:
            if self._power_transition is None:
                self._restyle_button(self.autopilot_btn, "ВКЛЮЧИТЬ ЗАЩИТУ  ⏻", "hero")
            self.hero_state_pill.configure(text="● ОСТАНОВЛЕНО", bg=INPUT, fg=MUTED)
            self._home_zapret_pill.configure(text="● ОТКЛЮЧЕНО", bg=INPUT, fg=MUTED)
            self._home_zapret_card.configure(highlightbackground=BORDER)
            if is_admin:
                self.hint_label.configure(
                    text="Выберите стратегию обхода и нажмите «ВКЛЮЧИТЬ ЗАЩИТУ».",
                    fg=MUTED,
                )
            else:
                self.hint_label.configure(
                    text="Нажмите «Права Admin» вверху или «ВКЛЮЧИТЬ ЗАЩИТУ» для запуска.",
                    fg=WARN_TEXT,
                )

        vpn_or_tg_up = bool((processes.get("sing-box") or {}).get("running")) or bool(
            (processes.get("tg-ws-proxy") or {}).get("running")
        )
        if vpn_or_tg_up:
            self._home_vpn_state_pill.configure(text="● ПОДКЛЮЧЕНО", bg=OK_BG, fg=OK_TEXT)
            self._home_vpn_card.configure(highlightbackground=CYAN_BORDER)
        else:
            self._home_vpn_state_pill.configure(text="● РЕЗЕРВ", bg=INPUT, fg=MUTED)
            self._home_vpn_card.configure(highlightbackground=BORDER)

        if "game_filter" in snap:
            self.game_filter_var.set(bool(snap["game_filter"]))
        if "auto_start_protection" in snap:
            self.autostart_protection_var.set(bool(snap["auto_start_protection"]))
        if "auto_heal_enabled" in snap and hasattr(self, "auto_heal_var"):
            self.auto_heal_var.set(bool(snap["auto_heal_enabled"]))
        if "vpn_processes" in snap:
            self._vpn_processes = parse_process_list(str(snap.get("vpn_processes") or ""))
            self._sync_conn_vpn_btn()
        dns_ui_dirty = False
        if "dns_selection_mode" in snap:
            new_mode = str(snap["dns_selection_mode"] or "auto")
            if new_mode != self.dns_selection_mode:
                self.dns_selection_mode = new_mode
                dns_ui_dirty = True
        if "smartdns_enabled" in snap:
            new_sd_en = bool(snap["smartdns_enabled"])
            if new_sd_en != self.smartdns_enabled:
                self.smartdns_enabled = new_sd_en
                dns_ui_dirty = True
        if "smartdns_disabled_ids" in snap:
            new_dis = {str(x) for x in (snap.get("smartdns_disabled_ids") or []) if str(x).strip()}
            if new_dis != self.smartdns_disabled_ids:
                self.smartdns_disabled_ids = new_dis
                dns_ui_dirty = True
        if isinstance(snap.get("smartdns_summary"), dict):
            self.smartdns_summary = dict(snap["smartdns_summary"])
        if "base_dns" in snap:
            prev_base_id = (
                str(self._base_dns.get("id") or "")
                if isinstance(self._base_dns, dict)
                else ""
            )
            self._base_dns = snap.get("base_dns")
            new_base_id = (
                str(self._base_dns.get("id") or "")
                if isinstance(self._base_dns, dict)
                else ""
            )
            if new_base_id != prev_base_id:
                dns_ui_dirty = True
        if "active_dns_id" in snap and snap["active_dns_id"] != self.active_dns_id:
            self.active_dns_id = str(snap["active_dns_id"])
            dns_ui_dirty = True
        if dns_ui_dirty and self.dns_catalog:
            self.render_dns_grid(self.dns_catalog, self.active_dns_id)
        if "byedpi_fallback" in snap:
            self.byedpi_var.set(bool(snap["byedpi_fallback"]))
        if "winws2_debug_log" in snap:
            self.debug_log_var.set(bool(snap["winws2_debug_log"]))
        if "stack_mode" in snap:
            dpi_only = str(snap["stack_mode"]) == "dpi_only"
            self.dpi_only_var.set(dpi_only)
            self._stack_mode_syncing = True
            try:
                lbl = self._stack_mode_labels[1 if dpi_only else 0]
                if hasattr(self, "home_stack_mode_var"):
                    self.home_stack_mode_var.set(lbl)
                if hasattr(self, "settings_stack_mode_var"):
                    self.settings_stack_mode_var.set(lbl)
            finally:
                self._stack_mode_syncing = False
        if "tun_stack" in snap and str(snap["tun_stack"]) in ("gvisor", "mixed", "system"):
            self.tun_stack_var.set(str(snap["tun_stack"]))
        if hasattr(self, "active_route_lbl"):
            self.active_route_lbl.configure(text=format_active_route_header(snap))
        if "expert_mode" in snap and bool(snap["expert_mode"]) != self._expert_mode:
            self.set_expert_mode(bool(snap["expert_mode"]), persist=False)
        tg_mode = str(snap.get("telegram_mode") or "mtproto")
        sync_telegram_mode_ui(self, tg_mode)
        if hasattr(self, "_home_tg_val"):
            tg_proxy = snap.get("telegram_proxy") or {}
            if tg_mode == "mtproto":
                tg_up = bool(tg_proxy.get("running"))
                self._home_tg_val.configure(
                    text="MTProto WS-прокси активен" if tg_up else "MTProto WS-прокси (включится со стартом)",
                    fg=OK_TEXT if tg_up else FG,
                )
            else:
                self._home_tg_val.configure(text="Прозрачный режим (через сеть)", fg=ACCENT)

        bundles_data = snap.get("bundles")
        app_groups_data = snap.get("app_groups")
        if isinstance(bundles_data, dict) or isinstance(app_groups_data, list):
            render_bundles_subview(
                self,
                bundles_data if isinstance(bundles_data, dict) else None,
                app_groups=app_groups_data if isinstance(app_groups_data, list) else None,
            )
        if isinstance(app_groups_data, list) and hasattr(self, "_home_apps_summary"):
            vpn_cnt = sum(1 for x in app_groups_data if str(x.get("route_mode")) in ("vpn", "tcp_vpn_udp_direct"))
            dpi_cnt = sum(1 for x in app_groups_data if str(x.get("route_mode")) == "direct_dpi")
            run_cnt = sum(1 for x in app_groups_data if x.get("running"))
            self._home_apps_summary.configure(
                text=f"Группы приложений: активно {run_cnt}  •  DPI: {dpi_cnt}  •  VPN: {vpn_cnt}"
            )
        if isinstance(bundles_data, dict):
            b_items = list(bundles_data.get("bundles") or [])
            if not isinstance(app_groups_data, list) and hasattr(self, "_home_apps_summary"):
                vpn_cnt = sum(1 for x in b_items if str(x.get("mode")) in ("vpn", "tcp_vpn_udp_direct"))
                dpi_cnt = sum(1 for x in b_items if str(x.get("mode")) == "direct_dpi")
                run_cnt = sum(1 for x in b_items if x.get("running"))
                self._home_apps_summary.configure(
                    text=f"Игры и программы: активно {run_cnt}  •  DPI: {dpi_cnt}  •  VPN: {vpn_cnt}"
                )
            if hasattr(self, "home_fix_bundle_cb") and hasattr(self, "_home_fix_bundle_map"):
                sorted_b = sorted(b_items, key=lambda x: (0 if x.get("running") else 1, str(x.get("name") or "").lower()))
                cb_vals: list[str] = []
                cb_map: dict[str, str] = {}
                for b_it in sorted_b:
                    bid = str(b_it.get("id") or "")
                    bname = str(b_it.get("name") or bid)
                    lbl = f"● {bname}" if b_it.get("running") else bname
                    cb_vals.append(lbl)
                    cb_map[lbl] = bid
                    cb_map[bname.lower()] = bid
                    cb_map[bid.lower()] = bid
                self._home_fix_bundle_map = cb_map
                try:
                    self.home_fix_bundle_cb.configure(values=cb_vals)
                    if not self.home_fix_bundle_var.get().strip() and cb_vals:
                        self.home_fix_bundle_var.set(cb_vals[0])
                except tk.TclError:
                    pass
            alerts_list = list(bundles_data.get("alerts") or snap.get("pending_bundle_alerts") or [])
            if hasattr(self, "_home_bundle_alert_frame"):
                for w in self._home_bundle_alert_btns.winfo_children():
                    w.destroy()
                if alerts_list:
                    al0 = alerts_list[0]
                    al_name = str(al0.get("bundle_name") or al0.get("process") or "Приложение")
                    al_id = str(al0.get("bundle_id") or "")
                    al_proc = str(al0.get("process") or "")
                    self._home_bundle_alert_lbl.configure(
                        text=f"У {al_name} проблемы со связью — подобрать другой маршрут?"
                    )
                    if al_id or al_proc:
                        self.make_button(
                            self._home_bundle_alert_btns,
                            "Подобрать маршрут",
                            lambda bid=al_id, pn=al_proc: self.on_escalate_bundle_alert(bid, pn),
                            "warn",
                            font=FONT_MICRO,
                            padx=8,
                            pady=2,
                        ).pack(side="left", padx=(0, 4))
                    self.make_button(
                        self._home_bundle_alert_btns,
                        "Скрыть",
                        lambda key=(al_id or al_proc): self.on_dismiss_bundle_alert(key),
                        "neutral",
                        font=FONT_MICRO,
                        padx=7,
                        pady=2,
                    ).pack(side="left")
                    if not self._home_bundle_alert_frame.winfo_manager():
                        self._home_bundle_alert_frame.pack(
                            fill="x", padx=18, pady=(6, 0), before=self._home_section1_lbl
                        )
                elif self._home_bundle_alert_frame.winfo_manager():
                    self._home_bundle_alert_frame.pack_forget()
            self._update_nav_badge(self.tab_home, f"!{len(alerts_list)}" if alerts_list else "")
            for al in alerts_list:
                al_key = str(al.get("bundle_id") or al.get("process") or "")
                al_name = str(al.get("bundle_name") or al.get("process") or "Приложение")
                if al_key and al_key not in self._notified_bundle_alerts:
                    self._notified_bundle_alerts.add(al_key)
                    if self._tray is not None:
                        self._tray.notify_bundle_issue(
                            al_name,
                            on_click=lambda: self._post(self._open_apps_from_tray),
                        )

        if hasattr(self, "_onboarding_frame"):
            need_onboard = (
                snap.get("network_profile") is None
                and not stack_running
                and not self._onboarding_dismissed
            )
            if need_onboard:
                if not self._onboarding_frame.winfo_manager():
                    self._onboarding_frame.pack(fill="x", padx=18, pady=(10, 0), before=self._home_section1_lbl)
            elif self._onboarding_frame.winfo_manager():
                self._onboarding_frame.pack_forget()
        preset_err = str(snap.get("preset_compile_error") or "")
        if preset_err:
            if preset_err != self._last_preset_err_shown:
                self._last_preset_err_shown = preset_err
                self.log_console(f"[ERROR] {preset_err}")
                self.set_status(preset_err, ERR_TEXT)
        else:
            self._last_preset_err_shown = ""
        if self._tray is not None:
            state_txt = "Защита ВКЛ" if stack_running else "Остановлен"
            self._tray.update_tooltip(f"netdoctor — {state_txt} (AS{asn})")
            self._tray.set_icon_state("active" if stack_running else "idle")

        guard = snap.get("unlocker_guard")
        if isinstance(guard, dict):
            enabled = bool(guard.get("enabled", True))
            self.unlocker_guard_var.set(enabled)
            uc_entry = getattr(self, "unlocker_custom_entry", None)
            try:
                uc_focused = uc_entry is not None and self.focus_get() is uc_entry
            except tk.TclError:
                uc_focused = False
            if not uc_focused:
                self.unlocker_custom_var.set(str(guard.get("custom_exclusions") or ""))
            self._unlocker_custom_synced = True
            if enabled:
                self.unlocker_status_label.configure(
                    text=(
                        f"Защита Antigravity Unlocker и hosts: АКТИВНА "
                        f"(исключено {guard.get('hosts_domains_count', 0)} доменов из hosts и "
                        f"{guard.get('hosts_proxy_ips_count', 0)} прокси-IP)"
                    ),
                    fg=OK_TEXT,
                )
            else:
                self.unlocker_status_label.configure(
                    text="⚠ Защита сторонних анлокеров и hosts отключена пользователем",
                    fg=WARN_TEXT,
                )

        if isinstance(snap.get("test_summary"), dict):
            self._update_test_summary_ui(snap["test_summary"])

        if "orchestrators" in snap and isinstance(snap["orchestrators"], dict):
            self.update_layer_cards(snap["orchestrators"])

        if isinstance(snap.get("vpn_sub_auto_update"), dict) and hasattr(self, "vpn_sub_auto_var"):
            sau = snap["vpn_sub_auto_update"]
            self.vpn_sub_auto_var.set(bool(sau.get("enabled", True)))
            hrs = int(round(float(sau.get("interval_hours") or 6)))
            if hasattr(self, "vpn_sub_interval_var"):
                self.vpn_sub_interval_var.set(f"{hrs} ч")

        if isinstance(snap.get("vpn_policy"), dict):
            self._vpn_policy = dict(snap["vpn_policy"])
            self._sync_vpn_mode_combo()

        self._db_domain_rows = list(snap.get("domain_rows") or [])
        self.populate_domain_table(merge_domain_and_live_rows(self._db_domain_rows, self.live_connections))
        self.populate_vpn_table(snap.get("vpn_nodes") or [])

    def _sync_active_preset_indicators(self) -> None:
        is_preset = self.active_preset_id != "auto"
        short_name = (
            self.active_preset_name[:34] + "…" if len(self.active_preset_name) > 36 else self.active_preset_name
        )
        if is_preset:
            self.home_preset_mode_pill.configure(text=f"🔒 Пресет: {short_name}", bg=OK_BG, fg=OK_TEXT)
            self.presets_active_lbl.configure(
                text=f"Активный пресет: {self.active_preset_name}  (оркестратор не перебирает правила)",
                fg=OK_TEXT,
            )
        else:
            self.home_preset_mode_pill.configure(text="● Авто-оркестратор", bg=INFO_BG, fg=ACCENT)
            self.presets_active_lbl.configure(
                text="Активный режим: Авто-оркестратор (подбор по доменам)",
                fg=ACCENT,
            )
        if self.active_preset_id in self._home_preset_id_to_label:
            self._preset_cb_syncing = True
            try:
                self.home_preset_var.set(self._home_preset_id_to_label[self.active_preset_id])
            finally:
                self._preset_cb_syncing = False
        elif not is_preset:
            self._preset_cb_syncing = True
            try:
                self.home_preset_var.set("Авто-оркестратор (подбор по доменам)")
            finally:
                self._preset_cb_syncing = False

    def _update_test_summary_ui(self, summary: dict[str, Any]) -> None:
        by_srv = summary.get("by_service") or {}
        labels = {"youtube": "YouTube", "discord": "Discord", "telegram": "Telegram"}
        for key, title in labels.items():
            pill = self._home_service_pills.get(key)
            if pill is None:
                continue
            info = by_srv.get(key)
            if not info:
                pill.configure(text=f"● {title}: —", bg=INPUT, fg=MUTED)
            else:
                rate = info.get("success_rate")
                rate_s = f"{rate:.0f}%" if rate is not None else "—"
                if info.get("ok"):
                    pill.configure(text=f"✔ {title}: {rate_s}", bg=OK_BG, fg=OK_TEXT)
                elif info.get("partial"):
                    pill.configure(text=f"◐ {title}: {rate_s}", bg=WARN_BG, fg=WARN_TEXT)
                else:
                    pill.configure(text=f"✖ {title}: {rate_s}", bg=ERR_BG, fg=ERR_TEXT)

        overall = summary.get("overall_success_rate")
        tested = int(summary.get("tested_domains") or 0)
        passing = int(summary.get("passing_domains") or 0)
        if overall is None or tested == 0:
            self.home_test_rate_pill.configure(text="Успех: —", bg=INFO_BG, fg=ACCENT)
            rate_str = "—"
        else:
            rate_str = f"{overall:.0f}% ({passing}/{tested})"
            if overall >= 80.0:
                self.home_test_rate_pill.configure(text=f"Успех: {rate_str}", bg=OK_BG, fg=OK_TEXT)
            elif overall >= 40.0:
                self.home_test_rate_pill.configure(text=f"Успех: {rate_str}", bg=WARN_BG, fg=WARN_TEXT)
            else:
                self.home_test_rate_pill.configure(text=f"Успех: {rate_str}", bg=ERR_BG, fg=ERR_TEXT)

        self._domains_test_summary_lbl.configure(
            text=(
                f"Успех тестов: {rate_str}  •  Подобрано: {len(self.all_rows)}  •  "
                f"Живых сокетов: {len(self.live_connections)}"
            )
        )

    def update_layer_cards(self, orch: dict[str, Any]) -> None:
        def _ru_plural(n: int, one: str, few: str, many: str) -> str:
            n_abs = abs(int(n)) % 100
            n1 = n_abs % 10
            if 11 <= n_abs <= 19:
                return many
            if n1 == 1:
                return one
            if 2 <= n1 <= 4:
                return few
            return many

        dns = orch.get("dns") or {}
        rtt_txt = f" ({dns['best_rtt_ms']} мс)" if dns.get("best_rtt_ms") is not None else ""
        dns_name = dns.get("best_name") or dns.get("best_server") or "—"
        mode_prefix = "Авто: " if self.dns_selection_mode != "manual" else ""
        self.card_dns_val.configure(
            text=f"{mode_prefix}{dns_name}{rtt_txt}",
            fg=OK_TEXT if dns.get("status") == "ok" else WARN_TEXT,
        )
        sd_sum = self.last_snapshot.get("smartdns_summary") or self.smartdns_summary or {}
        sd_on = bool(sd_sum.get("enabled", self.smartdns_enabled))
        if not sd_on:
            self.card_dns_sub.configure(text="SmartDNS: выкл")
        else:
            p_cnt = int(sd_sum.get("providers_count", 0))
            d_cnt = int(sd_sum.get("domains_count", 0))
            p_word = _ru_plural(p_cnt, "провайдер", "провайдера", "провайдеров")
            d_word = _ru_plural(d_cnt, "домен", "домена", "доменов")
            self.card_dns_sub.configure(text=f"SmartDNS: {p_cnt} {p_word} ({d_cnt} {d_word})")

        dpi = orch.get("dpi") or {}
        dpi_running = bool(dpi.get("running"))
        self.card_dpi_val.configure(
            text=f"{'АКТИВЕН' if dpi_running else 'ОЖИДАНИЕ'} • {dpi.get('domains_count', 0)} сайтов",
            fg=OK_TEXT if dpi_running else ACCENT,
        )
        if self.active_preset_id != "auto":
            short_p = self.active_preset_name[:26] + "…" if len(self.active_preset_name) > 28 else self.active_preset_name
            self.card_dpi_sub.configure(text=f"Пресет: {short_p}")
        else:
            top_s = dpi.get("top_strategy") or "не выбрана"
            self.card_dpi_sub.configure(text=f"Основная: {top_s}")

        vpn = orch.get("vpn") or {}
        vpn_running = bool(vpn.get("running"))
        vpn_phase = str(self.last_snapshot.get("vpn_refresh_phase") or "")
        vpn_phase_txt = str(self.last_snapshot.get("vpn_refresh_status_text") or "").strip()
        alive_txt = (
            f"{vpn.get('alive_count')}/{vpn.get('total_count', 0)} живых"
            if vpn.get("alive_count") is not None
            else f"Узлов: {vpn.get('total_count', 0)}"
        )
        ping_txt = f" ({vpn['best_ping_ms']} мс)" if vpn.get("best_ping_ms") is not None else ""
        vpn_val_prefix = (
            "ПРОВЕРКА..."
            if vpn_phase == "checking"
            else (
                "БЕЗ VPN"
                if vpn_phase == "all_unavailable"
                else ("АКТИВЕН" if vpn_running else "ГОТОВ")
            )
        )
        self.card_vpn_val.configure(
            text=f"{vpn_val_prefix} • {alive_txt}{ping_txt}",
            fg=(
                WARN_TEXT
                if vpn_phase in ("checking", "all_unavailable")
                else (OK_TEXT if vpn_running else (WARN_TEXT if vpn.get("total_count", 0) else MUTED))
            ),
        )
        tg_ok = "✔" if (vpn.get("tg_proxy_running") or vpn.get("tg_proxy_alive")) else "выкл"
        best_n = str(vpn.get("best_node") or "").strip()
        sel_mode = str(vpn.get("selection_mode") or self._vpn_policy.get("mode") or "auto")
        mode_short = "Приор." if sel_mode == "priority" else "Авто"
        best_short = (best_n[:18] + "…") if len(best_n) > 20 else best_n
        node_part = f" • {vpn_phase_txt}" if vpn_phase_txt else (f" • {mode_short}: {best_short}" if best_short else "")
        proc_part = f" • {len(self._vpn_processes)} прил." if self._vpn_processes else ""
        self.card_vpn_sub.configure(text=f"Через VPN: {vpn.get('vpn_domains_count', 0)} сайтов{proc_part} • TG-WS: {tg_ok}{node_part}")

        rt = orch.get("realtime") or {}
        needs_fix = int(rt.get("needs_fix_count", 0))
        ts = self.last_snapshot.get("test_summary") or {}
        overall = ts.get("overall_success_rate")
        rate_s = f" • Успех {overall:.0f}%" if overall is not None else ""
        self.card_rt_val.configure(
            text=f"{rt.get('active_connections', 0)} сокетов • {rt.get('apps_count', 0)} прилож.",
            fg=WARN_TEXT if needs_fix > 0 else (OK_TEXT if self.radar_enabled else MUTED),
        )
        self.card_rt_sub.configure(
            text=f"Ждут починки: {needs_fix}{rate_s}"
        )

    # ---------------------------------------------------------------- domains table

    def sort_domains(self, column: str) -> None:
        prev_col, prev_rev = self._sort_state
        self._sort_state = (column, (not prev_rev) if prev_col == column else False)
        for cid, title, _width, _anchor in DOMAIN_COLUMNS:
            arrow = (" ▼" if self._sort_state[1] else " ▲") if cid == column else ""
            self.domain_tree.heading(cid, text=f"{title}{arrow}")
        self.populate_domain_table()

    def _sort_key(self, row: dict[str, Any]) -> Any:
        col = self._sort_state[0]
        if col == "ttfb":
            return float(row.get("ttfb_ms") or row.get("last_test_latency_ms") or 0)
        if col == "success":
            sr = row.get("success_rate")
            return float(sr) if sr is not None else -1.0
        if col == "test":
            lo = row.get("last_test_ok")
            return 2 if lo is True else (1 if lo is False else 0)
        if col == "sockets":
            dom = str(row.get("domain") or "").lower()
            return self._sock_counts.get(dom, 0)
        if col == "updated":
            return str(row.get("updated_at") or "")
        if col == "layer":
            return str(row.get("layer") or "")
        if col == "protocol":
            return str(row.get("protocol") or "")
        if col == "strategy":
            return str(row.get("strategy_id") or "")
        if col == "verdicts":
            return ",".join(row.get("verdicts") or [])
        if col == "fallback":
            return ",".join(row.get("fallback_strategies") or [])
        return (str(row.get("domain") or ""), str(row.get("protocol") or ""))

    def populate_domain_table(self, rows: list[dict[str, Any]] | None = None) -> None:
        """Differentially update the domain Treeview without resetting scroll position."""
        if rows is not None:
            self.all_rows = list(rows)

        # Count live sockets per domain once (O(C) instead of O(D*C)) so Domains table sorts & renders fast
        sock_counts: dict[str, int] = {}
        for c in self.live_connections:
            cdom = str(c.get("domain") or "").strip().lower()
            mdom = str(c.get("matched_domain") or "").strip().lower()
            if cdom and cdom != "—":
                sock_counts[cdom] = sock_counts.get(cdom, 0) + 1
            if mdom and mdom != "—" and mdom != cdom:
                sock_counts[mdom] = sock_counts.get(mdom, 0) + 1
        self._sock_counts = sock_counts

        needle = self.search_var.get()
        layer = self.layer_filter_var.get()
        visible = [r for r in self.all_rows if row_matches(r, needle, layer)]
        visible.sort(key=self._sort_key, reverse=self._sort_state[1])

        prev_selected = row_iid(self.selected_row) if self.selected_row else None
        ordered_iids: list[str] = []
        new_rows_by_iid: dict[str, dict[str, Any]] = {}
        values_by_iid: dict[str, tuple[Any, ...]] = {}
        tags_by_iid: dict[str, tuple[str, ...]] = {}
        for row in visible:
            iid = row_iid(row)
            if iid in new_rows_by_iid:
                continue
            new_rows_by_iid[iid] = row
            ordered_iids.append(iid)

            dom = str(row.get("domain", ""))
            dom_display = f"📌 {dom}" if row.get("pinned") else dom

            last_ok = row.get("last_test_ok")
            last_ms = row.get("last_test_latency_ms")
            if last_ok is True:
                test_txt = f"✔ {float(last_ms):.0f}ms" if last_ms is not None else "✔ OK"
            elif last_ok is False:
                test_txt = f"✖ {row.get('last_test_stage') or 'сбой'}"
            else:
                test_txt = "—"

            sr = row.get("success_rate")
            t_tot = int(row.get("test_total") or 0)
            t_pass = int(row.get("test_passed") or 0)
            success_txt = f"{float(sr):.0f}% ({t_pass}/{t_tot})" if (sr is not None and t_tot > 0) else "—"

            scnt = int(row.get("active_sockets") or 0) or sock_counts.get(dom.lower(), 0)
            sock_txt = f"⚡ {scnt}" if scnt > 0 else "—"

            ping_val = row.get("last_test_latency_ms") if row.get("last_test_latency_ms") is not None else row.get("ttfb_ms")
            values_by_iid[iid] = (
                dom_display,
                str(row.get("protocol", "")).upper(),
                ", ".join(row.get("verdicts") or []) or "—",
                row.get("layer", ""),
                row.get("strategy_id") or "—",
                test_txt,
                success_txt,
                sock_txt,
                ", ".join(row.get("fallback_strategies") or []) or "—",
                _num(ping_val, 0),
                format_updated(row.get("updated_at")),
            )
            tags_by_iid[iid] = (row_tag(row),)

        existing_children = set(self.domain_tree.get_children())
        wanted_set = set(ordered_iids)
        obsolete = [cid for cid in existing_children if cid not in wanted_set]
        if obsolete:
            self.domain_tree.delete(*obsolete)

        for idx, iid in enumerate(ordered_iids):
            if iid in existing_children:
                self.domain_tree.item(iid, values=values_by_iid[iid], tags=tags_by_iid[iid])
                self.domain_tree.move(iid, "", idx)
            else:
                self.domain_tree.insert("", idx, iid=iid, values=values_by_iid[iid], tags=tags_by_iid[iid])

        self.rows_by_iid = new_rows_by_iid
        if prev_selected and prev_selected in self.rows_by_iid:
            if self.domain_tree.selection() != (prev_selected,):
                self.domain_tree.selection_set(prev_selected)
            self.selected_row = self.rows_by_iid[prev_selected]
            self.show_inspector(self.selected_row, sync_controls=False)
        elif prev_selected:
            self.selected_row = None
            self.show_inspector(None)

        badge_txt = f"{len(self.rows_by_iid)}/{len(self.all_rows)}"
        self.notebook.tab(self.tab_domains, text=f"Монитор и правила ({badge_txt})")
        self._update_nav_badge(self.tab_domains, badge_txt)
        self._restyle_button(
            self._subtab_domains_btn,
            f"Сайты ({len(self.rows_by_iid)})",
            "pill_active" if self._domains_subview_mode == "domains" else "neutral",
        )

    def on_domain_select(self, _event: Any = None) -> None:
        sel = self.domain_tree.selection()
        if not sel:
            return
        row = self.rows_by_iid.get(sel[0])
        if row is None:
            return
        same_row = self.selected_row is not None and row_iid(self.selected_row) == sel[0]
        self.selected_row = row
        # Programmatic re-selection on refresh must not overwrite user's in-progress manual layer/strategy choice
        self.show_inspector(row, sync_controls=not same_row)

    def show_inspector(self, row: dict[str, Any] | None, sync_controls: bool = True) -> None:
        w = self.inspector
        if row is None:
            if self._inspector_sig is not None or not w.get("1.0", "end-1c").strip():
                self._inspector_sig = None
                self.inspector_title.configure(text="Выберите сайт в таблице выше, чтобы увидеть результаты проб")
                w.configure(state="normal")
                w.delete("1.0", "end")
                w.insert(
                    "1.0",
                    "Выберите любой сайт в таблице выше — здесь появятся результаты тестов доступности (%), "
                    "проб DNS/TCP/TLS/QUIC, подобранная стратегия и параметры обхода.\n",
                    "muted",
                )
                w.configure(state="disabled")
            return

        sig = (
            row.get("domain"),
            row.get("protocol"),
            row.get("layer"),
            row.get("strategy_id"),
            bool(row.get("pinned")),
            row.get("success_rate"),
            row.get("test_total"),
            row.get("last_test_layer"),
            row.get("last_tested_at"),
            tuple(row.get("verdicts") or ()),
            row.get("status"),
            row.get("consecutive_fails"),
            row.get("ttfb_ms"),
            row.get("throughput_kbps"),
            tuple(row.get("fallback_strategies") or ()),
            repr(row.get("probes") or {}),
        )
        if not sync_controls and sig == self._inspector_sig:
            return
        self._inspector_sig = sig

        try:
            prev_y = w.yview()[0] if not sync_controls else 0.0
        except tk.TclError:
            prev_y = 0.0

        w.configure(state="normal")
        w.delete("1.0", "end")

        proto = str(row.get("protocol", "")).upper()
        pin_mark = "  📌 ЗАКРЕПЛЕНО" if row.get("pinned") else ""
        self.inspector_title.configure(text=f"Инспектор: {row.get('domain', '')}  [{proto}]{pin_mark}")
        if hasattr(self, "unpin_btn"):
            self._restyle_button(
                self.unpin_btn,
                "Снять фиксацию" if row.get("pinned") else "Зафиксировать",
                "warn" if row.get("pinned") else "neutral",
            )

        raw_verdicts = list(row.get("verdicts") or [])
        verdict_readable = ", ".join(verdict_human_label(v) for v in raw_verdicts) or "—"
        w.insert("end", "Диагноз:     ", "h")
        w.insert(
            "end",
            f"{verdict_readable}\n",
            "ok" if raw_verdicts == ["ok"] else ("muted" if not raw_verdicts else "warn"),
        )
        w.insert("end", "Слой:        ", "h")
        w.insert("end", f"{row.get('layer', '')}   ")
        w.insert("end", "Статус: ", "h")
        status = str(row.get("status", ""))
        w.insert("end", status, "ok" if status == "active" else "bad")
        w.insert("end", f"   ошибок={row.get('consecutive_fails', 0)}   закреплено={'Да' if row.get('pinned') else 'Нет'}\n")

        # Real connectivity test statistics
        t_tot = int(row.get("test_total") or 0)
        t_pass = int(row.get("test_passed") or 0)
        sr = row.get("success_rate")
        cur_layer_lbl = str(row.get("layer") or "—")
        w.insert("end", f"\nТесты доступности (слой: {cur_layer_lbl})\n", "h")
        if t_tot > 0 and sr is not None:
            tag = "ok" if float(sr) >= 80.0 else ("warn" if float(sr) >= 40.0 else "bad")
            w.insert("end", f"  Успешность: {float(sr):.0f}% ({t_pass}/{t_tot})", tag)
            if row.get("last_test_latency_ms") is not None:
                w.insert("end", f"   •   последний ответ: {float(row['last_test_latency_ms']):.0f} мс")
            if row.get("last_test_error"):
                w.insert("end", f"\n  Последняя ошибка: {row['last_test_error']}", "bad")
            w.insert("end", "\n")
            for rt in (row.get("recent_tests") or [])[:3]:
                mark = "✔" if rt.get("ok") else "✖"
                ms_s = f"{float(rt['latency_ms']):.0f}ms" if rt.get("latency_ms") is not None else rt.get("stage", "")
                rt_layer = str(rt.get("layer") or "").strip()
                layer_s = f"/{rt_layer}" if rt_layer else ""
                w.insert(
                    "end",
                    f"    {mark} {format_updated(rt.get('tested_at'))}  [{rt.get('stage') or 'https'}{layer_s}]  {ms_s}\n",
                    "ok" if rt.get("ok") else "bad",
                )
        else:
            w.insert("end", "  (ещё не тестировался — нажмите «▶ Тест»)\n", "muted")

        w.insert("end", "\nРезультаты сетевых проб\n", "h")
        probe_lines = format_probe_lines(row.get("probes") or {})
        if not probe_lines:
            w.insert("end", "  (нет данных — запустите диагностику)\n", "muted")
        for label, text, status_tag in probe_lines:
            icon = "✔" if status_tag == "ok" else ("✖" if status_tag == "bad" else "—")
            w.insert("end", f"  {icon} {label:<7}", "h")
            w.insert("end", f"{text}\n", status_tag)

        w.insert("end", "\nСтратегия\n", "h")
        w.insert("end", f"  {row.get('strategy_id') or '—'}")
        if row.get("tier") is not None:
            w.insert("end", f"   (уровень {row['tier']})", "muted")
        w.insert("end", "\n")
        if row.get("strategy_description"):
            w.insert("end", f"  {row['strategy_description']}\n", "muted")
        fallback = row.get("fallback_strategies") or []
        if fallback:
            w.insert("end", "  Запасные: ", "h")
            w.insert("end", ", ".join(fallback) + "\n")
        args = row.get("strategy_args") or []
        if args:
            w.insert("end", "\nАргументы winws2\n", "h")
            for arg in args:
                w.insert("end", f"  {arg}\n", "args")
        w.configure(state="disabled")
        if not sync_controls and prev_y > 0.0:
            try:
                w.yview_moveto(prev_y)
            except tk.TclError:
                pass

        if sync_controls:
            layer = str(row.get("layer") or "dpi")
            self.override_layer_var.set(layer)
            self._override_layer_hint_lbl.configure(text=OVERRIDE_LAYER_HINTS.get(layer.lower(), ""))
            self._refresh_strategy_choices(str(row.get("protocol", "")))
            self.override_strategy_var.set(row.get("strategy_id") or "")

    def _on_override_layer_changed(self) -> None:
        layer = (self.override_layer_var.get() or "dpi").lower()
        self._override_layer_hint_lbl.configure(text=OVERRIDE_LAYER_HINTS.get(layer, ""))
        proto = str(self.selected_row.get("protocol", "")) if self.selected_row else ""
        self._refresh_strategy_choices(proto)
        if layer == "dpi":
            excluded = {"", "pass", "none", "1", "vpn-select", "vpn-auto", "byedpi-out"}
            valid_ids = [
                str(s.get("id")).strip()
                for s in self.catalog
                if str(s.get("id") or "").strip().lower() not in excluded
                and (not proto or str(s.get("protocol", "")).lower() == proto.lower())
            ]
            cur = (self.override_strategy_var.get() or "").strip()
            if valid_ids and (not cur or cur not in valid_ids):
                chosen = ""
                sel_dom = str((self.selected_row or {}).get("domain") or "").strip().lower()
                if sel_dom:
                    cluster_doms = {d.lower() for d in get_atomic_cluster_domains(sel_dom)}
                    if cluster_doms:
                        rows_iter = list(getattr(self, "all_rows", None) or ())
                        if not rows_iter:
                            rows_iter = list((getattr(self, "rows_by_iid", None) or {}).values())
                        for r in rows_iter:
                            r_dom = str(r.get("domain") or "").strip().lower()
                            r_sid = str(r.get("strategy_id") or "").strip()
                            if (
                                str(r.get("layer") or "").lower() == "dpi"
                                and r_sid in valid_ids
                                and (r_dom in cluster_doms or any(r_dom.endswith("." + cd) for cd in cluster_doms))
                            ):
                                chosen = r_sid
                                break
                if not chosen:
                    snap = getattr(self, "last_snapshot", None) or {}
                    prof = snap.get("network_profile") if isinstance(snap.get("network_profile"), dict) else {}
                    best_tls = str(snap.get("best_tls_strategy") or prof.get("best_tls_strategy") or "").strip()
                    if best_tls and best_tls in valid_ids:
                        chosen = best_tls
                self.override_strategy_var.set(chosen or valid_ids[0])

    def _refresh_strategy_choices(self, protocol: str = "") -> None:
        layer = (self.override_layer_var.get() or "dpi").lower()
        if layer == "dns":
            dns_ids = [f"dns:{s['id']}" for s in self.dns_catalog if s.get("id")]
            self.override_strategy_cb.configure(values=["", "doh", *dns_ids])
            return
        if layer == "vpn":
            self.override_strategy_cb.configure(values=["vpn-select", "byedpi-out", ""])
            return
        if layer == "direct":
            self.override_strategy_cb.configure(values=[""])
            return
        ids = [
            str(s.get("id"))
            for s in self.catalog
            if not protocol or str(s.get("protocol", "")).lower() == protocol.lower()
        ]
        self.override_strategy_cb.configure(values=[""] + ids)

    # ---------------------------------------------------------------- real-time radar tab

    def populate_connections_table(
        self,
        connections: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
        *,
        refresh_domains: bool = True,
    ) -> None:
        """Differentially update Live Connections table without jumping scroll position."""
        self.live_connections = list(connections)
        if events is not None:
            self._last_conn_events = list(events)
        prev_selected = conn_iid(self.selected_conn) if self.selected_conn else None

        total = len(connections)
        protected_cnt = sum(1 for c in connections if str(c.get("health") or "") == "protected")
        needs_fix_cnt = sum(1 for c in connections if str(c.get("health") or "") == "needs_fix")
        direct_cnt = max(0, total - protected_cnt - needs_fix_cnt)
        vpn_proc_note = f"  •  В VPN: {len(self._vpn_processes)} прил." if self._vpn_processes else ""
        self._rt_summary_lbl.configure(
            text=(
                f"Всего: {total}  •  Под защитой: {protected_cnt}  •  "
                f"Требуют обхода: {needs_fix_cnt}  •  Напрямую: {direct_cnt}{vpn_proc_note}"
            ),
            fg=WARN_TEXT if needs_fix_cnt > 0 else FG_SOFT,
        )
        if hasattr(self, "_rt_metric_total"):
            self._rt_metric_total.configure(text=str(total))
            self._rt_metric_prot.configure(text=str(protected_cnt))
            self._rt_metric_fix.configure(text=str(needs_fix_cnt), fg=WARN_TEXT if needs_fix_cnt > 0 else LAVENDER)
        if hasattr(self, "sparkline_canvas"):
            self.sparkline_canvas.push_sample(total, protected_cnt)

        health_labels = {
            "needs_fix": "⚠ Нужна починка",
            "protected": "✔ Под защитой",
            "direct": "● Напрямую",
        }
        ordered_iids: list[str] = []
        new_conns_by_iid: dict[str, dict[str, Any]] = {}
        values_by_iid: dict[str, tuple[Any, ...]] = {}
        tags_by_iid: dict[str, tuple[str, ...]] = {}
        for c in connections:
            health = str(c.get("health") or "direct")
            if self.conn_health_filter != "ALL" and health != self.conn_health_filter:
                continue
            iid = conn_iid(c)
            if iid in new_conns_by_iid:
                continue
            new_conns_by_iid[iid] = c
            ordered_iids.append(iid)
            if str(c.get("layer")) == "unlocker":
                badge_text = "🛡 Анлокер / hosts"
            else:
                badge_text = health_labels.get(health, health)
            route_disp = format_connection_route_display(c)
            rule_disp = str(c.get("rule_display") or "—")
            net_ip_disp = str(
                c.get("net_ip_display")
                or f"{str(c.get('protocol', '')).upper()} {c.get('remote', '')}".strip()
            )
            values_by_iid[iid] = (
                c.get("process", ""),
                c.get("domain", "—"),
                c.get("remote", ""),
                str(c.get("protocol", "")).upper(),
                c.get("socket_status", ""),
                route_disp,
                rule_disp,
                net_ip_disp,
                c.get("strategy_id") or "—",
                badge_text,
            )
            tags_by_iid[iid] = (health if health in ("protected", "needs_fix", "direct") else "direct",)

        existing_children = set(self.conn_tree.get_children())
        wanted_set = set(ordered_iids)
        obsolete = [cid for cid in existing_children if cid not in wanted_set]
        if obsolete:
            self.conn_tree.delete(*obsolete)

        for idx, iid in enumerate(ordered_iids):
            if iid in existing_children:
                self.conn_tree.item(iid, values=values_by_iid[iid], tags=tags_by_iid[iid])
                self.conn_tree.move(iid, "", idx)
            else:
                self.conn_tree.insert("", idx, iid=iid, values=values_by_iid[iid], tags=tags_by_iid[iid])

        self.conns_by_iid = new_conns_by_iid
        if prev_selected and prev_selected in self.conns_by_iid:
            self.conn_tree.selection_set(prev_selected)
            self.selected_conn = self.conns_by_iid[prev_selected]

        self._restyle_button(
            self._subtab_conns_btn,
            f"Активные подключения ({len(self.conns_by_iid)})",
            "pill_active" if self._domains_subview_mode == "connections" else "neutral",
        )
        new_sock_counts: dict[str, int] = {}
        for c in connections:
            cdom = str(c.get("domain") or "").strip().lower()
            mdom = str(c.get("matched_domain") or "").strip().lower()
            if cdom and cdom != "—":
                new_sock_counts[cdom] = new_sock_counts.get(cdom, 0) + 1
            if mdom and mdom != "—" and mdom != cdom:
                new_sock_counts[mdom] = new_sock_counts.get(mdom, 0) + 1
        if refresh_domains and self.all_rows and new_sock_counts != self._sock_counts:
            self.populate_domain_table()
        if isinstance(self.last_snapshot.get("test_summary"), dict):
            self._update_test_summary_ui(self.last_snapshot["test_summary"])

        if events is not None:
            w = self.realtime_feed
            w.configure(state="normal")
            w.delete("1.0", "end")
            if not events:
                w.insert("1.0", "(ожидание событий реального времени…)", "muted")
            else:
                for ev in events:
                    stamp = f"[{ev.get('timestamp', '')}] "
                    body = f"{ev.get('process', '')} • {ev.get('domain', '')}: {ev.get('action', '')}\n"
                    w.insert("end", stamp, "muted")
                    w.insert("end", body, "ok")
            w.configure(state="disabled")

    def _sync_conn_vpn_btn(self) -> None:
        if not hasattr(self, "conn_vpn_btn"):
            return
        proc = str((self.selected_conn or {}).get("process") or "").strip()
        proc_name = Path(proc.replace("\\", "/")).name
        cur_low = {p.lower() for p in self._vpn_processes}
        in_vpn = bool(proc_name and proc_name.lower() in cur_low)
        self._restyle_button(
            self.conn_vpn_btn,
            "Убрать из VPN" if in_vpn else "Через VPN",
            "warn" if in_vpn else "cyan_ghost",
        )

    def on_conn_select(self, _event: Any = None) -> None:
        sel = self.conn_tree.selection()
        if sel:
            self.selected_conn = self.conns_by_iid.get(sel[0])
        self._sync_conn_vpn_btn()

    def refresh_realtime_async(self, auto_heal: bool = False) -> None:
        if self._rt_busy or self._closed:
            return
        self._rt_busy = True

        def done(res: dict[str, Any]) -> None:
            self._rt_busy = False
            conns = res.get("connections") or []
            events = res.get("events") or []
            self.populate_connections_table(conns, events, refresh_domains=False)
            all_conns = res.get("all_connections")
            if isinstance(all_conns, list):
                self.populate_domain_table(all_conns)
            elif self._db_domain_rows:
                self.populate_domain_table(merge_domain_and_live_rows(self._db_domain_rows, conns))
            healed = res.get("healed") or []
            deferred = res.get("reload_deferred") or []
            if healed:
                names = ", ".join(f"{h['domain']}→{h.get('strategy_id') or h['layer']}" for h in healed)
                self.log_console(f"Live-Радар автоподбор: {names}")
                self.set_status(f"Live-Радар подобрал: {names}", OK_TEXT)
                if deferred:
                    self.log_console(
                        f"Перезапуск {', '.join(deferred)} отложен — есть активные рабочие соединения"
                    )
                self.refresh_async()

        def failed(exc: Exception) -> None:
            self._rt_busy = False
            self.log_console(f"[ERROR] Live-монитор: {exc}")

        def runner() -> None:
            try:
                if auto_heal:
                    res = self.backend.run_realtime_auto_heal_tick(max_domains_per_tick=3, require_running=True)
                else:
                    res = self.backend.scan_live_connections()
            except Exception as exc:  # noqa: BLE001
                self._post(failed, exc)
            else:
                self._post(done, res)

        threading.Thread(target=runner, name="gui-realtime", daemon=True).start()

    def _realtime_tick(self) -> None:
        if self._closed or self._exiting:
            return
        hidden = self._is_window_hidden()
        stack_running = bool(self.last_snapshot.get("running"))
        can_auto_heal = bool(self.auto_heal_var.get()) and stack_running
        should_scan = (not hidden) or (self.active_preset_id == "auto" and can_auto_heal)
        if self.radar_enabled and self._busy == 0 and should_scan:
            self.refresh_realtime_async(auto_heal=can_auto_heal)
        self._realtime_job = self.after(self.REALTIME_INTERVAL_MS, self._realtime_tick)

    def on_toggle_radar(self) -> None:
        self.radar_enabled = not self.radar_enabled
        if self.radar_enabled:
            self._restyle_button(self.radar_btn, "⏹ Остановить мониторинг", "danger")
            self.refresh_realtime_async(
                auto_heal=bool(self.auto_heal_var.get()) and bool(self.last_snapshot.get("running"))
            )
        else:
            self._restyle_button(self.radar_btn, "▶ Запустить мониторинг", "cyan_ghost")
        if self.last_snapshot:
            self.apply_snapshot(self.last_snapshot)

    def on_toggle_auto_heal(self) -> None:
        enabled = bool(self.auto_heal_var.get())

        def runner() -> None:
            try:
                if hasattr(self.backend, "set_auto_heal_enabled"):
                    self.backend.set_auto_heal_enabled(enabled)
            except Exception as exc:  # noqa: BLE001
                self._post(self.log_console, f"[ERROR] Переключение авто-хила: {exc}")
                self._post(self.set_status, f"Ошибка сохранения авто-хила: {exc}", ERR_TEXT)

        threading.Thread(target=runner, name="gui-autoheal-save", daemon=True).start()

    def on_heal_selected_connection(self) -> None:
        if not self.selected_conn:
            self.set_status("Выберите соединение в таблице Live-Радара", WARN_TEXT)
            return
        proc_name = str(self.selected_conn.get("process") or "").strip()
        matched_b_id: str | None = None
        if proc_name:
            try:
                cached_bundles = (self.last_snapshot.get("bundles") if isinstance(self.last_snapshot, dict) else None) or []
                p_low = Path(proc_name.replace("\\", "/")).name.lower()
                for b in cached_bundles:
                    if any(Path(str(p).replace("\\", "/")).name.lower() == p_low for p in (b.get("processes") or ())):
                        matched_b_id = str(b.get("id") or "").strip() or None
                        break
                if matched_b_id is None and not cached_bundles:
                    pass
            except Exception:  # noqa: BLE001
                matched_b_id = None
            if matched_b_id is not None:
                self.on_find_best_bypass_bundle(matched_b_id, allow_downshift=False)
                return

        domain = str(self.selected_conn.get("domain") or "")
        if not domain or domain == "—":
            if proc_name:
                self.on_find_best_bypass_bundle(proc_name, allow_downshift=False)
                return
            self.set_status(
                f"У IP {self.selected_conn.get('remote_ip')} не определено доменное имя — добавьте сайт на вкладке «Сайты»",
                WARN_TEXT,
            )
            return

        def done(res: dict[str, Any]) -> None:
            self._apply_domain_bypass_result(domain, res)

        self.run_bg(
            f"Подбор для {domain}",
            lambda: self.backend.find_best_bypass_for_domain(domain, budget="interactive"),
            done,
        )

    # ---------------------------------------------------------------- service / config helpers

    def refresh_previews_async(self) -> None:
        def runner() -> None:
            try:
                previews = self.backend.read_config_preview()
            except Exception as exc:  # noqa: BLE001
                previews = {"error": f"[не удалось прочитать конфиги: {exc}]"}
            self._post(self.set_previews, previews)

        threading.Thread(target=runner, name="gui-preview", daemon=True).start()

    def set_previews(self, previews: dict[str, str]) -> None:
        self.config_previews = previews
        names = list(previews.keys())
        self.file_cb.configure(values=names)
        if names:
            if self.file_var.get() not in previews:
                self.file_var.set(names[0])
            self.show_selected_file()
        else:
            self.file_var.set("")
            self._set_text(self.preview, "(конфиги ещё не сгенерированы — нажмите «Включить защиту»)")

    def show_selected_file(self) -> None:
        self._set_text(self.preview, self.config_previews.get(self.file_var.get(), ""))

    def load_catalog_async(self) -> None:
        def done(catalog: list[dict[str, Any]]) -> None:
            self.catalog = catalog
            proto = str(self.selected_row.get("protocol", "")) if self.selected_row else ""
            self._refresh_strategy_choices(proto)

        def runner() -> None:
            try:
                catalog = self.backend.get_strategies_catalog()
            except Exception:  # noqa: BLE001
                return
            self._post(done, catalog)

        threading.Thread(target=runner, name="gui-catalog", daemon=True).start()

    def _iface(self) -> int | None:
        raw = self.iface_var.get().strip()
        if not raw:
            return None
        try:
            return int(raw)
        except ValueError:
            raise ValueError(f"ifIndex должен быть числом, получено: {raw!r}") from None

    def _after_change(self) -> None:
        self.refresh_async()
        self.refresh_previews_async()

    # ---------------------------------------------------------------- VPN / logs tab

    def _sync_vpn_mode_combo(self) -> None:
        if not hasattr(self, "vpn_mode_var"):
            return
        self._vpn_mode_syncing = True
        try:
            mode = str(self._vpn_policy.get("mode") or "auto")
            self.vpn_mode_var.set(VPN_MODE_PRIORITY_LABEL if mode == "priority" else VPN_MODE_AUTO_LABEL)
            if hasattr(self, "vpn_ai_auto_btn"):
                ai_pref = str(self._vpn_policy.get("ai_node") or "").strip()
                if ai_pref:
                    self.vpn_ai_auto_btn.configure(
                        text="AI: Сбросить → Авто",
                        bg=PILL_ACTIVE_BG,
                        fg=ACCENT,
                        highlightbackground=PILL_ACTIVE_BORDER,
                    )
                else:
                    self.vpn_ai_auto_btn.configure(
                        text="AI: Авто ✓",
                        bg=INPUT,
                        fg=MUTED,
                        highlightbackground=BORDER,
                    )
        finally:
            self._vpn_mode_syncing = False

    def _active_vpn_node_from_snap(self) -> str:
        vpn_orch = (self.last_snapshot.get("orchestrators") or {}).get("vpn") or {}
        return str(vpn_orch.get("best_node") or "").strip()

    def _selected_vpn_node(self) -> dict[str, Any] | None:
        sel = self.vpn_tree.selection() if hasattr(self, "vpn_tree") else ()
        if not sel:
            return None
        node_row = self._vpn_nodes_by_iid.get(sel[0])
        if isinstance(node_row, dict):
            return node_row
        vals = self.vpn_tree.item(sel[0], "values")
        if vals and len(vals) >= 2:
            raw_name = str(vals[1]).lstrip("▶ ").split(" [⚡", 1)[0].strip()
            for n in self.last_snapshot.get("vpn_nodes") or []:
                if raw_name in (str(n.get("tag") or "").strip(), str(n.get("display_name") or "").strip()):
                    return n
        return None

    def on_vpn_hide_dead_toggle(self) -> None:
        self._vpn_signature = ""
        self.populate_vpn_table((self.last_snapshot or {}).get("vpn_nodes") or [])

    def populate_vpn_table(self, nodes: list[dict[str, Any]]) -> None:
        active_vpn_node = self._active_vpn_node_from_snap()
        vpn_orch = ((self.last_snapshot or {}).get("orchestrators") or {}).get("vpn") or {}
        active_ai_node = str(vpn_orch.get("ai_node") or self._vpn_policy.get("ai_node") or "").strip()
        subs_meta = (self.last_snapshot or {}).get("subscriptions_meta") or []
        filter_sub_id = getattr(self, "_vpn_filter_sub_id", None)
        hide_dead = bool(self.vpn_hide_dead_var.get()) if hasattr(self, "vpn_hide_dead_var") else False
        node_sig = tuple(
            (
                str(n.get("tag") or "").strip(),
                str(n.get("cb_state") or "closed"),
                str(n.get("last_error") or ""),
                n.get("ping_ms"),
                n.get("ewma_rtt_ms"),
                n.get("alive"),
                int(n.get("consecutive_fails") or 0),
                n.get("clean_egress"),
                str(n.get("clean_egress_reason") or ""),
                bool(n.get("geo_ru_tainted")),
                str(n.get("effective_geo") or ""),
                bool(n.get("is_active") or (active_vpn_node and str(n.get("tag") or "").strip() == active_vpn_node)),
                bool(n.get("is_ai_active") or (active_ai_node and str(n.get("tag") or "").strip() == active_ai_node)),
                n.get("priority"),
                bool(n.get("enabled", True)),
                bool(n.get("tunnel_verified")),
                str(n.get("probe_result") or ""),
            )
            for n in nodes
            if isinstance(n, dict)
        )
        signature = repr((node_sig, self._vpn_policy, active_vpn_node, active_ai_node, subs_meta, filter_sub_id, hide_dead))
        if signature == self._vpn_signature:
            return
        self._vpn_signature = signature
        self._populate_vpn_subs_tree(subs_meta)
        prev_node = self._selected_vpn_node()
        prev_sel_tag = str(prev_node.get("tag") or "").strip() if isinstance(prev_node, dict) else ""

        self.vpn_tree.delete(*self.vpn_tree.get_children())
        self._vpn_nodes_by_iid = {}

        mode = str(self._vpn_policy.get("mode") or "auto")
        pref_tag = str(self._vpn_policy.get("priority_node") or "").strip()
        alive_cnt = 0
        gemini_ok_cnt = 0
        real_cnt = 0
        ph_cnt = 0
        restore_iid: str | None = None

        filtered_nodes = (
            [n for n in nodes if str(n.get("subscription_id") or "") == filter_sub_id]
            if filter_sub_id
            else nodes
        )

        prepared: list[tuple[tuple[int, float, int, str], dict[str, Any], tuple[str, ...], str, str]] = []
        for node in filtered_nodes:
            tag_str = str(node.get("tag") or "").strip()
            is_ph = bool(node["is_placeholder"]) if "is_placeholder" in node else is_placeholder_node(node)
            is_builtin_auto = bool(node["is_builtin_auto"]) if "is_builtin_auto" in node else is_auto_select_node(node)
            enabled = bool(node.get("enabled", True))
            try:
                prio = int(node.get("priority") if node.get("priority") is not None else 100)
            except (TypeError, ValueError):
                prio = 100

            if is_ph:
                ph_cnt += 1
                prio_txt = "—"
            else:
                real_cnt += 1
                if (pref_tag and tag_str == pref_tag) or prio == 1:
                    prio_txt = "★ #1"
                elif prio < 100:
                    prio_txt = f"#{prio}"
                elif mode == "priority":
                    prio_txt = "Резерв"
                else:
                    prio_txt = "Авто"

            is_active = bool(node.get("is_active") or (active_vpn_node and tag_str == active_vpn_node))
            is_ai_active = bool(node.get("is_ai_active") or (active_ai_node and tag_str == active_ai_node))
            if not is_ph:
                if is_active and is_ai_active:
                    prio_txt = f"MAIN+AI • {prio_txt}"
                elif is_active:
                    prio_txt = f"MAIN • {prio_txt}"
                elif is_ai_active:
                    prio_txt = f"AI • {prio_txt}"
            shown = str(node.get("display_name") or tag_str).strip()
            if is_active:
                shown = f"▶ {shown}"
            if is_builtin_auto and not is_ph:
                shown = f"{shown} [⚡ Авто-VPN]"

            endpoint = f"{node.get('server', '')}:{node.get('server_port', '')}"
            if "ping_ms" in node and node.get("ping_ms") is not None:
                suffix = "✔ (туннель)" if node.get("tunnel_verified") else "✔"
                endpoint += f"  •  {node['ping_ms']} ms {suffix}"
            elif node.get("alive") is False and not is_ph:
                endpoint += f"  •  {node.get('probe_result') or 'таймаут'} ✖"

            eff_geo = str(node.get("effective_geo") or "").strip().upper()
            orig_reg = str(node.get("region") or "other").strip().upper()
            is_real_ru = is_egress_ru_tainted(node)
            if is_real_ru and orig_reg != "RU":
                region_txt = f"{orig_reg}→RU"
            elif eff_geo == "RU" and not is_real_ru:
                region_txt = orig_reg
            else:
                region_txt = eff_geo or orig_reg

            health_txt, row_tag, tier = classify_vpn_node_display(
                node,
                is_active=is_active,
                is_ai_active=is_ai_active,
            )
            if not is_ph and enabled and row_tag == "ok":
                alive_cnt += 1
                if format_clean_egress_status(node)[0] == "Gemini OK":
                    gemini_ok_cnt += 1

            if hide_dead and row_tag == "bad" and not (is_active or is_ai_active):
                continue

            raw_ping = node.get("ping_ms") if node.get("ping_ms") is not None else node.get("ewma_rtt_ms")
            try:
                ping_sort = float(raw_ping) if raw_ping is not None else 99999.0
            except (TypeError, ValueError):
                ping_sort = 99999.0

            source_lbl = str(node.get("sub_name") or node.get("subscription_id") or "—").strip()
            values = (
                prio_txt,
                shown,
                source_lbl,
                region_txt,
                node.get("protocol", ""),
                node.get("transport", "tcp"),
                endpoint,
                health_txt,
            )
            prepared.append(((tier, ping_sort, prio, tag_str), node, values, row_tag, tag_str))

        prepared.sort(key=lambda item: item[0])
        for i, (_key, node, values, row_tag, tag_str) in enumerate(prepared):
            iid = f"n{i}"
            self._vpn_nodes_by_iid[iid] = node
            if prev_sel_tag and tag_str == prev_sel_tag:
                restore_iid = iid
            self.vpn_tree.insert("", "end", iid=iid, values=values, tags=(row_tag,))

        if restore_iid:
            self.vpn_tree.selection_set(restore_iid)

        mode_lbl = (
            f"Приоритет ({pref_tag})"
            if (mode == "priority" and pref_tag)
            else ("Приоритетный" if mode == "priority" else "Автовыбор (внутри VPN)")
        )
        active_lbl = f" • Main: {active_vpn_node}" if active_vpn_node else ""
        ai_lbl = f" • AI: {active_ai_node}" if active_ai_node else ""
        ph_lbl = f" • служебных: {ph_cnt}" if ph_cnt else ""
        sub_lbl = ""
        if subs_meta:
            if len(subs_meta) == 1:
                s0 = subs_meta[0]
                upd = format_updated(s0.get("updated_at") or "")
                st_s = str(s0.get("last_status") or "").strip()
                if st_s.startswith("error:"):
                    sub_lbl = f" • Подписка: ошибка ({upd})"
                elif upd and upd != "—":
                    sub_lbl = f" • Подписка: {upd}"
            else:
                err_cnt = sum(1 for s in subs_meta if str(s.get("last_status") or "").strip().startswith("error:"))
                sub_lbl = f" • Подписок: {len(subs_meta)}" + (f" (ошибок: {err_cnt})" if err_cnt else "")
        self._sync_vpn_subs_combo(subs_meta)
        snap = self.last_snapshot if isinstance(self.last_snapshot, dict) else {}
        phase_txt = str(snap.get("vpn_refresh_status_text") or "").strip()
        phase_lbl = f" • {phase_txt}" if phase_txt else ""
        self._vpn_summary_lbl.configure(
            text=f"Живых: {alive_cnt} / {real_cnt} • Gemini OK: {gemini_ok_cnt} • Режим: {mode_lbl}{active_lbl}{ai_lbl}{ph_lbl}{phase_lbl}{sub_lbl}"
        )
        self._sync_vpn_mode_combo()
        self._update_nav_badge(self.tab_vpn, str(len(nodes)))

    def refresh_logs_async(self) -> None:
        if self._log_refreshing or self._closed:
            return
        self._log_refreshing = True
        name = self.log_var.get()

        def runner() -> None:
            try:
                logs = self.backend.read_logs_tail(max_lines=200)
            except Exception as exc:  # noqa: BLE001
                logs = {name: f"[не удалось прочитать лог: {exc}]"}
            self._post(self._apply_log, name, logs.get(name, ""))

        threading.Thread(target=runner, name="gui-logs", daemon=True).start()

    def _apply_log(self, name: str, text: str) -> None:
        self._log_refreshing = False
        if name != self.log_var.get():
            return
        clean = strip_ansi(text) if text else ""
        shown = clean or f"(лог {name} пуст или не найден)"

        alert = detect_log_alert(name, shown)
        if alert:
            self._log_alert_lbl.configure(text=alert)
            if not self._log_alert_bar.winfo_manager():
                self._log_alert_bar.pack(fill="x", pady=(0, 6), before=self.log_view.master)
        elif self._log_alert_bar.winfo_manager():
            self._log_alert_bar.pack_forget()

        if self.log_view.get("1.0", "end-1c") != shown:
            at_bottom = self.log_view.yview()[1] >= 0.99
            w = self.log_view
            w.configure(state="normal")
            w.delete("1.0", "end")
            if not clean:
                w.insert("1.0", shown, "muted")
            else:
                for line in shown.splitlines(keepends=True):
                    low = line.lower()
                    if "error" in low or "fatal" in low or "failed" in low:
                        tag = "err"
                    elif "warn" in low:
                        tag = "warn"
                    else:
                        tag = "info"
                    w.insert("end", line, tag)
            w.configure(state="disabled")
            if at_bottom:
                self.log_view.see("end")

    def _log_tick(self) -> None:
        if self._closed or self._exiting:
            return
        try:
            on_logs_tab = self.notebook.select() == str(self.tab_logs)
        except tk.TclError:
            on_logs_tab = False
        if on_logs_tab and not self._is_window_hidden():
            self.refresh_logs_async()
        self._log_job = self.after(self.LOG_INTERVAL_MS, self._log_tick)

    # ---------------------------------------------------------------- actions

    def on_toggle_autopilot(self) -> None:
        if bool(self.last_snapshot.get("running")):
            self.on_stop()
        else:
            self.on_start()

    def on_start(self) -> None:
        try:
            iface = self._iface()
        except ValueError as exc:
            self.set_status(str(exc), ERR_TEXT)
            return

        self._power_transition = "starting"
        if hasattr(self, "autopilot_btn"):
            self._restyle_button(self.autopilot_btn, "⠋ ЗАПУСК ЗАЩИТЫ…", "hero_active")
        self._progress_update()

        def _restore_power_btn(active: bool) -> None:
            self._power_transition = None
            if hasattr(self, "autopilot_btn"):
                if active:
                    self._restyle_button(self.autopilot_btn, "ОТКЛЮЧИТЬ ЗАЩИТУ  ⏻", "hero_active")
                else:
                    self._restyle_button(self.autopilot_btn, "ВКЛЮЧИТЬ ЗАЩИТУ  ⏻", "hero")

        def done(res: dict[str, Any]) -> None:
            _restore_power_btn(bool(res.get("ok")))
            self.log_console(dumps_pretty(res))
            if res.get("live_connections") is not None:
                self.populate_connections_table(res["live_connections"])
            if res.get("orchestrators"):
                self.update_layer_cards(res["orchestrators"])
            if res.get("ok"):
                self.radar_enabled = True
                self._restyle_button(self.radar_btn, "⏹ Остановить мониторинг", "danger")
                self.set_status("Защита запущена: " + ", ".join(res.get("services", [])), OK_TEXT)
            elif res.get("requires_admin"):
                self.set_status("Конфиги готовы! Нужны права Admin (UAC) для запуска служб", WARN_TEXT)
                if not self._is_window_hidden() and messagebox.askyesno(
                    "netdoctor",
                    "Стратегии подобраны и конфиги готовы.\n"
                    "Для запуска winws2 и sing-box TUN нужны права администратора.\n\n"
                    "Перезапустить программу от Admin?",
                ):
                    self.on_elevate()
            else:
                self.set_status(f"Ошибка запуска: {res.get('error', 'неизвестная ошибка')}", ERR_TEXT)
            self._after_change()

        def on_err(_exc: Exception) -> None:
            _restore_power_btn(bool(self.last_snapshot.get("running")))

        self.run_bg("Запуск защиты (Автопилот)", lambda: self.backend.start_autopilot(iface=iface), done, on_err=on_err)

    def on_stop(self) -> None:
        self._power_transition = "stopping"
        if hasattr(self, "autopilot_btn"):
            self._restyle_button(self.autopilot_btn, "⠋ ОСТАНОВКА…", "hero")
        self._progress_update()

        def done(stopped: list[str]) -> None:
            self._power_transition = None
            if hasattr(self, "autopilot_btn"):
                self._restyle_button(self.autopilot_btn, "ВКЛЮЧИТЬ ЗАЩИТУ  ⏻", "hero")
            self.log_console("Остановлено: " + (", ".join(stopped) if stopped else "ничего не запущено"))
            self._after_change()

        def on_err(_exc: Exception) -> None:
            self._power_transition = None
            if hasattr(self, "autopilot_btn"):
                running = bool(self.last_snapshot.get("running"))
                self._restyle_button(
                    self.autopilot_btn,
                    "ОТКЛЮЧИТЬ ЗАЩИТУ  ⏻" if running else "ВКЛЮЧИТЬ ЗАЩИТУ  ⏻",
                    "hero_active" if running else "hero",
                )

        self.run_bg("Остановка защиты", self.backend.stop_services, done, on_err=on_err)

    def on_check_layers(self) -> None:
        def done(orch: dict[str, Any]) -> None:
            self.update_layer_cards(orch)
            self.log_console("Оркестраторы слоёв:\n" + dumps_pretty(orch))
            if orch.get("vpn", {}).get("nodes"):
                self.populate_vpn_table(orch["vpn"]["nodes"])
            self.refresh_async()

        self.run_bg("Замер задержки всех слоёв", lambda: self.backend.get_orchestrators_summary(probe_live=True), done)

    def on_ping_vpn_nodes(self) -> None:
        def done(nodes: list[dict[str, Any]]) -> None:
            if isinstance(self.last_snapshot, dict):
                self.last_snapshot["vpn_nodes"] = nodes
            self._vpn_signature = ""
            self.populate_vpn_table(nodes)
            if hasattr(self, "active_route_lbl") and isinstance(self.last_snapshot, dict):
                self.active_route_lbl.configure(text=format_active_route_header(self.last_snapshot))
            alive = sum(1 for n in nodes if n.get("alive"))
            self.log_console(f"Пинг VPN узлов: {alive}/{len(nodes)} доступны")
            self.refresh_async()

        self.run_bg("Проверка пинга VPN узлов", self.backend.probe_all_vpn_nodes, done)

    def on_generate(self) -> None:
        try:
            iface = self._iface()
        except ValueError as exc:
            self.set_status(str(exc), ERR_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            self.log_console(
                f"Конфиги собраны: {res.get('winws2_preset')} | {res.get('singbox_config')} | "
                f"hostlists={res.get('hostlists_count')}"
            )
            self._after_change()

        self.run_bg("Сборка конфигов", lambda: self.backend.trigger_apply_configs(iface=iface), done)

    def on_reload(self) -> None:
        try:
            iface = self._iface()
        except ValueError as exc:
            self.set_status(str(exc), ERR_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            self.log_console(dumps_pretty(res))
            if res.get("ok"):
                self.set_status("winws2 перезагружен", OK_TEXT)
            elif res.get("requires_admin"):
                self.set_status("Нужны права администратора (UAC)", WARN_TEXT)
            else:
                self.set_status(f"Hot-reload: {res.get('error', 'ошибка')}", ERR_TEXT)
            self._after_change()

        self.run_bg("Hot-reload winws2", lambda: self.backend.reload_winws2(iface=iface), done)

    def on_force_apply_pending(self) -> None:
        try:
            iface = self._iface()
        except ValueError as exc:
            self.set_status(str(exc), ERR_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            reloaded = res.get("reloaded") or []
            vpn_sw = res.get("vpn_switched")
            items = [str(x) for x in (res.get("applied_items") or []) if str(x).strip()]
            parts: list[str] = []
            if items:
                parts.extend(items)
            elif reloaded:
                parts.append(f"перезагружено: {', '.join(reloaded)}")
            if vpn_sw and not items:
                parts.append(f"VPN -> {vpn_sw}")
            summary = "; ".join(parts) if parts else "конфиги обновлены"
            self.log_console(f"[APPLY] Новые правила принудительно применены ({summary})")
            self.set_status(f"Правила применены: {summary}", OK_TEXT)
            self._after_change()

        self.run_bg("Применение новых правил", lambda: self.backend.force_apply_pending_changes(iface=iface), done)

    def _format_deps_status(self, res: dict[str, Any]) -> None:
        if res.get("fetch_error"):
            self.set_status(f"Ошибка скачивания компонентов: {res['fetch_error']}", ERR_TEXT)
        elif res.get("ok"):
            if res.get("downloaded"):
                self.set_status("Недостающие компоненты скачаны и проверены", OK_TEXT)
            else:
                self.set_status("Все компоненты проверены и готовы к работе", OK_TEXT)
        else:
            self.set_status("Часть компонентов повреждена или отсутствует", WARN_TEXT)

    def _deps_missing_or_outdated(self) -> bool:
        manifest = self.backend.bin_dir / "manifest.json"
        has_outdated = hasattr(self.backend, "has_outdated_pinned_bins") and self.backend.has_outdated_pinned_bins()
        has_missing_py = bool(find_missing_python_deps())
        return not (self.backend.has_core_binaries() and manifest.is_file() and not has_outdated and not has_missing_py)

    def _ensure_deps_on_startup(self) -> None:
        if not self._deps_missing_or_outdated():
            return

        def done(res: dict[str, Any]) -> None:
            self.log_console("Автодокачка компонентов:\n" + dumps_pretty(res))
            self._format_deps_status(res)

        self.run_bg("Автодокачка компонентов", self.backend.ensure_deps, done)

    def _ensure_deps_on_startup_async(self) -> None:
        def _worker() -> None:
            try:
                needed = self._deps_missing_or_outdated()
            except Exception:  # noqa: BLE001
                needed = False
            if not needed or self._closed or self._exiting:
                return

            def _trigger() -> None:
                def done(res: dict[str, Any]) -> None:
                    self.log_console("Автодокачка компонентов:\n" + dumps_pretty(res))
                    self._format_deps_status(res)

                self.run_bg("Автодокачка компонентов", self.backend.ensure_deps, done)

            self._post(_trigger)

        threading.Thread(target=_worker, name="gui-deps-check", daemon=True).start()

    def _apply_update_check_result(self, info: dict[str, Any], *, silent: bool = False) -> None:
        self._last_update_info = dict(info or {})
        cur = str(__version__)
        latest = str(info.get("latest_version") or cur).strip()
        mode_raw = str(info.get("install_mode") or "portable")
        mode_label = "git" if mode_raw == "git" else "ZIP"

        if info.get("ok") and info.get("update_available") and is_newer_version(latest, cur):
            self.version_info_label.configure(
                text=f"Версия: v{cur} ({mode_label}) · Доступно обновление v{latest}",
                fg=ACCENT,
            )
            self._restyle_button(self.update_badge_btn, f"↑ v{latest}", "primary")
            if not self.update_badge_btn.winfo_manager():
                self.update_badge_btn.pack(side="right", padx=(0, 8))
            if not self.apply_update_btn.winfo_manager():
                self.apply_update_btn.pack(side="right", padx=(0, 6))
            if not silent:
                self.set_status(f"Доступно обновление netdoctor v{latest}", ACCENT)
            return

        if self.update_badge_btn.winfo_manager():
            self.update_badge_btn.pack_forget()
        if self.apply_update_btn.winfo_manager():
            self.apply_update_btn.pack_forget()

        if info.get("ok"):
            self.version_info_label.configure(
                text=f"Версия: v{cur} ({mode_label}) · Установлена актуальная версия",
                fg=OK_TEXT,
            )
            if not silent:
                self.set_status(f"Установлена актуальная версия netdoctor v{cur}", OK_TEXT)
        else:
            err = str(info.get("error") or "ошибка сети")
            self.version_info_label.configure(
                text=f"Версия: v{cur} ({mode_label}) · Проверка не удалась",
                fg=WARN_TEXT,
            )
            if not silent:
                self.set_status(f"Не удалось проверить обновления: {err}", WARN_TEXT)

    def _check_updates_on_startup(self) -> None:
        if self._closed or self._exiting or not hasattr(self.backend, "check_updates"):
            return

        def runner() -> None:
            try:
                info = self.backend.check_updates(force=False)
            except Exception as exc:  # noqa: BLE001
                info = {"ok": False, "error": str(exc), "current_version": __version__}
            self._post(lambda res: self._apply_update_check_result(res, silent=True), info)

        threading.Thread(target=runner, name="gui-update-check", daemon=True).start()

    def on_check_updates(self) -> None:
        def done(info: dict[str, Any]) -> None:
            self.log_console("Проверка обновлений:\n" + dumps_pretty(info))
            self._apply_update_check_result(info, silent=False)

        self.run_bg("Проверка обновлений", lambda: self.backend.check_updates(force=True), done)

    def on_open_github(self) -> None:
        webbrowser.open(GITHUB_REPO_URL)
        self.log_console(f"Открыта страница GitHub: {GITHUB_REPO_URL}")
        self.set_status(f"Открыт GitHub: {GITHUB_REPO_URL}", ACCENT)

    def _release_single_instance_mutex(self) -> None:
        if self._release_mutex_cb is not None:
            try:
                self._release_mutex_cb()
            except Exception:  # noqa: BLE001
                pass

    def _reacquire_single_instance_mutex(self) -> None:
        if self._reacquire_mutex_cb is not None:
            try:
                self._reacquire_mutex_cb()
            except Exception:  # noqa: BLE001
                pass

    def on_apply_update(self) -> None:
        info = self._last_update_info or {}
        latest = str(info.get("latest_version") or "").strip()
        mode_raw = str(info.get("install_mode") or "portable")
        mode_label = "git pull" if mode_raw == "git" else "ZIP-архив"
        prompt = (
            f"Обновить netdoctor до версии v{latest} ({mode_label})?\n\n"
            "На время обновления службы обхода будут остановлены, а затем программа перезапустится."
            if latest
            else f"Выполнить обновление netdoctor ({mode_label})?\n\n"
            "На время обновления службы обхода будут остановлены, а затем программа перезапустится."
        )
        if not messagebox.askyesno("Обновление netdoctor", prompt):
            return

        def done(res: dict[str, Any]) -> None:
            self.log_console("Обновление netdoctor:\n" + dumps_pretty(res))
            if not res.get("ok"):
                err = str(res.get("error") or "Неизвестная ошибка")
                self.set_status(f"Ошибка обновления: {err}", ERR_TEXT)
                messagebox.showerror("Ошибка обновления", err)
                return
            detail = str(res.get("detail") or "Обновление установлено")
            self.set_status(f"{detail} — перезапуск…", OK_TEXT)
            # Release single-instance mutex right before spawning replacement GUI
            self._release_single_instance_mutex()
            try:
                restart = self.backend.restart_gui_process()
            except Exception as exc:  # noqa: BLE001
                self._reacquire_single_instance_mutex()
                restart = {"ok": False, "error": str(exc)}
            if restart.get("ok"):
                self._exiting = True
                if not self._closed:
                    self.after(150, self.on_close)
            else:
                self._reacquire_single_instance_mutex()
                messagebox.showinfo("Обновление завершено", f"{detail}.\nПерезапустите программу вручную.")

        self.run_bg(
            "Обновление netdoctor",
            lambda: self.backend.apply_update(
                download_url=info.get("download_url") or None,
                expected_sha256=info.get("expected_sha256") or None,
                target_version=latest or None,
            ),
            done,
        )

    def on_verify(self) -> None:
        def done(res: dict[str, Any]) -> None:
            self.log_console("Verify/Fetch Binaries:\n" + dumps_pretty(res))
            self._format_deps_status(res)

        self.run_bg("Проверка и докачка компонентов", self.backend.ensure_deps, done)

    def on_elevate(self) -> None:
        def work() -> dict[str, Any]:
            # Release single-instance mutex so the elevated replacement can acquire it
            self._release_single_instance_mutex()
            try:
                res = self.backend.elevate_gui()
            except Exception:
                self._reacquire_single_instance_mutex()
                raise
            if not res.get("ok"):
                self._reacquire_single_instance_mutex()
            return res

        def done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                self._exiting = True
                self.set_status("Запущено окно с правами администратора — закрытие старого окна...", OK_TEXT)
                self.log_console("Запущено окно с правами администратора")
                if not self._closed:
                    self.after(150, self.on_close)
            elif res.get("cancelled"):
                self._reacquire_single_instance_mutex()
                self.set_status("Запрос прав администратора отменён", WARN_TEXT)
                self.log_console("Запрос прав администратора (UAC) отменён пользователем")
            else:
                self._reacquire_single_instance_mutex()
                self.set_status(f"Не удалось запросить UAC: {res.get('error')}", ERR_TEXT)

        self.run_bg("Запрос прав Admin (UAC)", work, done)

    def on_diag_all(self) -> None:
        def done(rows: list[dict[str, Any]]) -> None:
            self.log_console(f"Диагностика завершена: {len(rows)} записей")
            self._db_domain_rows = list(rows)
            self.populate_domain_table(merge_domain_and_live_rows(self._db_domain_rows, self.live_connections))
            self._after_change()

        self.run_bg("Проверка базового списка сайтов", lambda: self.backend.run_diag_sync(None, budget="interactive"), done)

    def _apply_domain_bypass_result(self, domain: str, res: dict[str, Any]) -> None:
        rows = res.get("rows")
        if isinstance(rows, list):
            self._db_domain_rows = list(rows)
            self.populate_domain_table(merge_domain_and_live_rows(self._db_domain_rows, self.live_connections))
        tried = res.get("tried") or []
        tried_s = ", ".join(
            f"{t.get('layer')}/{t.get('strategy_id') or '—'}:{'OK' if t.get('ok') else 'FAIL'}"
            for t in tried
        )
        win = res.get("winner")
        if win:
            layer = str(win.get("layer") or "")
            sid = str(win.get("strategy_id") or "—")
            ms_s = f" ({float(win['latency_ms']):.0f}ms)" if win.get("latency_ms") is not None else ""
            if layer == "dpi" and res.get("hot_reloaded"):
                extra = " • hot-reload DPI без разрыва"
            elif layer == "dns" and sid.startswith("smartdns:"):
                extra = f" • SmartDNS ({sid})"
            elif layer == "vpn":
                extra = " • маршрут через VPN (vpn-select)"
            else:
                extra = ""
            msg = f"Лучший обход для {domain}: {layer}/{sid}{ms_s}{extra}"
            self.log_console(f"{msg} [{tried_s}]")
            self.set_status(msg, OK_TEXT)
        else:
            if res.get("failure_reason"):
                msg = f"{domain}: {res['failure_reason']}"
            elif res.get("skipped") == "unresolvable_dns":
                msg = f"{domain}: домен не резолвится по DNS"
            elif res.get("requires_admin"):
                msg = f"{domain}: подбор DPI требует прав Администратора"
            else:
                msg = f"Не удалось пробить {domain} ни одним слоем"
            self.log_console(f"{msg} [{tried_s}]")
            self.set_status(msg, WARN_TEXT)
        self._after_change()

    def on_check_new_domain(self) -> None:
        domain = normalize_domain(self.new_domain_var.get())
        if not domain:
            self.set_status("Введите адрес сайта, например discord.com", WARN_TEXT)
            return
        self.new_domain_var.set("")
        self.run_bg(
            f"Подбор обхода для {domain}",
            lambda: self.backend.find_best_bypass_for_domain(domain, budget="interactive"),
            lambda res: self._apply_domain_bypass_result(domain, res),
        )

    def on_recheck_selected(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        domain = str(self.selected_row["domain"])
        self.run_bg(
            f"Подбор DPI для {domain}",
            lambda: self.backend.find_best_bypass_for_domain(domain, budget="interactive", layers=("dpi",)),
            lambda res: self._apply_domain_bypass_result(domain, res),
        )

    def on_find_best_bypass_selected(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        domain = str(self.selected_row["domain"])
        self.run_bg(
            f"Поиск лучшего обхода для {domain}",
            lambda: self.backend.find_best_bypass_for_domain(domain, budget="interactive"),
            lambda res: self._apply_domain_bypass_result(domain, res),
        )

    def on_pin(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        domain = str(self.selected_row["domain"])
        protocol = str(self.selected_row["protocol"])
        layer = self.override_layer_var.get() or "dpi"
        strategy = self.override_strategy_var.get().strip() or None
        if layer == "dpi" and strategy is None:
            self.set_status("Для слоя dpi выберите стратегию", WARN_TEXT)
            return

        def done(decision: dict[str, Any]) -> None:
            self.log_console(
                f"Закреплено: {decision.get('domain')} [{decision.get('protocol')}] → "
                f"{decision.get('layer')} / {decision.get('strategy_id') or '—'}"
            )
            if decision.get("requires_admin"):
                msg = str(decision.get("reload_warning") or "Настройки сохранены — перезапустите службы от имени Администратора")
                self.log_console(f"[WARN] {msg}")
                self.set_status(msg, WARN_TEXT)
            self._after_change()

        self.run_bg(
            f"Закрепление {domain}",
            lambda: self.backend.pin_domain_strategy(domain, protocol, layer, strategy),
            done,
        )

    def _show_vpn_sub_alert(self, msg: str, color: str = ERR_TEXT) -> None:
        if not hasattr(self, "vpn_sub_alert_lbl"):
            return
        clean = str(msg or "").strip()
        if clean:
            self.vpn_sub_alert_lbl.configure(text=f"⚠ {clean}", fg=color)
            if not self.vpn_sub_alert_lbl.winfo_manager():
                self.vpn_sub_alert_lbl.pack(fill="x", padx=12, pady=(0, 4))
        elif self.vpn_sub_alert_lbl.winfo_manager():
            self.vpn_sub_alert_lbl.pack_forget()

    def _populate_vpn_subs_tree(self, subs_meta: list[dict[str, Any]]) -> None:
        if not hasattr(self, "vpn_subs_tree"):
            return
        subs_sig = repr(subs_meta)
        if subs_sig == getattr(self, "_vpn_subs_signature", None):
            return
        self._vpn_subs_signature = subs_sig
        err_msgs: list[str] = []
        self._vpn_subs_syncing = True
        try:
            prev_sel = self.vpn_subs_tree.selection()
            prev_id = str(prev_sel[0]) if prev_sel else ""
            self.vpn_subs_tree.delete(*self.vpn_subs_tree.get_children())
            for s in subs_meta:
                sid = str(s.get("id") or "").strip()
                if not sid:
                    continue
                name = str(s.get("name") or sid).strip()
                cnt = int(s.get("nodes_count") or 0)
                upd = format_updated(str(s.get("updated_at") or ""))
                raw_st = str(s.get("last_status") or "ok").strip()
                if raw_st.startswith("error:"):
                    st_txt = raw_st[6:].strip() or "ошибка обновления"
                    tag = "bad"
                    err_msgs.append(f"{name}: {st_txt}")
                elif cnt == 0:
                    st_txt = "⚠ нет серверов"
                    tag = "warn"
                else:
                    st_txt = "✔ ОК"
                    tag = "ok"
                self.vpn_subs_tree.insert("", "end", iid=sid, values=(name, cnt, upd, st_txt), tags=(tag,))
            if prev_id and self.vpn_subs_tree.exists(prev_id):
                self.vpn_subs_tree.selection_set(prev_id)
        finally:
            self._vpn_subs_syncing = False
        if err_msgs:
            self._show_vpn_sub_alert("; ".join(err_msgs[:2]), ERR_TEXT)

    def _sync_vpn_subs_combo(self, subs_meta: list[dict[str, Any]]) -> None:
        if not hasattr(self, "vpn_sub_sel_cb") or not hasattr(self, "vpn_sub_sel_var"):
            return
        all_lbl = f"Все подписки ({len(subs_meta)})"
        labels: list[str] = [all_lbl]
        by_label: dict[str, str] = {}
        prev_val = str(self.vpn_sub_sel_var.get() or "")
        prev_id = getattr(self, "_vpn_subs_by_label", {}).get(prev_val) or getattr(self, "_vpn_filter_sub_id", None)
        selected_lbl = all_lbl
        for s in subs_meta:
            sid = str(s.get("id") or "").strip()
            if not sid:
                continue
            name = str(s.get("name") or sid).strip()
            cnt = int(s.get("nodes_count") or 0)
            upd = format_updated(str(s.get("updated_at") or ""))
            lbl = f"{name} ({cnt} нод, {upd})" if upd and upd != "—" else f"{name} ({cnt} нод)"
            if lbl in by_label:
                lbl = f"{lbl} [{sid[-4:]}]"
            labels.append(lbl)
            by_label[lbl] = sid
            if prev_id and sid == prev_id:
                selected_lbl = lbl
        self._vpn_subs_by_label = by_label
        self.vpn_sub_sel_cb.configure(values=labels)
        self.vpn_sub_sel_var.set(selected_lbl)

    def _selected_subscription_id(self) -> str | None:
        if hasattr(self, "vpn_subs_tree"):
            sel = self.vpn_subs_tree.selection()
            if sel:
                return str(sel[0])
        if not hasattr(self, "vpn_sub_sel_var"):
            return None
        val = str(self.vpn_sub_sel_var.get() or "")
        return getattr(self, "_vpn_subs_by_label", {}).get(val)

    def on_vpn_sub_tree_select(self) -> None:
        if not hasattr(self, "vpn_subs_tree") or getattr(self, "_vpn_subs_syncing", False):
            return
        sel = self.vpn_subs_tree.selection()
        sid = str(sel[0]) if sel else None
        if sid == getattr(self, "_vpn_filter_sub_id", None):
            return
        self._vpn_filter_sub_id = sid
        if hasattr(self, "vpn_sub_sel_var"):
            for lbl, mapped_id in getattr(self, "_vpn_subs_by_label", {}).items():
                if mapped_id == sid:
                    self.vpn_sub_sel_var.set(lbl)
                    break
        self._vpn_signature = ""
        self.populate_vpn_table((self.last_snapshot or {}).get("vpn_nodes") or [])

    def on_vpn_sub_filter_change(self) -> None:
        val = str(self.vpn_sub_sel_var.get() or "") if hasattr(self, "vpn_sub_sel_var") else ""
        sid = getattr(self, "_vpn_subs_by_label", {}).get(val)
        self._vpn_filter_sub_id = sid
        if hasattr(self, "vpn_subs_tree"):
            self._vpn_subs_syncing = True
            try:
                if sid and self.vpn_subs_tree.exists(sid):
                    self.vpn_subs_tree.selection_set(sid)
                else:
                    self.vpn_subs_tree.selection_remove(self.vpn_subs_tree.selection())
            finally:
                self._vpn_subs_syncing = False
        self._vpn_signature = ""
        self.populate_vpn_table((self.last_snapshot or {}).get("vpn_nodes") or [])

    def on_add_subscription(self) -> None:
        value = self.sub_var.get().strip()
        if not value:
            self.set_status("Введите URL подписки или URI узла", WARN_TEXT)
            return
        alias = self.sub_name_var.get().strip() if hasattr(self, "sub_name_var") else ""

        def done(count: int) -> None:
            self.log_console(f"Подписка добавлена: {count} узлов")
            if count:
                self.sub_var.set("")
                if hasattr(self, "sub_name_var"):
                    self.sub_name_var.set("")
                self._show_vpn_sub_alert("")
                self.set_status(f"Подписка добавлена ({count} узлов)", OK_TEXT)
            else:
                msg = "Узлы не найдены в подписке"
                self._show_vpn_sub_alert(msg, WARN_TEXT)
                self.set_status(msg, WARN_TEXT)
            self._after_change()

        def failed(exc: Exception) -> None:
            msg = str(exc).strip() or "Ошибка добавления подписки"
            self._show_vpn_sub_alert(msg, ERR_TEXT)
            self.set_status(msg, ERR_TEXT)
            self.log_console(f"[VPN] Ошибка добавления подписки: {msg}")

        self.run_bg(
            "Добавление подписки",
            lambda: self.backend.add_vpn_subscription(value, name=alias),
            done,
            on_err=failed,
        )

    def on_refresh_all_subscriptions(self) -> None:
        def done(results: dict[str, int]) -> None:
            self.log_console("Все подписки обновлены: " + json.dumps(results, ensure_ascii=False))
            self._show_vpn_sub_alert("")
            self._after_change()

        def failed(exc: Exception) -> None:
            msg = str(exc).strip() or "Ошибка обновления подписок"
            self._show_vpn_sub_alert(msg, ERR_TEXT)
            self.set_status(msg, ERR_TEXT)

        self.run_bg(
            "Обновление всех подписок",
            lambda: self.backend.refresh_vpn_subscriptions(sub_id=None),
            done,
            on_err=failed,
        )

    def on_refresh_subscriptions(self) -> None:
        sel_sub_id = self._selected_subscription_id()

        def done(results: dict[str, int]) -> None:
            self.log_console("Подписки обновлены: " + json.dumps(results, ensure_ascii=False))
            self._after_change()

        self.run_bg(
            "Обновление подписок",
            lambda: self.backend.refresh_vpn_subscriptions(sub_id=sel_sub_id),
            done,
        )

    def on_delete_subscription(self) -> None:
        sel_sub_id = self._selected_subscription_id()
        if not sel_sub_id:
            self.set_status("Выберите конкретную подписку для удаления", WARN_TEXT)
            return

        def done(deleted: bool) -> None:
            if deleted:
                self.log_console(f"Подписка удалена: {sel_sub_id}")
                if getattr(self, "_vpn_filter_sub_id", None) == sel_sub_id:
                    self._vpn_filter_sub_id = None
                self._show_vpn_sub_alert("")
                self._after_change()
            else:
                self.set_status("Подписка не найдена", WARN_TEXT)

        self.run_bg(
            "Удаление подписки",
            lambda: self.backend.delete_vpn_subscription(sel_sub_id),
            done,
        )

    # ---------------------------------------------------------------- DNS & Preset actions

    def on_select_dns(self, dns_id: str) -> None:
        def done(selected: dict[str, Any]) -> None:
            self.active_dns_id = str(selected.get("id") or dns_id)
            self._base_dns = selected
            self.dns_selection_mode = str(selected.get("dns_selection_mode") or "manual")
            self._dns_signature = ""
            if self.dns_catalog:
                self.render_dns_grid(self.dns_catalog, self.active_dns_id)
            if selected.get("requires_admin"):
                msg = str(selected.get("reload_warning") or "Настройки сохранены — перезапустите службы от имени Администратора")
                self.log_console(f"[WARN] {msg}")
                self.set_status(msg, WARN_TEXT)
            else:
                self.log_console(f"Основной DoH: {selected.get('name')} ({selected.get('ip')})")
                self.set_status(f"Основной DoH: {selected.get('name')} ({selected.get('ip')})", OK_TEXT)
            self._after_change()

        self.run_bg(f"Выбор DoH ({dns_id})", lambda: self.backend.select_dns_server(dns_id), done)

    def on_set_dns_mode(self, mode: str) -> None:
        clean_mode = "manual" if mode == "manual" else "auto"

        def done(res: dict[str, Any]) -> None:
            self.dns_selection_mode = str(res.get("dns_selection_mode") or clean_mode)
            sel = res.get("selected")
            if isinstance(sel, dict) and sel.get("id"):
                self._base_dns = sel
                self.active_dns_id = str(sel["id"])
            self._dns_signature = ""
            self.load_dns_catalog_async()
            lbl = "Авто (без фильтрации)" if self.dns_selection_mode == "auto" else "Ручной выбор"
            self.log_console(f"Режим DoH: {lbl}")
            self.set_status(f"Режим DoH: {lbl}", OK_TEXT)
            self._after_change()

        self.run_bg(f"Режим DoH ({clean_mode})", lambda: self.backend.set_dns_selection_mode(clean_mode), done)

    def on_toggle_smartdns_enabled(self) -> None:
        enabled = bool(self.smartdns_enabled_var.get()) if hasattr(self, "smartdns_enabled_var") else True

        def done(res: dict[str, Any]) -> None:
            self.smartdns_enabled = bool(res.get("smartdns_enabled", enabled))
            self._dns_signature = ""
            self.load_dns_catalog_async()
            state = "включён" if self.smartdns_enabled else "выключен (домены идут через VPN)"
            self.log_console(f"Пул SmartDNS: {state}")
            self.set_status(f"Пул SmartDNS: {state}", OK_TEXT)
            self._after_change()

        self.run_bg("Переключение SmartDNS", lambda: self.backend.set_smartdns_enabled(enabled), done)

    def on_toggle_smartdns_provider(self, provider_id: str, enabled: bool) -> None:
        def done(res: dict[str, Any]) -> None:
            self.smartdns_disabled_ids = {
                str(x) for x in (res.get("smartdns_disabled_ids") or []) if str(x).strip()
            }
            self._dns_signature = ""
            self.load_dns_catalog_async()
            self.log_console(f"SmartDNS {provider_id}: {'включён в пул' if enabled else 'исключён из пула'}")
            self._after_change()

        self.run_bg(
            f"Пул SmartDNS ({provider_id})",
            lambda: self.backend.set_smartdns_provider_enabled(provider_id, enabled),
            done,
        )

    def on_recheck_smartdns_pool(self) -> None:
        def done(res: dict[str, Any]) -> None:
            passed = len(res.get("passed_domains") or [])
            failed = len(res.get("failed_domains") or [])
            self._dns_signature = ""
            self.load_dns_catalog_async()
            if res.get("ok"):
                self.log_console(f"SmartDNS пул проверен: работает ({passed} доменов, VPN-фоллбэк: {failed})")
                self.set_status(f"SmartDNS: работает ({passed} доменов)", OK_TEXT)
            else:
                self.log_console("[WARN] SmartDNS пул не прошёл проверку — активен VPN-маршрут")
                self.set_status("SmartDNS недоступен — домены переведены в VPN", WARN_TEXT)
            self._after_change()

        self.run_bg(
            "Перепроверка пула SmartDNS",
            lambda: self.backend.check_and_failover_smartdns_sync(force=True),
            done,
        )

    def on_add_custom_dns(self) -> None:
        name = self.custom_dns_name_var.get().strip()
        ip = self.custom_dns_ip_var.get().strip()
        extra = self.custom_dns_desc_var.get().strip()
        doh_url = extra if extra.startswith("https://") else ""
        desc = "" if doh_url else extra

        def done(saved: dict[str, Any]) -> None:
            self.custom_dns_name_var.set("")
            self.custom_dns_ip_var.set("")
            self.custom_dns_desc_var.set("")
            self.active_dns_id = str(saved["id"])
            self.load_dns_catalog_async()
            self.log_console(f"Добавлен свой DNS: {saved.get('name')} ({saved.get('ip')})")
            self._after_change()

        self.run_bg(
            "Добавление своего DNS",
            lambda: self.backend.add_custom_dns(name=name, ip=ip, description=desc, doh_url=doh_url),
            done,
        )

    def on_delete_custom_dns(self, dns_id: str) -> None:
        def done(_ok: bool) -> None:
            self.load_dns_catalog_async()
            self.log_console(f"Удалён свой DNS: {dns_id}")
            self._after_change()

        self.run_bg("Удаление DNS", lambda: self.backend.remove_custom_dns(dns_id), done)

    def on_toggle_game_filter(self) -> None:
        enabled = bool(self.game_filter_var.get())

        def done(res: dict[str, Any]) -> None:
            state = "включён" if res.get("game_filter") else "выключен"
            self.log_console(f"Игровой фильтр (1024-65535 UDP/TCP): {state}")
            if res.get("requires_admin"):
                msg = str(res.get("reload_warning") or "Настройки сохранены — перезапустите службы от имени Администратора")
                self.log_console(f"[WARN] {msg}")
                self.set_status(msg, WARN_TEXT)
            self._after_change()

        self.run_bg("Переключение игрового фильтра", lambda: self.backend.set_game_filter(enabled), done)

    def on_flush_dns(self) -> None:
        def done(res: dict[str, Any]) -> None:
            self.log_console(f"DNS-кэш Windows: {res.get('output')}")
            if res.get("ok"):
                self.set_status("DNS-кэш Windows очищен (flushdns)", OK_TEXT)
            else:
                self.set_status(f"Сброс DNS-кэша: {res.get('output')}", WARN_TEXT)

        self.run_bg("Очистка DNS-кэша Windows", self.backend.flush_windows_dns_cache, done)

    def on_cleanup_stale_db(self) -> None:
        def done(res: dict[str, Any]) -> None:
            removed = int(res.get("removed") or 0)
            self.log_console(f"Очистка БД: удалено {removed} устаревших записей, конфиги пересобраны")
            self.set_status(f"БД очищена: удалено {removed} мусорных правил", OK_TEXT)
            self._after_change()

        self.run_bg("Очистка мусорных правил БД", self.backend.cleanup_stale_db_rules, done)

    def _roll_dns_target(self, domain: str) -> None:
        def done(res: dict[str, Any]) -> None:
            srv = res.get("dns_server") or {}
            dec = res.get("decision") or {}
            name = srv.get("name") or res.get("dns_id")
            ip = srv.get("ip") or ""
            self.log_console(f"Ролл DNS для {domain}: {name} ({ip}) | fallback={dec.get('fallback_strategies')}")
            self.set_status(f"Для {domain} подобран персональный DNS: {name} ({ip})", OK_TEXT)
            self.load_dns_catalog_async()
            self._after_change()

        self.run_bg(f"Ролл DNS для {domain}", lambda: self.backend.roll_dns_for_domain_sync(domain), done)

    def on_roll_dns_selected(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        self._roll_dns_target(str(self.selected_row["domain"]))

    def on_roll_base_dns(self) -> None:
        def done(res: dict[str, Any]) -> None:
            sel = res.get("selected")
            if sel:
                self._base_dns = sel
                self.active_dns_id = str(sel["id"])
                self.dns_selection_mode = str(res.get("dns_selection_mode") or self.dns_selection_mode or "auto")
                ms = f"{sel['ping_ms']:.0f} мс" if sel.get("ping_ms") is not None else "—"
                self.log_console(f"Защищённый DoH: {sel['name']} ({sel['ip']}) [{ms}]")
                self.set_status(f"Защищённый DoH: {sel['name']} ({sel['ip']}, {ms})", OK_TEXT)
                self._dns_signature = ""
                self.load_dns_catalog_async()
                self._after_change()
            else:
                msg = str(res.get("error") or "Ни один DoH-сервер не ответил")
                self.log_console(f"[WARN] Перепроверка DoH: {msg}")
                self.set_status(msg, WARN_TEXT)

        self.run_bg("Перепроверка DoH", self.backend.roll_base_dns_sync, done)

    def on_save_unlocker_guard(self) -> None:
        enabled = bool(self.unlocker_guard_var.get())
        raw = self.unlocker_custom_var.get().strip()

        def done(res: dict[str, Any]) -> None:
            g = res.get("guard") or {}
            self.log_console(
                f"Защита анлокеров: {'вкл' if g.get('enabled') else 'выкл'} | "
                f"hosts доменов={g.get('hosts_domains_count', 0)}, прокси-IP={g.get('hosts_proxy_ips_count', 0)}"
            )
            self.set_status("Исключения для анлокеров/hosts сохранены и конфиги пересобраны", OK_TEXT)
            self._after_change()

        self.run_bg("Сохранение исключений анлокеров", lambda: self.backend.set_unlocker_exclusions(raw, enabled=enabled), done)

    def _load_autostart_async(self) -> None:
        def runner() -> None:
            try:
                st = self.backend.get_autostart_status()
            except Exception:  # noqa: BLE001
                return

            def _apply(res: dict[str, Any] = st) -> None:
                self.autostart_var.set(bool(res.get("enabled")))
                if "auto_start_protection" in res:
                    self.autostart_protection_var.set(bool(res.get("auto_start_protection")))

            self._post(_apply)

        threading.Thread(target=runner, name="gui-autostart-chk", daemon=True).start()

    def _maybe_auto_start_protection_async(self) -> None:
        if self._closed or self._exiting or not _is_admin():
            return

        def _worker() -> None:
            try:
                should_start = self._auto_start_stack or (
                    hasattr(self.backend, "get_auto_start_protection") and self.backend.get_auto_start_protection()
                )
                if not should_start:
                    return
                if hasattr(self.backend, "_collect_processes_state"):
                    procs = self.backend._collect_processes_state()
                    if bool((procs.get("winws2") or {}).get("running")) or (
                        bool((procs.get("winws2-tcp") or {}).get("running"))
                        and bool((procs.get("winws2-udp") or {}).get("running"))
                    ):
                        return
            except Exception:  # noqa: BLE001
                return
            if not self._closed and not self._exiting:
                self._post(self.on_start)

        threading.Thread(target=_worker, name="gui-autostart-chk-run", daemon=True).start()

    def _maybe_auto_start_protection(self) -> None:
        if self._closed or self._exiting or not _is_admin():
            return
        should_start = self._auto_start_stack or (
            hasattr(self.backend, "get_auto_start_protection") and self.backend.get_auto_start_protection()
        )
        if not should_start:
            return
        if hasattr(self.backend, "_collect_processes_state"):
            try:
                procs = self.backend._collect_processes_state()
                if bool((procs.get("winws2") or {}).get("running")) or (
                    bool((procs.get("winws2-tcp") or {}).get("running"))
                    and bool((procs.get("winws2-udp") or {}).get("running"))
                ):
                    return
            except Exception:  # noqa: BLE001
                pass
        self.on_start()

    def on_reload_singbox(self) -> None:
        try:
            iface = self._iface()
        except ValueError as exc:
            self.set_status(str(exc), ERR_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            self.log_console(dumps_pretty(res))
            if res.get("ok"):
                self.set_status("sing-box перезагружен", OK_TEXT)
            elif res.get("requires_admin"):
                self.set_status("Нужны права администратора (UAC)", WARN_TEXT)
            else:
                self.set_status(f"Перезагрузка sing-box: {res.get('error', 'ошибка')}", ERR_TEXT)
            self._after_change()

        self.run_bg("Перезагрузка sing-box", lambda: self.backend.reload_singbox(iface=iface), done)

    def on_rotate_vpn_node(self) -> None:
        target_tag: str | None = None
        sel_node = self._selected_vpn_node()
        if isinstance(sel_node, dict):
            is_ph = bool(sel_node["is_placeholder"]) if "is_placeholder" in sel_node else is_placeholder_node(sel_node)
            if is_ph:
                self.set_status(
                    "Служебная запись не является VPN-сервером — выберите сервер или снимите выделение для авто-ротации",
                    WARN_TEXT,
                )
                return
            if sel_node.get("tag"):
                target_tag = str(sel_node["tag"]).strip()

        def done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                self.log_console(
                    f"VPN ротация: {res.get('previous') or '—'} -> {res.get('selected')} "
                    f"(live={res.get('switched_live')}, closed_conns={res.get('closed_connections')})"
                )
                self.set_status(f"Активный VPN-узел: {res.get('selected')}", OK_TEXT)
            else:
                self.set_status(f"Ротация VPN: {res.get('error', 'не выполнена')}", WARN_TEXT)
            self._vpn_signature = ""
            self._after_change()

        self.run_bg("Ротация VPN-узла", lambda: self.backend.rotate_vpn_node(target_tag=target_tag), done)

    def on_vpn_mode_change(self, _event: Any = None) -> None:
        if self._vpn_mode_syncing:
            return
        target_mode = "priority" if self.vpn_mode_var.get() == VPN_MODE_PRIORITY_LABEL else "auto"

        def done(res: dict[str, Any]) -> None:
            pol = res.get("policy") or {}
            self._vpn_policy = dict(pol) if isinstance(pol, dict) else self._vpn_policy
            rec = res.get("reconcile") or {}
            sel = rec.get("selected") or (self._vpn_policy.get("priority_node") if target_mode == "priority" else "vpn-auto")
            lbl = "Приоритетный" if target_mode == "priority" else "Автовыбор (внутри VPN)"
            self.log_console(f"Режим VPN: {lbl} (узел={sel or 'vpn-auto'})")
            self.set_status(f"Режим VPN: {lbl}", OK_TEXT)
            self._after_change()

        self.run_bg("Переключение режима VPN", lambda: self.backend.set_vpn_selection_mode(target_mode), done)

    def on_set_priority_vpn_node(self) -> None:
        node = self._selected_vpn_node()
        if not node or not node.get("tag"):
            self.set_status("Сначала выберите сервер в таблице VPN", WARN_TEXT)
            return
        is_ph = bool(node["is_placeholder"]) if "is_placeholder" in node else is_placeholder_node(node)
        if is_ph:
            self.set_status("Служебную запись нельзя сделать приоритетным сервером", WARN_TEXT)
            return
        tag = str(node["tag"]).strip()

        def done(res: dict[str, Any]) -> None:
            pol = res.get("policy") or {}
            self._vpn_policy = dict(pol) if isinstance(pol, dict) else self._vpn_policy
            rec = res.get("reconcile") or {}
            live_sel = rec.get("selected") or tag
            self.log_console(f"Приоритетный VPN #1: {tag} (активный={live_sel})")
            self.set_status(f"Приоритетный VPN #1: {tag}", OK_TEXT)
            self._after_change()

        self.run_bg(f"Приоритет VPN ({tag})", lambda: self.backend.set_vpn_priority_node(tag), done)

    def on_move_vpn_priority(self, delta: int) -> None:
        node = self._selected_vpn_node()
        if not node or not node.get("tag"):
            self.set_status("Сначала выберите сервер в таблице VPN", WARN_TEXT)
            return
        is_ph = bool(node["is_placeholder"]) if "is_placeholder" in node else is_placeholder_node(node)
        if is_ph:
            self.set_status("Служебная запись не участвует в приоритетах", WARN_TEXT)
            return
        tag = str(node["tag"]).strip()

        def done(res: dict[str, Any]) -> None:
            pol = res.get("policy") or {}
            self._vpn_policy = dict(pol) if isinstance(pol, dict) else self._vpn_policy
            top = res.get("priority_node") or tag
            self.log_console(f"Обновлён приоритет VPN ({tag}) • #1: {top}")
            self.set_status(f"Приоритет VPN обновлён (#1: {top})", OK_TEXT)
            self._after_change()

        self.run_bg("Изменение приоритета VPN", lambda: self.backend.move_vpn_node_priority(tag, delta), done)

    def on_set_ai_vpn_node(self) -> None:
        node = self._selected_vpn_node()
        if not node or not node.get("tag"):
            self.set_status("Сначала выберите сервер в таблице VPN", WARN_TEXT)
            return
        is_ph = bool(node["is_placeholder"]) if "is_placeholder" in node else is_placeholder_node(node)
        if is_ph:
            self.set_status("Служебную запись нельзя назначить для AI", WARN_TEXT)
            return
        tag = str(node["tag"]).strip()

        def done(res: dict[str, Any]) -> None:
            pol = res.get("policy") or {}
            self._vpn_policy = dict(pol) if isinstance(pol, dict) else self._vpn_policy
            self.log_console(f"AI VPN-узел (vpn-ai): {tag}")
            self.set_status(f"Для AI назначен сервер: {tag}", OK_TEXT)
            self._sync_vpn_mode_combo()
            self._after_change()

        self.run_bg(f"AI VPN ({tag})", lambda: self.backend.set_vpn_ai_node(tag), done)

    def on_reset_ai_vpn_node(self) -> None:
        def done(res: dict[str, Any]) -> None:
            pol = res.get("policy") or {}
            self._vpn_policy = dict(pol) if isinstance(pol, dict) else self._vpn_policy
            self.log_console("AI VPN-узел (vpn-ai): сброшен на Авто")
            self.set_status("AI-маршрут переключён в режим Авто", OK_TEXT)
            self._sync_vpn_mode_combo()
            self._vpn_signature = ""
            self._after_change()

        self.run_bg("AI VPN (Авто)", lambda: self.backend.set_vpn_ai_node(""), done)

    def on_vpn_tree_context_menu(self, event: Any) -> None:
        iid = self.vpn_tree.identify_row(event.y)
        if iid:
            self.vpn_tree.selection_set(iid)
            self.vpn_tree.focus(iid)
        menu = tk.Menu(self, tearoff=0, bg=CARD, fg=FG, activebackground=PILL_ACTIVE_BG, activeforeground=ACCENT)
        if iid:
            menu.add_command(label="★ Сделать основным", command=self.on_set_priority_vpn_node)
            menu.add_command(label="Назначить для AI", command=self.on_set_ai_vpn_node)
            menu.add_separator()
        has_manual_ai = bool(str(self._vpn_policy.get("ai_node") or "").strip())
        menu.add_command(
            label="Сбросить AI на Авто",
            command=self.on_reset_ai_vpn_node,
            state="normal" if has_manual_ai else "disabled",
        )
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def on_create_bug_report(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title("Баг-репорт netdoctor")
        dlg.configure(bg=CARD)
        dlg.resizable(False, False)
        dlg.transient(self)
        dlg.grab_set()

        body = tk.Frame(dlg, bg=CARD, padx=16, pady=14)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text="Что сломалось? (сайт / игра, опционально)",
            bg=CARD,
            fg=FG,
            font=FONT_SMALL_B,
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        comment_var = tk.StringVar()
        entry = tk.Entry(body, textvariable=comment_var, bg=INPUT, fg=FG, insertbackground=FG, width=48, relief="flat")
        entry.pack(fill="x", ipady=5, pady=(0, 12))
        entry.focus_set()

        btn_row = tk.Frame(body, bg=CARD)
        btn_row.pack(fill="x")

        def _open_folder(folder: Path) -> None:
            try:
                if sys.platform == "win32":
                    os.startfile(str(folder))  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001
                self.set_status(f"Не удалось открыть папку: {exc}", WARN_TEXT)

        def _start_build() -> None:
            if self._bug_report_running:
                self.set_status("Баг-репорт уже собирается…", WARN_TEXT)
                return
            self._bug_report_running = True
            comment = comment_var.get().strip()
            dlg.destroy()
            self.set_status("Сборка баг-репорта…", ACCENT)

            def _show_err(err_obj: Exception) -> None:
                self._bug_report_running = False
                if self._closed:
                    return
                self.set_status(f"Ошибка сборки баг-репорта: {err_obj}", ERR_TEXT)
                messagebox.showerror("Баг-репорт", f"Не удалось собрать архив:\n{err_obj}", parent=self)

            def _worker() -> None:
                try:
                    from netdoctor.diagnostics_bundle import (
                        build_diagnostics_bundle,
                        copy_file_to_clipboard_windows,
                    )

                    base = resolve_workspace_root(self.backend.db_path)
                    snap = self.last_snapshot if isinstance(self.last_snapshot, dict) else {}
                    eng_state = {
                        "processes": snap.get("processes") or {},
                        "clock_drift_sec": snap.get("clock_drift_sec"),
                    }
                    zip_path = build_diagnostics_bundle(
                        base,
                        user_comment=comment,
                        db_path=self.backend.db_path,
                        configs_dir=self.backend.configs_dir,
                        logs_dir=self.backend.logs_dir,
                        engine_state=eng_state,
                    )
                    copied, copy_err = copy_file_to_clipboard_windows(zip_path)
                except Exception as exc:  # noqa: BLE001
                    self._post(_show_err, exc)
                    return

                def _show_done() -> None:
                    self._bug_report_running = False
                    if self._closed:
                        return
                    msg = (
                        "Архив скопирован — нажми Ctrl+V в чат"
                        if copied
                        else f"Не удалось скопировать в буфер ({copy_err}).\nАрхив сохранён:\n{zip_path}"
                    )
                    self.log_console(f"Баг-репорт создан: {zip_path} (clipboard={copied})")
                    self.set_status(msg.splitlines()[0], OK_TEXT if copied else WARN_TEXT)

                    res_dlg = tk.Toplevel(self)
                    res_dlg.title("Баг-репорт готов")
                    res_dlg.configure(bg=CARD)
                    res_dlg.resizable(False, False)
                    res_dlg.transient(self)
                    rb = tk.Frame(res_dlg, bg=CARD, padx=16, pady=14)
                    rb.pack(fill="both", expand=True)
                    tk.Label(rb, text=msg, bg=CARD, fg=FG, font=FONT_SMALL_B, justify="left", anchor="w").pack(fill="x", pady=(0, 6))
                    tk.Label(rb, text=str(zip_path), bg=CARD, fg=MUTED, font=FONT_MICRO, justify="left", anchor="w").pack(fill="x", pady=(0, 12))
                    rr = tk.Frame(rb, bg=CARD)
                    rr.pack(fill="x")
                    self.make_button(rr, "Открыть папку", lambda: _open_folder(zip_path.parent), "primary", padx=10, pady=4).pack(side="left")
                    self.make_button(rr, "Закрыть", res_dlg.destroy, "neutral", padx=10, pady=4).pack(side="right")

                self._post(_show_done)

            threading.Thread(target=_worker, name="gui-bug-report", daemon=True).start()

        entry.bind("<Return>", lambda _e: _start_build())
        self.make_button(btn_row, "Собрать", _start_build, "primary", padx=12, pady=4).pack(side="right", padx=(6, 0))
        self.make_button(btn_row, "Отмена", dlg.destroy, "neutral", padx=10, pady=4).pack(side="right")

    def on_blockcheck2_selected(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        domain = str(self.selected_row["domain"])

        def done(res: dict[str, Any]) -> None:
            cnt = int(res.get("discovered_count") or 0)
            self.log_console(f"blockcheck2 ({domain}): найдено стратегий = {cnt}")
            if cnt > 0:
                self.load_catalog_async()
                self.set_status(f"blockcheck2 нашёл {cnt} стратегий для {domain}", OK_TEXT)
            else:
                self.set_status(f"blockcheck2 для {domain}: новых стратегий не найдено (требуется Admin)", WARN_TEXT)

        self.run_bg(f"blockcheck2 ({domain})", lambda: self.backend.run_blockcheck2_sync(domain), done)

    def on_toggle_autostart(self) -> None:
        enabled = bool(self.autostart_var.get())

        def done(res: dict[str, Any]) -> None:
            if "auto_start_protection" in res:
                self.autostart_protection_var.set(bool(res.get("auto_start_protection")))
            if res.get("ok"):
                if res.get("enabled"):
                    suffix = " (с автозапуском защиты)" if res.get("auto_start_protection") else " (только приложение)"
                    self.set_status(f"Автозапуск с Windows включён{suffix}", OK_TEXT)
                else:
                    self.set_status("Автозапуск с Windows отключён", OK_TEXT)
            else:
                self.autostart_var.set(bool(res.get("enabled")))
                self.set_status(f"Автозапуск: {res.get('error', 'ошибка настройки')}", WARN_TEXT)

        self.run_bg("Настройка автозапуска Windows", lambda: self.backend.set_autostart(enabled), done)

    def on_toggle_autostart_protection(self) -> None:
        enabled = bool(self.autostart_protection_var.get())

        def done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                state = "включён" if res.get("auto_start_protection") else "выключен"
                self.set_status(f"Автозапуск защиты при старте {state}", OK_TEXT)
            else:
                self.set_status(f"Автозапуск защиты: {res.get('error', 'ошибка')}", WARN_TEXT)
            self._after_change()

        self.run_bg(
            "Настройка автозапуска защиты",
            lambda: self.backend.set_auto_start_protection(enabled),
            done,
        )

    def on_toggle_byedpi(self) -> None:
        enabled = bool(self.byedpi_var.get())

        def done(res: dict[str, Any]) -> None:
            state = "включён" if res.get("byedpi_fallback") else "выключен"
            self.log_console(f"ByeDPI SOCKS5 (ciadpi): {state}")
            self._after_change()

        self.run_bg("Переключение ByeDPI", lambda: self.backend.set_byedpi_fallback(enabled), done)

    def on_toggle_debug_log(self) -> None:
        enabled = bool(self.debug_log_var.get())

        def done(res: dict[str, Any]) -> None:
            state = "включён" if res.get("winws2_debug_log") else "выключен"
            self.log_console(f"Подробный лог winws2 (--debug=1): {state}")
            self._after_change()

        self.run_bg("Переключение лога winws2", lambda: self.backend.set_winws2_debug_log(enabled), done)

    # ---------------------------------------------------------------- Zapret2 Presets & Live Connectivity Tests

    def load_zapret_presets_async(self) -> None:
        def done(data: dict[str, Any]) -> None:
            self.active_preset_id = str(data.get("active_preset_id") or "auto")
            self.active_preset_name = str(data.get("active_preset_name") or "Авто-оркестратор (подбор по доменам)")
            self.populate_presets_table(list(data.get("presets") or []))
            self._sync_active_preset_indicators()

        def runner() -> None:
            try:
                data = self.backend.get_zapret_presets()
            except Exception:  # noqa: BLE001
                return
            self._post(done, data)

        threading.Thread(target=runner, name="gui-presets", daemon=True).start()

    def _set_preset_filter(self, flt: str) -> None:
        self.preset_filter = flt
        for pid, btn in self._preset_filter_buttons.items():
            self._restyle_button(btn, btn.cget("text"), "pill_active" if pid == flt else "neutral")
        self.populate_presets_table()

    def _sync_home_preset_combo(self) -> None:
        auto_label = "Авто-оркестратор (подбор по доменам)"
        label_to_id: dict[str, str] = {auto_label: "auto"}
        id_to_label: dict[str, str] = {"auto": auto_label}
        values: list[str] = [auto_label]
        for p in self.zapret_presets:
            pid = str(p.get("id") or "")
            name = str(p.get("name") or pid)
            prefix = "★ [Мой] " if not p.get("builtin", True) else ("★ " if p.get("featured") else "")
            sr = p.get("success_rate")
            suffix = f" ({float(sr):.0f}%)" if sr is not None else ""
            label = f"{prefix}{name}{suffix}"
            if label in label_to_id:
                label = f"{label} [{pid[:8]}]"
            label_to_id[label] = pid
            id_to_label[pid] = label
            values.append(label)
        self._home_preset_label_to_id = label_to_id
        self._home_preset_id_to_label = id_to_label
        self.home_preset_cb.configure(values=values)
        self._preset_cb_syncing = True
        try:
            if self.active_preset_id in id_to_label:
                self.home_preset_var.set(id_to_label[self.active_preset_id])
            else:
                self.home_preset_var.set(auto_label)
        finally:
            self._preset_cb_syncing = False

    def populate_presets_table(self, presets: list[dict[str, Any]] | None = None) -> None:
        if presets is not None:
            self.zapret_presets = list(presets)
            self._sync_home_preset_combo()

        needle = self.preset_search_var.get().strip().lower() if hasattr(self, "preset_search_var") else ""
        filtered: list[dict[str, Any]] = []
        for p in self.zapret_presets:
            is_user = not bool(p.get("builtin", True))
            if self.preset_filter == "user" and not is_user:
                continue
            if self.preset_filter == "featured" and not (is_user or p.get("featured") or p.get("is_working")):
                continue
            if needle:
                hay = f"{p.get('name', '')} {p.get('description', '')} {p.get('source', '')}".lower()
                if needle not in hay:
                    continue
            filtered.append(p)

        prev_sel = str(self.selected_preset.get("id") or "") if self.selected_preset else ""
        self.presets_tree.delete(*self.presets_tree.get_children())
        new_map: dict[str, dict[str, Any]] = {}
        for p in filtered:
            pid = str(p.get("id") or "")
            if not pid or pid in new_map:
                continue
            new_map[pid] = p
            is_active = pid == self.active_preset_id
            is_user = not bool(p.get("builtin", True))
            src = "Мой рабочий" if is_user else "Zapret2"
            if is_active:
                status_txt = "🔒 АКТИВЕН"
                tag = "active"
            elif is_user:
                status_txt = "★ Рабочий" if p.get("is_working") else "Пользователь"
                tag = "user"
            elif p.get("featured"):
                status_txt = "★ Рекоменд."
                tag = "featured"
            else:
                status_txt = "Готов"
                tag = "builtin"
            sr = p.get("success_rate")
            sr_txt = f"{float(sr):.0f}%" if sr is not None else "—"
            self.presets_tree.insert(
                "",
                "end",
                iid=pid,
                values=(
                    str(p.get("name") or pid),
                    src,
                    status_txt,
                    sr_txt,
                    str(p.get("description") or ""),
                ),
                tags=(tag,),
            )

        self.presets_by_iid = new_map
        if prev_sel and prev_sel in self.presets_by_iid:
            self.presets_tree.selection_set(prev_sel)
            self.selected_preset = self.presets_by_iid[prev_sel]
        self._update_nav_badge(self.tab_presets, str(len(self.zapret_presets)))
        self.notebook.tab(self.tab_presets, text=f"Пресеты Zapret ({len(self.zapret_presets)})")

    def on_preset_select(self, _event: Any = None) -> None:
        sel = self.presets_tree.selection()
        if sel:
            self.selected_preset = self.presets_by_iid.get(sel[0])

    def on_apply_home_preset(self) -> None:
        label = self.home_preset_var.get()
        pid = self._home_preset_label_to_id.get(label, "auto")
        self.on_select_zapret_preset(pid)

    def on_select_zapret_preset(self, preset_id: str) -> None:
        def done(res: dict[str, Any]) -> None:
            self.active_preset_id = str(res.get("active_preset_id") or "auto")
            self.active_preset_name = str(res.get("active_preset_name") or "Авто-оркестратор")
            self._sync_active_preset_indicators()
            self.populate_presets_table()
            if res.get("requires_admin"):
                msg = str(res.get("reload_warning") or "Настройки сохранены — перезапустите службы от имени Администратора")
                self.log_console(f"[WARN] {msg}")
                self.set_status(msg, WARN_TEXT)
            elif self.active_preset_id == "auto":
                self.log_console("Режим Zapret2: Авто-оркестратор (подбор стратегий по доменам)")
                self.set_status("Включён режим Авто-оркестратор", ACCENT)
            else:
                self.log_console(f"Активирован рабочий пресет Zapret2: {self.active_preset_name}")
                self.set_status(f"Активен пресет: {self.active_preset_name} (оркестратор на паузе)", OK_TEXT)
            self._after_change()

        self.run_bg(f"Применение пресета ({preset_id})", lambda: self.backend.select_zapret_preset(preset_id), done)

    def on_activate_selected_preset(self) -> None:
        if not self.selected_preset:
            self.set_status("Выберите пресет в списке выше", WARN_TEXT)
            return
        self.on_select_zapret_preset(str(self.selected_preset["id"]))

    def on_load_selected_preset_to_editor(self) -> None:
        if not self.selected_preset:
            self.set_status("Выберите пресет в списке выше", WARN_TEXT)
            return
        name = str(self.selected_preset.get("name") or "")
        self.user_preset_name_var.set(f"{name} (мой)" if self.selected_preset.get("builtin", True) else name)
        self.user_preset_desc_var.set(str(self.selected_preset.get("description") or ""))
        self.user_preset_text.delete("1.0", "end")
        self.user_preset_text.insert("1.0", str(self.selected_preset.get("content") or ""))
        self.set_status(f"Загружено в редактор: {name}", ACCENT)

    def on_add_user_preset(self) -> None:
        name = self.user_preset_name_var.get().strip()
        desc = self.user_preset_desc_var.get().strip()
        content = self.user_preset_text.get("1.0", "end-1c").strip()
        activate = bool(self.user_preset_activate_var.get())
        if not name or not content:
            self.set_status("Укажите название и вставьте текст/аргументы пресета", WARN_TEXT)
            return

        def done(res: dict[str, Any]) -> None:
            saved = res.get("preset") or {}
            self.user_preset_name_var.set("")
            self.user_preset_desc_var.set("")
            self.user_preset_text.delete("1.0", "end")
            self.log_console(f"Сохранён пользовательский пресет: {saved.get('name')} (активирован={res.get('activated')})")
            self.set_status(f"Пресет «{saved.get('name')}» сохранён", OK_TEXT)
            self.load_zapret_presets_async()
            self._after_change()

        self.run_bg(
            f"Сохранение пресета {name}",
            lambda: self.backend.add_user_zapret_preset(
                name=name,
                content=content,
                description=desc,
                is_working=True,
                activate=activate,
            ),
            done,
        )

    def on_import_preset_file(self) -> None:
        fpath = filedialog.askopenfilename(
            title="Выберите файл пресета Zapret (.txt или .bat)",
            filetypes=[("Zapret Presets", "*.txt *.bat *.cmd"), ("All files", "*.*")],
        )
        if not fpath:
            return

        def done(res: dict[str, Any]) -> None:
            saved = res.get("preset") or {}
            self.log_console(f"Импортирован пресет из файла: {saved.get('name')}")
            self.set_status(f"Импортирован и активирован пресет: {saved.get('name')}", OK_TEXT)
            self.load_zapret_presets_async()
            self._after_change()

        self.run_bg(
            "Импорт пресета из файла",
            lambda: self.backend.import_zapret_preset_file(fpath, activate=True),
            done,
        )

    def on_import_presets_dir(self) -> None:
        presets_dir = Path.cwd() / "presets" / "zapret2"
        default_dir = str(presets_dir) if presets_dir.is_dir() else str(Path.cwd())
        dpath = filedialog.askdirectory(title="Выберите папку с пресетами Zapret", initialdir=default_dir)
        if not dpath:
            return

        def done(res: dict[str, Any]) -> None:
            cnt = int(res.get("imported_count") or 0)
            self.log_console(f"Импорт из {res.get('dir_path')}: добавлено {cnt} пресетов")
            self.set_status(f"Импортировано пресетов: {cnt}", OK_TEXT if cnt > 0 else WARN_TEXT)
            self.load_zapret_presets_async()

        self.run_bg(
            "Импорт пресетов из папки",
            lambda: self.backend.import_zapret_presets_from_dir(dpath),
            done,
        )

    def on_delete_selected_preset(self) -> None:
        if not self.selected_preset:
            self.set_status("Выберите свой пресет для удаления", WARN_TEXT)
            return
        if self.selected_preset.get("builtin", True):
            self.set_status("Встроенные пресеты Zapret2 нельзя удалить — можно удалить только свои", WARN_TEXT)
            return
        pid = str(self.selected_preset["id"])
        pname = str(self.selected_preset.get("name") or pid)

        def done(res: dict[str, Any]) -> None:
            self.selected_preset = None
            self.log_console(f"Удалён пользовательский пресет: {pname}")
            self.set_status(f"Удалён пресет «{pname}»", OK_TEXT)
            self.load_zapret_presets_async()
            self._after_change()

        self.run_bg(f"Удаление пресета {pname}", lambda: self.backend.delete_zapret_preset(pid), done)

    def on_test_selected_preset(self) -> None:
        pid = str(self.selected_preset["id"]) if self.selected_preset else None
        activate = bool(pid and pid != self.active_preset_id)

        def done(res: dict[str, Any]) -> None:
            passed = int(res.get("passed") or 0)
            total = int(res.get("total") or 0)
            rate = float(res.get("success_rate") or 0.0)
            if isinstance(res.get("summary"), dict):
                self._update_test_summary_ui(res["summary"])
            self.log_console(
                f"Тест пресета ({res.get('active_preset_name')}): {passed}/{total} ({rate:.0f}%)"
            )
            self.set_status(
                f"Тест пресета: {passed}/{total} ({rate:.0f}%)",
                OK_TEXT if rate >= 80 else (WARN_TEXT if rate >= 40 else ERR_TEXT),
            )
            self.load_zapret_presets_async()
            self._after_change()

        self.run_bg(
            "Тест пресета (YT/DC/TG)",
            lambda: self.backend.test_zapret_preset(preset_id=pid, activate_if_needed=activate),
            done,
        )

    def on_run_connectivity_tests(self, include_picked: bool = False) -> None:
        label = "Тест всех подобранных доменов" if include_picked else "Тест сервисов (YouTube / Discord / Telegram)"

        def done(res: dict[str, Any]) -> None:
            passed = int(res.get("passed") or 0)
            total = int(res.get("total") or 0)
            rate = float(res.get("success_rate") or 0.0)
            if isinstance(res.get("summary"), dict):
                self._update_test_summary_ui(res["summary"])
            lines = [
                f"  {'✔' if r.get('ok') else '✖'} {r.get('domain')} "
                f"({r.get('latency_ms')}ms)" if r.get("ok") else f"  ✖ {r.get('domain')} [{r.get('stage')}] {r.get('error', '')}"
                for r in (res.get("results") or [])
            ]
            self.log_console(f"{label}: {passed}/{total} ({rate:.0f}%)\n" + "\n".join(lines))
            self.set_status(
                f"Проверка завершена: {passed}/{total} ({rate:.0f}%)",
                OK_TEXT if rate >= 80 else (WARN_TEXT if rate >= 40 else ERR_TEXT),
            )
            self.load_zapret_presets_async()
            self.refresh_async()

        self.run_bg(
            label,
            lambda: self.backend.run_connectivity_tests(
                include_key_services=True,
                include_picked_domains=include_picked,
            ),
            done,
        )

    def on_auto_tune_all(self) -> None:
        def done(res: dict[str, Any]) -> None:
            reset = res.get("reset") or {}
            cleaned = int(reset.get("stale_removed") or 0) + int(reset.get("failing_removed") or 0)
            vpn_reset = int(reset.get("vpn_reset") or 0)
            base = res.get("base_dns")
            if isinstance(base, dict) and base.get("id"):
                self._base_dns = base
                self._dns_signature = ""
                self.load_dns_catalog_async()
            dns_txt = (
                f"{base.get('name')} ({base['ping_ms']:.0f} мс)"
                if isinstance(base, dict) and base.get("ping_ms") is not None
                else (str(base.get("name")) if isinstance(base, dict) else "—")
            )
            conn = res.get("connectivity")
            if isinstance(conn, dict) and isinstance(conn.get("summary"), dict):
                self._update_test_summary_ui(conn["summary"])
                conn_txt = f"{conn.get('passed', 0)}/{conn.get('total', 0)} ({conn.get('success_rate', 0):.0f}%)"
            else:
                conn_txt = f"{res.get('diagnosed_count', 0)} правил"
            vpn_txt = f"{res.get('vpn_alive', 0)} узлов" + (f" ({res['vpn_best']})" if res.get("vpn_best") else "")
            self.log_console(
                f"Полный автоподбор завершён: очищено={cleaned}, сброс карантина VPN={vpn_reset}, "
                f"DNS={dns_txt}, VPN={vpn_txt}, проверка={conn_txt}"
            )
            self.set_status(f"Автоподбор готов: DNS {dns_txt} • VPN {vpn_txt} • {conn_txt}", OK_TEXT)
            self.load_zapret_presets_async()
            self._after_change()

        self.run_bg("Полный автоподбор (DNS + VPN + сайты)", self.backend.auto_tune_all_sync, done)

    def on_test_selected_domain(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        dom = str(self.selected_row["domain"])

        def done(res: dict[str, Any]) -> None:
            r0 = (res.get("results") or [{}])[0]
            ok = bool(r0.get("ok"))
            ms = r0.get("latency_ms")
            probe_host = str(r0.get("probe_host") or "").strip().lower()
            via_note = f" [через {probe_host}]" if (probe_host and probe_host != dom.strip().lower()) else ""
            msg = (
                f"Тест {dom}{via_note}: "
                f"{'✔ ДОСТУПЕН' + (f' ({ms:.0f}ms)' if ms is not None else '') if ok else '✖ НЕДОСТУПЕН (' + str(r0.get('stage') or 'err') + ')'}"
            )
            self.log_console(msg)
            self.set_status(msg, OK_TEXT if ok else ERR_TEXT)
            self.refresh_async()

        self.run_bg(
            f"Тест {dom}",
            lambda: self.backend.run_connectivity_tests(domains=[dom], include_key_services=False),
            done,
        )

    def on_toggle_pin_selected(self) -> None:
        if not self.selected_row:
            self.set_status("Сначала выберите сайт в таблице", WARN_TEXT)
            return
        dom = str(self.selected_row["domain"])
        proto = str(self.selected_row["protocol"])
        new_pin = not bool(self.selected_row.get("pinned"))

        def done(res: dict[str, Any]) -> None:
            state = "закреплено (оркестратор не тронет)" if res.get("pinned") else "откреплено"
            self.log_console(f"Правило {dom} [{proto}]: {state}")
            self.set_status(f"Правило {dom}: {state}", OK_TEXT)
            self.refresh_async()

        self.run_bg(
            f"{'Закрепление' if new_pin else 'Открепление'} {dom}",
            lambda: self.backend.set_domain_pinned(dom, proto, new_pin),
            done,
        )

    def on_connect_telegram_proxy(self) -> None:
        """Open tg://proxy?... link to bind Telegram Desktop to local tg-ws-proxy in 1 click and copy backup."""
        def _finish(info: dict[str, Any]) -> None:
            url = str(info["url"])
            try:
                self.clipboard_clear()
                self.clipboard_append(url)
            except tk.TclError:
                pass
            opened = False
            if sys.platform == "win32" and hasattr(os, "startfile"):
                try:
                    os.startfile(url)  # type: ignore[attr-defined]
                    opened = True
                except OSError:
                    opened = False
            if not opened:
                try:
                    opened = bool(webbrowser.open(url))
                except Exception:  # noqa: BLE001
                    opened = False
            state = "открыто в Telegram Desktop" if opened else "ссылка скопирована в буфер"
            safe_url = re.sub(r"([?&]secret=)[^&\s]+", r"\1***", url)
            self.log_console(f"Telegram MTProto прокси (127.0.0.1:{info['port']}): {state} ({safe_url})")
            self.set_status(
                f"Telegram прокси {state} (127.0.0.1:{info['port']})",
                OK_TEXT if info.get("running") else WARN_TEXT,
            )

        cached_tg = self.last_snapshot.get("telegram_proxy") if isinstance(self.last_snapshot, dict) else None
        if isinstance(cached_tg, dict) and cached_tg.get("url"):
            _finish(cached_tg)
            return
        self.run_bg("Подключение Telegram прокси", self.backend.get_telegram_proxy_info, _finish)

    def on_settings_stack_mode_selected(self) -> None:
        if getattr(self, "_stack_mode_syncing", False):
            return
        want_dpi_only = self.settings_stack_mode_var.get() == self._stack_mode_labels[1]
        if bool(self.dpi_only_var.get()) != want_dpi_only:
            self.dpi_only_var.set(want_dpi_only)
            self.on_toggle_dpi_only()

    def on_toggle_dpi_only(self) -> None:
        dpi_only = bool(self.dpi_only_var.get())
        mode = "dpi_only" if dpi_only else "hybrid"
        self._stack_mode_syncing = True
        try:
            lbl = self._stack_mode_labels[1 if dpi_only else 0]
            if hasattr(self, "home_stack_mode_var"):
                self.home_stack_mode_var.set(lbl)
            if hasattr(self, "settings_stack_mode_var"):
                self.settings_stack_mode_var.set(lbl)
        finally:
            self._stack_mode_syncing = False

        def done(res: dict[str, Any]) -> None:
            txt = "Без VPN (DPI)" if res.get("stack_mode") == "dpi_only" else "С VPN (VPN-first)"
            self.log_console(f"Режим маршрутизации: {txt}")
            self.set_status(f"Режим маршрутизации: {txt}", OK_TEXT)
            self._after_change()

        self.run_bg("Переключение режима маршрутизации", lambda: self.backend.set_stack_mode(mode), done)

    def on_change_tun_stack(self) -> None:
        stack = (self.tun_stack_var.get() or "mixed").strip()

        def done(res: dict[str, Any]) -> None:
            self.log_console(f"TUN стек sing-box: {res.get('tun_stack')}")
            if res.get("requires_admin"):
                msg = str(res.get("reload_warning") or "Настройки сохранены — перезапустите службы от имени Администратора")
                self.log_console(f"[WARN] {msg}")
                self.set_status(msg, WARN_TEXT)
            else:
                self.set_status(f"TUN стек sing-box: {res.get('tun_stack')}", OK_TEXT)
            self._after_change()

        self.run_bg(f"Смена TUN стека ({stack})", lambda: self.backend.set_tun_stack(stack), done)

    def _open_apps_from_tray(self) -> None:
        self.show_from_tray()
        self._select_tab(self.tab_home)
        if hasattr(self, "set_home_fix_kind"):
            self.set_home_fix_kind("bundle", focus=True)

    def set_home_fix_kind(self, kind: str, *, focus: bool = False) -> None:
        """Switch the unified Home «Что-то не открывается?» block between `domain` and `bundle`."""
        clean = "bundle" if kind == "bundle" else "domain"
        if hasattr(self, "_home_fix_kind_var"):
            self._home_fix_kind_var.set(clean)
        if hasattr(self, "_home_fix_site_btn"):
            self._restyle_button(
                self._home_fix_site_btn, "Сайт", "pill_active" if clean == "domain" else "neutral"
            )
        if hasattr(self, "_home_fix_app_btn"):
            self._restyle_button(
                self._home_fix_app_btn, "Игра / программа", "pill_active" if clean == "bundle" else "neutral"
            )
        if hasattr(self, "home_fix_domain_entry") and hasattr(self, "_home_fix_bundle_wrap"):
            if clean == "bundle":
                if self.home_fix_domain_entry.winfo_manager():
                    self.home_fix_domain_entry.pack_forget()
                if not self._home_fix_bundle_wrap.winfo_manager():
                    self._home_fix_bundle_wrap.pack(fill="x", expand=True)
                if focus:
                    self.home_fix_bundle_cb.focus_set()
            else:
                if self._home_fix_bundle_wrap.winfo_manager():
                    self._home_fix_bundle_wrap.pack_forget()
                if not self.home_fix_domain_entry.winfo_manager():
                    self.home_fix_domain_entry.pack(fill="x", expand=True, ipady=3)
                if focus:
                    self.home_fix_domain_entry.focus_set()

    def _browse_home_fix_exe(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Выберите .exe игры или программы",
            filetypes=[("Исполняемые файлы (*.exe)", "*.exe"), ("Все файлы (*.*)", "*.*")],
        )
        if chosen:
            exe_name = Path(chosen).name
            if hasattr(self, "home_fix_bundle_var"):
                self.home_fix_bundle_var.set(exe_name)

    def on_home_fix_target(self) -> None:
        """Unified 1-click Home repair handler for a domain (`Сайт`) or bundle/.exe (`Игра / программа`)."""
        kind = self._home_fix_kind_var.get() if hasattr(self, "_home_fix_kind_var") else "domain"
        if kind == "bundle":
            raw = self.home_fix_bundle_var.get().strip() if hasattr(self, "home_fix_bundle_var") else ""
            if not raw:
                self.set_status("Выберите игру/программу или введите имя .exe", WARN_TEXT)
                return
            cmap = getattr(self, "_home_fix_bundle_map", {})
            target = cmap.get(raw) or cmap.get(raw.lstrip("● ").lower()) or raw.lstrip("● ").strip()
            allow_downshift = True
            try:
                last_snap = getattr(self, "last_snapshot", None)
                cur_bundles = (last_snap.get("bundles") if isinstance(last_snap, dict) else None) or []
                t_low = target.lower()
                matched_b = next(
                    (
                        b
                        for b in cur_bundles
                        if str(b.get("id") or "").lower() == t_low
                        or str(b.get("name") or "").lower() == t_low
                        or any(str(p).lower() == t_low for p in (b.get("processes") or ()))
                    ),
                    None,
                )
                if matched_b and str(matched_b.get("mode") or "") in ("direct_clean", "direct_dpi"):
                    # Escalate forward past the currently failing direct/dpi mode instead of re-picking it
                    allow_downshift = False
            except Exception:  # noqa: BLE001
                allow_downshift = True
            self.on_find_best_bypass_bundle(target, allow_downshift=allow_downshift)
            return

        raw_dom = self.home_fix_domain_var.get().strip() if hasattr(self, "home_fix_domain_var") else ""
        dom = normalize_domain(raw_dom)
        if not dom or "." not in dom:
            self.set_status("Введите корректный адрес сайта (например youtube.com)", WARN_TEXT)
            return
        if hasattr(self, "home_fix_result_lbl"):
            self.home_fix_result_lbl.configure(text=f"Подбор для {dom}…", fg=ACCENT)

        def done(res: dict[str, Any]) -> None:
            win = res.get("winner")
            if win:
                layer_map = {"direct": "Напрямую", "dpi": "DPI", "dns": "SmartDNS", "vpn": "VPN"}
                layer_txt = layer_map.get(str(win.get("layer") or ""), str(win.get("layer") or ""))
                msg = f"{dom}: {layer_txt}"
                if hasattr(self, "home_fix_result_lbl"):
                    self.home_fix_result_lbl.configure(text=msg, fg=OK_TEXT)
                self.set_status(msg, OK_TEXT)
                self.log_console(f"Подбор для {dom}: {win.get('layer')}/{win.get('strategy_id') or '—'}")
            else:
                msg = f"{dom}: не удалось подобрать обход"
                if hasattr(self, "home_fix_result_lbl"):
                    self.home_fix_result_lbl.configure(text=msg, fg=WARN_TEXT)
                self.set_status(msg, WARN_TEXT)
            self._after_change()

        self.run_bg(
            f"Подбор для сайта {dom}",
            lambda: self.backend.find_best_bypass_for_domain(dom, budget="interactive"),
            done,
        )

    def on_find_best_bypass_bundle(self, bundle_id_or_exe: str, *, allow_downshift: bool = True) -> None:
        if hasattr(self, "home_fix_result_lbl"):
            self.home_fix_result_lbl.configure(text="Подбираем рабочий маршрут…", fg=ACCENT)

        raw_target = str(bundle_id_or_exe or "").strip()
        low_target = raw_target.lower()
        cached_bundles: list[dict[str, Any]] = []
        last_snap = getattr(self, "last_snapshot", None)
        if isinstance(last_snap, dict) and isinstance(last_snap.get("bundles"), list):
            cached_bundles = last_snap["bundles"]

        def done(res: dict[str, Any]) -> None:
            bname = str(res.get("bundle_name") or res.get("bundle_id") or res.get("exe_path") or bundle_id_or_exe)
            winner = res.get("winner") if isinstance(res.get("winner"), dict) else {}
            mode = str(res.get("mode") or winner.get("layer") or res.get("route_mode") or "")
            mode_lbl = {
                "direct_clean": "Напрямую",
                "direct": "Напрямую",
                "auto": "Напрямую/DPI",
                "direct_dpi": "DPI",
                "dpi": "DPI",
                "dns": "SmartDNS",
                "vpn": "VPN",
            }.get(mode, mode)
            hint = str(res.get("restart_hint") or "")
            if res.get("ok"):
                msg = f"{bname}: {mode_lbl}" + (f" • {hint}" if hint else "")
                if hasattr(self, "home_fix_result_lbl"):
                    self.home_fix_result_lbl.configure(text=msg, fg=OK_TEXT)
                self.set_status(msg, OK_TEXT)
                self.log_console(f"Автоподбор {bname} -> {mode}" + (f" ({hint})" if hint else ""))
            else:
                msg = f"{bname}: не удалось пробить маршрут"
                if hasattr(self, "home_fix_result_lbl"):
                    self.home_fix_result_lbl.configure(text=msg, fg=WARN_TEXT)
                self.set_status(msg, WARN_TEXT)
            self._after_change()

        def _run_fix() -> dict[str, Any]:
            is_explicit_bundle = False
            if raw_target and not low_target.endswith(".exe") and "\\" not in raw_target and "/" not in raw_target:
                cur_bundles = cached_bundles
                if not cur_bundles:
                    try:
                        if hasattr(self.backend, "get_bundles_status"):
                            raw_status = self.backend.get_bundles_status()
                            cur_bundles = (raw_status.get("bundles") if isinstance(raw_status, dict) else raw_status) or []
                        elif hasattr(self.backend, "list_bundles"):
                            cur_bundles = self.backend.list_bundles() or []
                    except Exception:  # noqa: BLE001
                        cur_bundles = []
                is_explicit_bundle = any(
                    str(b.get("id") or "").strip().lower() == low_target for b in cur_bundles
                )
            if is_explicit_bundle and hasattr(self.backend, "find_best_bypass_for_bundle"):
                return self.backend.find_best_bypass_for_bundle(bundle_id_or_exe, allow_downshift=allow_downshift, budget="interactive")
            if hasattr(self.backend, "find_best_bypass_for_app"):
                return self.backend.find_best_bypass_for_app(bundle_id_or_exe, allow_downshift=allow_downshift, budget="interactive")
            return self.backend.find_best_bypass_for_bundle(bundle_id_or_exe, allow_downshift=allow_downshift, budget="interactive")

        self.run_bg(f"Подбор маршрута ({bundle_id_or_exe})", _run_fix, done)

    def on_escalate_bundle_alert(self, bundle_id: str, proc_name: str = "") -> None:
        target = bundle_id or proc_name
        if not target:
            return
        self.on_find_best_bypass_bundle(target, allow_downshift=False)

    def on_toggle_bundle_pin(self, bundle_id: str, pinned: bool) -> None:
        def done(ok: bool) -> None:
            if ok:
                self.set_status(
                    f"Профиль {bundle_id}: " + ("режим закреплён 📌" if pinned else "возвращён автоподбор"),
                    OK_TEXT,
                )
            self._after_change()

        self.run_bg(f"Фиксация профиля {bundle_id}", lambda: self.backend.set_bundle_pinned(bundle_id, pinned), done)

    def on_toggle_expert_mode(self) -> None:
        self.set_expert_mode(bool(self.expert_mode_var.get()), persist=True)
        self.set_status(
            "Режим эксперта включён" if self._expert_mode else "Включён базовый режим",
            ACCENT if self._expert_mode else FG_SOFT,
        )

    def on_toggle_theme(self, *, persist: bool = True) -> None:
        from netdoctor.ui.widgets import ActivityBar, AnimatedToggle, LiveSparklineCanvas, RoundedButton, RoundedCard

        want_light = hasattr(self, "theme_mode_var") and self.theme_mode_var.get() == "Светлая"
        prev_is_light = bool(getattr(self, "_theme_is_light", False))
        if want_light == prev_is_light:
            if persist:
                self.set_status(f"Тема переключена: {'Светлая' if want_light else 'Тёмная'}", self._active_palette()["OK_TEXT"])
            return
        prev_pal = LIGHT_PALETTE if prev_is_light else DARK_PALETTE
        pal = LIGHT_PALETTE if want_light else DARK_PALETTE
        bg_keys = (
            "BG",
            "SIDEBAR_BG",
            "HEADER_BG",
            "CARD",
            "CARD_ALT",
            "CARD_ACTIVE",
            "INFO_BG",
            "INPUT",
            "INPUT_HOVER",
            "BORDER",
            "BORDER_LIGHT",
            "PILL_ACTIVE_BG",
            "SELECT_BG",
            "OK_BG",
            "WARN_BG",
            "ERR_BG",
            "PURPLE_BG",
        )
        fg_keys = ("FG", "FG_SOFT", "MUTED", "DIM", "ACCENT", "OK_TEXT", "WARN_TEXT", "ERR_TEXT", "PURPLE", "LAVENDER")
        # Map from previous palette -> target palette so Dark->Light->Dark round-trips cleanly
        bg_map = {prev_pal[k].lower(): pal[k] for k in bg_keys if k in prev_pal and k in pal}
        fg_map = {prev_pal[k].lower(): pal[k] for k in fg_keys if k in prev_pal and k in pal}

        def _repaint(widget: tk.Misc, parent_bg: str = pal["BG"]) -> None:
            cur_parent_bg = parent_bg
            if isinstance(widget, RoundedButton):
                kind = getattr(widget, "_netdoc_kind", "neutral")
                widget.apply_theme(pal, button_palette=self._button_palette(kind, pal), parent_bg=parent_bg)
            elif isinstance(widget, (AnimatedToggle, ActivityBar, LiveSparklineCanvas)):
                widget.apply_theme(pal, parent_bg=parent_bg)
            elif isinstance(widget, RoundedCard):
                widget.apply_theme(pal, outer_bg=parent_bg)
                cur_parent_bg = pal["CARD"]
            else:
                try:
                    cur_bg = str(widget.cget("bg")).lower()
                    if cur_bg in bg_map:
                        widget.configure(bg=bg_map[cur_bg])
                        cur_parent_bg = bg_map[cur_bg]
                    elif cur_bg:
                        cur_parent_bg = str(widget.cget("bg"))
                except tk.TclError:
                    pass
                try:
                    cur_fg = str(widget.cget("fg")).lower()
                    if cur_fg in fg_map:
                        widget.configure(fg=fg_map[cur_fg])
                except tk.TclError:
                    pass
                for opt, p_key in (("highlightbackground", "BORDER"), ("insertbackground", "ACCENT"), ("selectbackground", "SELECT_BG"), ("selectforeground", "SELECT_FG")):
                    try:
                        val = str(widget.cget(opt)).lower()
                        if opt == "highlightbackground" and val in bg_map:
                            widget.configure(**{opt: bg_map[val]})
                        elif val in fg_map or val in bg_map or opt in ("selectbackground", "selectforeground", "insertbackground"):
                            widget.configure(**{opt: pal[p_key]})
                    except tk.TclError:
                        pass
            for ch in widget.winfo_children():
                _repaint(ch, cur_parent_bg)

        self._theme_is_light = want_light
        try:
            self._build_style(pal)
            self.configure(bg=pal["BG"])
            _repaint(self, pal["BG"])
        except tk.TclError:
            pass

        # Refresh Treeview / Text / Menu tags
        try:
            if hasattr(self, "domain_tree"):
                self.domain_tree.tag_configure("dpi", foreground=pal["ACCENT"])
                self.domain_tree.tag_configure("vpn", foreground=pal["WARN_TEXT"])
                self.domain_tree.tag_configure("dns", foreground=pal["PURPLE"])
                self.domain_tree.tag_configure("direct", foreground=pal["OK_TEXT"])
                self.domain_tree.tag_configure("other", foreground=pal["FG"])
                self.domain_tree.tag_configure("degraded", foreground=pal["ERR_TEXT"])
                self.domain_tree.tag_configure("expired", foreground=pal["MUTED"])
            if hasattr(self, "conn_tree"):
                self.conn_tree.tag_configure("protected", foreground=pal["ACCENT"])
                self.conn_tree.tag_configure("needs_fix", foreground=pal["ERR_TEXT"])
                self.conn_tree.tag_configure("direct", foreground=pal["MUTED"])
            if hasattr(self, "presets_tree"):
                self.presets_tree.tag_configure("active", foreground=pal["OK_TEXT"])
                self.presets_tree.tag_configure("user", foreground=pal["ACCENT"])
                self.presets_tree.tag_configure("featured", foreground=pal["WARN_TEXT"])
                self.presets_tree.tag_configure("builtin", foreground=pal["FG_SOFT"])
            if hasattr(self, "vpn_tree"):
                self.vpn_tree.tag_configure("ok", foreground=pal["OK_TEXT"])
                self.vpn_tree.tag_configure("warn", foreground=pal["WARN_TEXT"])
                self.vpn_tree.tag_configure("bad", foreground=pal["ERR_TEXT"])
                self.vpn_tree.tag_configure("muted", foreground=pal["MUTED"])
            if hasattr(self, "realtime_feed"):
                self.realtime_feed.tag_configure("ok", foreground=pal["OK_TEXT"])
                self.realtime_feed.tag_configure("muted", foreground=pal["MUTED"])
            if hasattr(self, "inspector"):
                self.inspector.tag_configure("h", foreground=pal["ACCENT"])
                self.inspector.tag_configure("ok", foreground=pal["OK_TEXT"])
                self.inspector.tag_configure("bad", foreground=pal["ERR_TEXT"])
                self.inspector.tag_configure("muted", foreground=pal["MUTED"])
                self.inspector.tag_configure("warn", foreground=pal["WARN_TEXT"])
                self.inspector.tag_configure("args", foreground=pal["ARGS_TEXT"])
            for menu_attr in ("_domain_menu", "_conn_menu"):
                menu_w = getattr(self, menu_attr, None)
                if menu_w is not None:
                    menu_w.configure(
                        bg=pal["CARD_ALT"],
                        fg=pal["FG"],
                        activebackground=pal["SELECT_BG"],
                        activeforeground=pal["SELECT_FG"],
                    )
        except tk.TclError:
            pass

        self._sync_sidebar_selection()
        self._set_win32_dark_titlebar(not want_light)
        if persist and hasattr(self.backend, "set_ui_theme"):
            theme_name = "light" if want_light else "dark"

            def _save_theme() -> None:
                try:
                    self.backend.set_ui_theme(theme_name)
                except Exception:
                    pass

            threading.Thread(target=_save_theme, name="gui-theme-save", daemon=True).start()
        if persist:
            self.set_status(f"Тема переключена: {'Светлая' if want_light else 'Тёмная'}", pal["OK_TEXT"])

    def on_run_first_calibration(self) -> None:
        # Capture Tk StringVar on main thread before spawning worker
        iface = self._iface()

        def _progress(step: str, detail: str) -> None:
            def _ui() -> None:
                if hasattr(self, "_onboarding_step_lbl"):
                    self._onboarding_step_lbl.configure(text=detail)
                self.set_status(detail, ACCENT)

            self._post(_ui)

        def work() -> dict[str, Any]:
            cal = self.backend.run_calibration_sync(progress_cb=_progress)
            if _is_admin():
                self.backend.start_services(iface=iface, force=True)
            return cal

        def done(cal: dict[str, Any]) -> None:
            dismiss_onboarding(self)
            dns_name = str((cal.get("base_dns") or {}).get("name") or "Авто")
            best_tls = str(cal.get("best_tls_strategy") or "")
            self.log_console(f"Калибровка завершена: DNS={dns_name}, DPI={best_tls}")
            self.set_status(f"Настройка завершена: DNS {dns_name}", OK_TEXT)
            self._after_change()

        self.run_bg("Первичная настройка интернета", work, done)

    def _mark_app_group_interacted(self, exe_path: str) -> None:
        interacted = getattr(self, "_interacted_app_groups", None)
        if interacted is None:
            interacted = set()
            self._interacted_app_groups = interacted
        if exe_path:
            interacted.add(str(exe_path).strip().lower())

    def on_set_app_group_route_mode(
        self,
        exe_path: str,
        route_mode: str,
        *,
        group_name: str = "",
    ) -> None:
        self._mark_app_group_interacted(exe_path)
        label_name = group_name or Path(str(exe_path).replace("\\", "/")).name or exe_path
        mode_labels = {
            "auto": "Авто",
            "direct": "Напрямую",
            "direct_dpi": "DPI",
            "tcp_vpn_udp_direct": "TCP→VPN / UDP→прямо",
            "vpn": "VPN",
        }
        mode_lbl = mode_labels.get(str(route_mode).strip().lower(), route_mode)

        def done(res: dict[str, Any]) -> None:
            updated = list((res or {}).get("updated_exes") or [])
            cnt_txt = f" ({len(updated)} проц.)" if len(updated) > 1 else ""
            msg = f"{label_name}: режим «{mode_lbl}»{cnt_txt}"
            self.set_status(msg, OK_TEXT)
            self.log_console(f"Группа {label_name} -> {route_mode}{cnt_txt}")
            self._after_change()

        self.run_bg(
            f"Маршрут группы ({label_name} -> {mode_lbl})",
            lambda: self.backend.set_app_route_mode(
                exe_path,
                route_mode,
                include_group=True,
                defer_if_active=False,
            ),
            done,
        )

    def on_set_bundle_mode(self, bundle_id: str, mode: str, *, pinned: bool | None = None) -> None:
        def done(res: dict[str, Any]) -> None:
            warn = str(res.get("udp_warning") or "")
            reload_warn = str(res.get("reload_warning") or "") if res.get("requires_admin") else ""
            if warn:
                self.set_status(f"{bundle_id}: {warn}", WARN_TEXT)
                self.log_console(f"[WARN] {bundle_id} -> {mode}: {warn}")
            elif reload_warn:
                self.set_status(reload_warn, WARN_TEXT)
                self.log_console(f"[WARN] {bundle_id} -> {mode}: {reload_warn}")
            else:
                self.set_status(f"Профиль {bundle_id} переключён: {mode}", OK_TEXT)
                self.log_console(f"Приложение {bundle_id} -> {mode}")
            self._after_change()

        self.run_bg(
            f"Маршрут приложения ({bundle_id} -> {mode})",
            lambda: self.backend.set_bundle_mode(bundle_id, mode, pinned=pinned),
            done,
        )

    def on_add_custom_bundle(self, name: str, processes: str, mode: str = "vpn") -> None:
        def done(entry: dict[str, Any]) -> None:
            self.set_status(f"Добавлен профиль: {entry.get('name')}", OK_TEXT)
            self._after_change()

        self.run_bg(f"Добавление профиля ({name})", lambda: self.backend.add_custom_bundle(name, processes, mode), done)

    def on_remove_custom_bundle(self, bundle_id: str) -> None:
        def done(ok: bool) -> None:
            if ok:
                self.set_status(f"Профиль {bundle_id} удалён", MUTED)
                self._after_change()

        self.run_bg("Удаление профиля", lambda: self.backend.remove_custom_bundle(bundle_id), done)

    def on_dismiss_bundle_alert(self, key: str) -> None:
        def _worker() -> None:
            try:
                self.backend.dismiss_bundle_alert(key)
            finally:
                self._post(self.refresh_async)

        threading.Thread(target=_worker, name="gui-dismiss-alert", daemon=True).start()

    def on_set_telegram_mode(self, mode: str) -> None:
        sync_telegram_mode_ui(self, mode)

        def done(res: dict[str, Any]) -> None:
            m = res.get("telegram_mode")
            txt = "MTProto WS-прокси" if m == "mtproto" else "Прозрачно через сеть"
            self.set_status(f"Режим Telegram: {txt}", OK_TEXT)
            self.log_console(f"Режим Telegram переключён: {txt}")
            self._after_change()

        self.run_bg(f"Режим Telegram ({mode})", lambda: self.backend.set_telegram_mode(mode), done)

    def on_settings_telegram_mode_selected(self) -> None:
        if not hasattr(self, "settings_tg_mode_var") or not hasattr(self, "_settings_tg_labels"):
            return
        want_mt = self.settings_tg_mode_var.get() == self._settings_tg_labels[0]
        target_mode = "mtproto" if want_mt else "transparent"
        if hasattr(self, "telegram_mode_var") and self.telegram_mode_var.get() == target_mode:
            return
        self.on_set_telegram_mode(target_mode)

    def on_vpn_sub_auto_update_changed(self) -> None:
        if not hasattr(self, "vpn_sub_auto_var") or not hasattr(self, "vpn_sub_interval_var"):
            return
        enabled = bool(self.vpn_sub_auto_var.get())
        raw_h = str(self.vpn_sub_interval_var.get() or "6").split()[0]
        try:
            hours = float(raw_h)
        except ValueError:
            hours = 6.0

        def _done(_res: dict[str, Any]) -> None:
            st = "вкл" if enabled else "выкл"
            self.set_status(f"Автообновление подписок: {st} ({int(hours)} ч)", OK_TEXT)

        self.run_bg(
            "Настройка автообновления подписок",
            lambda: self.backend.set_vpn_sub_auto_update_settings(enabled, hours),
            _done,
        )


# --------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------


def _ensure_gui_stdio() -> None:
    """Ensure sys.stdout/sys.stderr are writable streams when running under pythonw.exe."""
    for stream_name in ("stdout", "stderr"):
        if getattr(sys, stream_name) is None:
            setattr(sys, stream_name, open(os.devnull, "w", encoding="utf-8", errors="replace"))


def _has_console_window() -> bool:
    """Return True when the current process has an attached Windows console window."""
    if sys.platform != "win32":
        return True
    try:
        get_console = ctypes.windll.kernel32.GetConsoleWindow
        get_console.argtypes = []
        get_console.restype = ctypes.wintypes.HWND
        return bool(get_console())
    except Exception:  # noqa: BLE001
        return False


def _resolve_workspace_root(db_path: str | Path = "netdoctor.db") -> Path:
    """Locate the netdoctor project root even when launched from System32 or Explorer."""
    return resolve_workspace_root(db_path)


def _show_startup_error(message: str, logs_dir: Path) -> None:
    """Record GUI startup errors to logs/gui_startup.log and show MessageBoxW when no console exists."""
    try:
        logs_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with (logs_dir / "gui_startup.log").open("a", encoding="utf-8", errors="replace") as f:
            f.write(f"[{stamp}] {message.rstrip()}\n")
    except OSError:
        pass
    if sys.platform == "win32" and not _has_console_window():
        try:
            ctypes.windll.user32.MessageBoxW(0, message[:1500], "netdoctor", 0x10)
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            sys.stderr.write(message.rstrip() + "\n")
        except Exception:  # noqa: BLE001
            pass


def _enable_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        pass
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("netdoctor.gui")
        except Exception:  # noqa: BLE001
            pass


def launch_gui(
    db_path: str = "netdoctor.db",
    logs_dir: str = "logs",
    configs_dir: str = "configs",
    lists_dir: str = "lists",
    bin_dir: str = "bin",
    headless_check: bool = False,
    minimized: bool = False,
    auto_start_stack: bool = False,
) -> dict[str, Any]:
    """Launch the desktop control panel, or return the status snapshot immediately when headless_check=True."""
    if headless_check:
        return NetdoctorController(
            db_path=db_path,
            configs_dir=configs_dir,
            lists_dir=lists_dir,
            logs_dir=logs_dir,
            bin_dir=bin_dir,
        ).get_status_snapshot()

    _ensure_gui_stdio()
    workspace_root = _resolve_workspace_root(db_path)
    if workspace_root != Path.cwd().resolve():
        os.chdir(workspace_root)
    try:
        from netdoctor.diagnostics_bundle import setup_netdoctor_logging

        setup_netdoctor_logging(_resolve_arg_path(logs_dir, workspace_root))
    except Exception:  # noqa: BLE001
        pass

    ctrl = NetdoctorController(
        db_path=db_path,
        configs_dir=configs_dir,
        lists_dir=lists_dir,
        logs_dir=logs_dir,
        bin_dir=bin_dir,
    )

    acquired, mutex_handle = acquire_single_instance_mutex()
    if not acquired:
        return ctrl.get_status_snapshot()

    mutex_lock = threading.Lock()
    mutex_state: dict[str, Any] = {"handle": mutex_handle}

    def _release_mutex() -> None:
        with mutex_lock:
            h = mutex_state.get("handle")
            mutex_state["handle"] = None
        if h is not None:
            release_single_instance_mutex(h)

    def _reacquire_mutex() -> bool:
        with mutex_lock:
            if mutex_state.get("handle") is not None:
                return True
            ok, new_h = acquire_single_instance_mutex()
            if ok:
                mutex_state["handle"] = new_h
            return ok

    app: NetdoctorGuiApp | None = None
    _enable_dpi_awareness()
    try:
        app = NetdoctorGuiApp(
            backend=ctrl.backend,
            minimized=minimized,
            auto_start_stack=auto_start_stack,
            release_mutex_cb=_release_mutex,
            reacquire_mutex_cb=_reacquire_mutex,
        )
        app.mainloop()
    finally:
        if app is None or not getattr(app, "_exiting", False):
            try:
                ctrl.backend.stop_services()
            except Exception:
                pass
        _release_mutex()
    return ctrl.get_status_snapshot()


logger = logging.getLogger(__name__)


def _resolve_arg_path(raw: str, base: Path) -> Path:
    candidate = Path(raw).expanduser()
    return candidate.resolve() if candidate.is_absolute() else (base / candidate).resolve()


def main(argv: list[str] | None = None) -> int:
    """Non-console Windows GUI entry point (`netdoctor-gui.exe`) with automatic UAC elevation."""
    _ensure_gui_stdio()
    parser = argparse.ArgumentParser(prog="netdoctor-gui", description="netdoctor desktop control panel")
    parser.add_argument("--db", default="netdoctor.db", help="Path to SQLite database")
    parser.add_argument("--logs-dir", default="logs", help="Directory for process logs and supervisor state")
    parser.add_argument("--configs-dir", default="configs", help="Directory for generated configs")
    parser.add_argument("--lists-dir", default="lists", help="Directory for winws2 hostlists")
    parser.add_argument("--bin-dir", default="bin", help="Directory containing external binaries")
    parser.add_argument("--headless-check", action="store_true", help="Print GUI controller snapshot JSON and exit")
    parser.add_argument("--minimized", action="store_true", help="Start minimized to system tray")
    parser.add_argument("--auto-start", action="store_true", help="Trigger protection autopilot right after GUI startup")
    parser.add_argument("--replace-pid", type=int, default=None, help="Gracefully stop an older GUI PID")
    parser.add_argument("--no-elevate", action="store_true", help="Skip automatic Administrator UAC prompt")
    parser.add_argument("--v2", action="store_true", help="Deprecated: UI v2 (WebView2 + React) is now the default")
    parser.add_argument("--legacy", "--v1", dest="legacy", action="store_true", help="Launch legacy Tkinter GUI instead of UI v2")
    args = parser.parse_args(argv)
    use_v2 = not bool(args.legacy)

    if args.headless_check:
        if use_v2:
            from netdoctor.ui_v2.launcher import launch_ui_v2

            snap = launch_ui_v2(
                db_path=args.db,
                logs_dir=args.logs_dir,
                configs_dir=args.configs_dir,
                lists_dir=args.lists_dir,
                bin_dir=args.bin_dir,
                headless_check=True,
                minimized=args.minimized,
                auto_start_stack=args.auto_start,
            )
        else:
            snap = launch_gui(
                db_path=args.db,
                logs_dir=args.logs_dir,
                configs_dir=args.configs_dir,
                lists_dir=args.lists_dir,
                bin_dir=args.bin_dir,
                headless_check=True,
                minimized=args.minimized,
                auto_start_stack=args.auto_start,
            )
        sys.stdout.write(json.dumps(snap, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    workspace_root = _resolve_workspace_root(args.db)
    if workspace_root != Path.cwd().resolve():
        os.chdir(workspace_root)
    local_src = workspace_root / "src"
    if (local_src / "netdoctor").is_dir():
        src_str = str(local_src.resolve())
        norm_src = os.path.normcase(os.path.normpath(src_str))
        sys.path[:] = [
            src_str,
            *[p for p in sys.path if os.path.normcase(os.path.normpath(p)) != norm_src],
        ]

    db_resolved = _resolve_arg_path(args.db, workspace_root)
    configs_resolved = _resolve_arg_path(args.configs_dir, workspace_root)
    lists_resolved = _resolve_arg_path(args.lists_dir, workspace_root)
    logs_resolved = _resolve_arg_path(args.logs_dir, workspace_root)
    bin_resolved = _resolve_arg_path(args.bin_dir, workspace_root)
    try:
        from netdoctor.diagnostics_bundle import setup_netdoctor_logging

        setup_netdoctor_logging(logs_resolved)
    except Exception:  # noqa: BLE001
        pass

    if sys.platform == "win32" and not args.no_elevate and not _is_admin():
        res = elevate_gui(
            db_path=db_resolved,
            configs_dir=configs_resolved,
            lists_dir=lists_resolved,
            logs_dir=logs_resolved,
            working_dir=workspace_root,
            bin_dir=bin_resolved,
            replace_pid=args.replace_pid,
            auto_start=args.auto_start,
            minimized=args.minimized,
            legacy=bool(args.legacy),
        )
        if res.get("ok") or res.get("cancelled"):
            return 0
        _show_startup_error(
            f"Не удалось запустить netdoctor с правами администратора:\n{res.get('error', 'Unknown error')}",
            logs_resolved,
        )
        return 1

    if args.replace_pid is not None:
        terminate_pid_gracefully(args.replace_pid)

    try:
        if use_v2:
            from netdoctor.ui_v2.launcher import launch_ui_v2

            launch_ui_v2(
                db_path=str(db_resolved),
                logs_dir=str(logs_resolved),
                configs_dir=str(configs_resolved),
                lists_dir=str(lists_resolved),
                bin_dir=str(bin_resolved),
                headless_check=False,
                minimized=args.minimized,
                auto_start_stack=args.auto_start,
            )
        else:
            launch_gui(
                db_path=str(db_resolved),
                logs_dir=str(logs_resolved),
                configs_dir=str(configs_resolved),
                lists_dir=str(lists_resolved),
                bin_dir=str(bin_resolved),
                headless_check=False,
                minimized=args.minimized,
                auto_start_stack=args.auto_start,
            )
        return 0
    except Exception as exc:  # noqa: BLE001
        _show_startup_error(
            f"Ошибка запуска GUI netdoctor: {exc}\n{traceback.format_exc()}",
            logs_resolved,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
