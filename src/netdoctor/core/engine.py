"""Backend service layer for the netdoctor desktop GUI and headless controller."""

from __future__ import annotations

import asyncio
from collections import deque
import concurrent.futures
import ctypes
from ctypes import wintypes
import hashlib
import inspect
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Coroutine, Iterable, Sequence, TypeVar

import psutil

from netdoctor.clash_api import ClashApiClient
from netdoctor.classifier import (
    AI_GEOBLOCK_DOMAINS,
    build_empirical_verdict_report,
    classify_probes,
)
from netdoctor.config_gen import (
    CDN_DOMAIN_EXPANSIONS,
    DEFAULT_BYPASS_PROCESSES,
    QUIC_HOSTLIST_DOMAINS,
    _resolve_winws2_live_args,
    build_dpi_palette,
    build_dpi_routes_and_palette,
    build_singbox_rulesets_payload,
    build_winws2_launch_cmd,
    clear_vpn_dns_cache,
    detect_host_ipv6_available,
    detect_physical_egress_iface,
    detect_physical_egress_route,
    generate_singbox_config,
    generate_winws2_tcp_config,
    generate_winws2_udp_config,
    generate_xray_bridge_config,
    is_game_process,
    needs_xray_bridge,
    parse_process_list,
    resolve_vpn_ips,
    update_dpi_routes_atomic,
    bump_dpi_routes_ver_atomic,
    write_singbox_rulesets_atomic,
)
from netdoctor.core.app_graph import APP_ROUTE_MODES, AppGraphIndexer, normalize_exe_path
from netdoctor.core.bundles import (
    BUNDLE_MODES,
    GAME_DOWNLOAD_CDN_DOMAINS,
    KERNEL_ANTICHEAT_PROCESSES,
    KERNEL_ANTICHEAT_PROCESSES_LOW,
    compile_bundle_rules,
    expand_running_bundle_processes,
    load_bundles,
    match_process_to_bundle,
    resolve_auto_escalated_bundle_rules,
)
from netdoctor.core.calibration import calibrate_network
from netdoctor.core.domain_utils import is_ip_address, lookup_dpi_slot_match
from netdoctor.core.services import (
    get_ai_cluster_domains,
    get_atomic_cluster_domains,
    get_auto_tune_seed_domains,
    get_cdn_domain_expansions,
    get_companion_domains,
    get_domains_for_strategy_family,
    get_dpi_calibration_clusters,
    get_dpi_primary_domains,
    get_geo_seed_domains,
    get_geo_sensitive_domains,
    get_quic_reject_domains,
    get_service_presets,
    get_strategy_family,
    get_stream_probe_spec,
    is_dpi_primary_domain,
    is_stream_domain,
    resolve_offload_target,
)
from netdoctor.self_exclusion import (
    collect_vpn_infrastructure_domains,
    extract_vpn_node_targets,
    extract_xray_server_targets,
    is_probe_port,
    is_self_excluded_host,
    is_self_excluded_process,
)
from netdoctor.diagnostics_bundle import setup_netdoctor_logging
from netdoctor.dynamics import is_decision_expired, promote_fallback_on_failure, resolve_winws2_log_path
from netdoctor.models import Decision, ProbesSummary, Protocol, Strategy, VerdictClass, VpnNode
from netdoctor.paths import hidden_subprocess_kwargs, resolve_workspace_root

logger = logging.getLogger(__name__)
from netdoctor.orchestrators import (
    DNS_CATEGORIES,
    SERVICE_PRESETS,
    DnsLayerOrchestrator,
    MasterRoutingOrchestrator,
    RealtimeConnectionMonitor,
    _INTERNAL_PROXY_PROCESSES,
    _is_external_ip,
    _is_tls_cert_error,
    _node_has_healthy_connections,
    _parse_clash_conn_age_sec,
    build_unlocker_protection_context,
    is_clean_egress_verified,
    is_dns_infra_domain,
    is_filtered_dns_server,
    is_geoblock_or_ai_domain,
    is_smartdns_server,
    parse_windows_hosts_file,
    scan_singbox_log_for_bridge_timeouts,
    scan_singbox_log_for_x509,
    select_best_ai_node,
)
from netdoctor.presets import (
    DEFAULT_EXTERNAL_ZAPRET_DIRS,
    DEFAULT_ZAPRET2_PRESETS_DIR,
    compile_zapret_preset,
    import_preset_from_file,
    import_presets_from_directory,
    list_all_zapret_presets,
    save_user_zapret_preset,
)
from netdoctor.probes import (
    DEFAULT_SERVICE_TEST_TARGETS,
    clear_bypass_active_cache,
    clear_network_fingerprint_cache,
    check_system_clock_drift,
    detect_bypass_active,
    detect_conflicting_nrpt_rules,
    detect_external_bypass_active,
    detect_network_fingerprint,
    discover_stream_media_target,
    discover_stream_shard,
    format_nrpt_conflict_warning,
    infer_service_group,
    probe_domain_connectivity,
    probe_pq_tls_handshake,
    probe_stream_shard,
    resolve_connectivity_probe_url,
    run_domain_probes,
    run_fast_triage_probes,
)
_ORIG_RUN_DOMAIN_PROBES = run_domain_probes
from netdoctor.selector import (
    DEFAULT_STRATEGIES,
    _ordered_pool,
    cleanup_stale_wf_probe_files,
    evaluate_domains_live_batch,
    get_budget_profile,
    live_winws2_strategy_evaluator,
    load_targets_from_yaml,
    run_blockcheck2_for_domain,
    run_strategy_pipeline,
    select_best_strategy,
)
from netdoctor.storage import Storage, normalize_domain_etld1, resolve_probe_host
from netdoctor.supervisor import (
    ProcessSupervisor,
    RestartStormError,
    _is_admin,
    enable_windows_smhnr_guard,
    fetch_all_bins,
    fetch_xray_binary,
    get_outdated_pinned_artifacts,
    inspect_supervisor_state,
    is_local_port_busy,
    pick_free_local_port,
    read_supervisor_meta,
    restore_windows_smhnr_guard,
    stop_persisted_supervisor,
    validate_singbox_config,
    validate_xray_config,
    verify_binaries,
)
from netdoctor.updater import (
    _build_python_env,
    apply_app_update,
    check_for_updates,
    detect_install_mode,
    ensure_python_deps,
    find_missing_python_deps,
    resolve_repo_root,
)
from netdoctor.tray import (
    _decode_process_output,
    get_autostart_status as tray_get_autostart_status,
    set_autostart_enabled as tray_set_autostart_enabled,
)
from netdoctor.vpn import (
    derive_subscription_id,
    derive_subscription_name,
    fetch_subscription,
    has_usable_vpn_nodes,
    infer_node_region,
    is_ai_ru_tainted,
    is_auto_select_node,
    is_egress_ru_tainted,
    is_placeholder_node,
    refresh_all_subscriptions,
)

T = TypeVar("T")

MAX_PREVIEW_BYTES = 128 * 1024
DEFAULT_NETWORK_KEY = "AS12389:home:default"
LOG_FILENAMES: tuple[str, ...] = ("winws2-tcp.log", "winws2-udp.log", "winws2.log", "sing-box.log", "tg-ws-proxy.log")
DPI_CALIBRATION_TARGETS: tuple[tuple[str, str, str], ...] = tuple(
    (str(c["id"]), str(c["label"]), str(c["host"]))
    for c in get_dpi_calibration_clusters()
)
DPI_ONLY_NEEDS_VPN_REASON: str = (
    "DPI и SmartDNS не открыли сайт. Скорее всего, он заблокирован по IP или региону, поэтому нужен VPN."
)


def _is_winws_running(procs: dict[str, dict[str, Any]] | None) -> bool:
    """Return True if split winws2-tcp/winws2-udp or legacy winws2 process is running."""
    if not isinstance(procs, dict):
        return False
    return bool(
        (procs.get("winws2-tcp") or {}).get("running")
        or (procs.get("winws2-udp") or {}).get("running")
        or (procs.get("winws2") or {}).get("running")
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _safe_json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default() if callable(default) else default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default() if callable(default) else default


def _run_coro_sync(coro: Coroutine[Any, Any, T]) -> T:
    """Execute a coroutine synchronously, falling back to a worker thread if a loop is active."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _read_truncated_text(path: Path, max_bytes: int = MAX_PREVIEW_BYTES) -> str:
    if not path.is_file():
        return ""
    size = path.stat().st_size
    with path.open("rb") as f:
        raw = f.read(max_bytes)
    text = raw.decode("utf-8", errors="replace")
    if size > max_bytes:
        text += f"\n\n... [truncated: showing first {max_bytes // 1024} KB of {size // 1024} KB] ..."
    return text


def _read_tail_lines(path: Path, max_lines: int = 80) -> str:
    if max_lines <= 0 or not path.is_file():
        return ""
    chunk_size = 65536
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        if pos == 0:
            return ""
        chunks: list[bytes] = []
        newline_count = 0
        while pos > 0 and newline_count <= max_lines:
            read_len = min(chunk_size, pos)
            pos -= read_len
            f.seek(pos)
            block = f.read(read_len)
            chunks.append(block)
            newline_count += block.count(b"\n")
        data = b"".join(reversed(chunks))
    lines = data.decode("utf-8", errors="replace").splitlines()
    return "\n".join(lines[-max_lines:])


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _format_process_launch_error(exc: OSError, bin_path: Path) -> str:
    """Translate cryptic Windows launch OSError codes (AV block, AppLocker, UAC) into clear diagnostics."""
    winerr = getattr(exc, "winerror", None)
    if winerr == 225:
        return (
            f"Запуск заблокирован антивирусом/Windows Defender (WinError 225). "
            f"Добавьте папку {bin_path} в исключения Defender."
        )
    if winerr == 1260:
        return f"Запуск заблокирован политикой безопасности Windows (AppLocker/WDAC, WinError 1260): {exc}"
    if winerr == 5:
        return f"Отказано в доступе при запуске процесса (WinError 5 — возможна блокировка антивирусом): {exc}"
    if winerr == 740:
        return "Требуются права администратора (UAC / WinError 740) для запуска драйвера WinDivert и TUN."
    return str(exc)


def _build_gui_cli_args(
    *,
    db_path: str | Path = "netdoctor.db",
    configs_dir: str | Path = "configs",
    lists_dir: str | Path = "lists",
    logs_dir: str | Path = "logs",
    bin_dir: str | Path | None = None,
    working_dir: Path | None = None,
    replace_pid: int | None = None,
    auto_start: bool = False,
    autostart: bool = False,
    minimized: bool = False,
    no_elevate: bool = False,
    legacy: bool = False,
) -> list[str]:
    """Build resolved CLI flags passed to the GUI entry point."""
    base = Path(working_dir).resolve() if working_dir is not None else Path.cwd().resolve()

    def _res(val: str | Path) -> str:
        p = Path(val).expanduser()
        return str(p.resolve() if p.is_absolute() else (base / p).resolve())

    args = [
        "--db",
        _res(db_path),
        "--configs-dir",
        _res(configs_dir),
        "--lists-dir",
        _res(lists_dir),
        "--logs-dir",
        _res(logs_dir),
    ]
    if bin_dir is not None:
        args.extend(["--bin-dir", _res(bin_dir)])
    if replace_pid is not None and replace_pid > 0:
        args.extend(["--replace-pid", str(int(replace_pid))])
    if auto_start:
        args.append("--auto-start")
    if autostart:
        args.append("--autostart")
    if minimized:
        args.append("--minimized")
    if no_elevate:
        args.append("--no-elevate")
    return args


def resolve_gui_launcher(python_exe: Path | None = None) -> tuple[str, list[str]]:
    """Resolve the preferred non-console Windows UI v2 executable and module prefix."""
    py_exe = (python_exe or Path(sys.executable)).resolve()
    pyw = py_exe.with_name("pythonw.exe")
    if pyw.is_file():
        return (str(pyw), ["-m", "netdoctor.ui_v2.launcher"])
    gui_exe = py_exe.with_name("netdoctor-gui.exe")
    if gui_exe.is_file():
        return (str(gui_exe), [])
    return (str(py_exe), ["-m", "netdoctor.ui_v2.launcher"])


def build_elevate_command(
    db_path: str | Path = "netdoctor.db",
    configs_dir: str | Path = "configs",
    lists_dir: str | Path = "lists",
    logs_dir: str | Path = "logs",
    working_dir: str | Path | None = None,
    bin_dir: str | Path | None = None,
    replace_pid: int | None = None,
    auto_start: bool = False,
) -> list[str]:
    """Build a PowerShell `Start-Process ... -Verb RunAs` command to relaunch the GUI elevated."""
    cwd = Path(working_dir).resolve() if working_dir is not None else Path.cwd().resolve()
    gui_args = [
        "-m",
        "netdoctor.cli",
        "gui",
        "--db",
        str(Path(db_path).resolve()),
        "--configs-dir",
        str(Path(configs_dir).resolve()),
        "--lists-dir",
        str(Path(lists_dir).resolve()),
        "--logs-dir",
        str(Path(logs_dir).resolve()),
    ]
    if bin_dir is not None:
        gui_args.extend(["--bin-dir", str(Path(bin_dir).resolve())])
    if replace_pid is not None and replace_pid > 0:
        gui_args.extend(["--replace-pid", str(int(replace_pid))])
    if auto_start:
        gui_args.append("--auto-start")

    py_exe = Path(sys.executable)
    pyw = py_exe.with_name("pythonw.exe")
    launcher = str(pyw if pyw.is_file() else py_exe)

    quoted_args = ", ".join(_ps_quote('"' + a.replace('"', '\\"') + '"') for a in gui_args)
    ps_script = (
        f"Start-Process -FilePath {_ps_quote(launcher)} "
        f"-ArgumentList @({quoted_args}) "
        f"-WorkingDirectory {_ps_quote(str(cwd))} "
        "-Verb RunAs"
    )
    return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", ps_script]


def elevate_gui(
    db_path: str | Path = "netdoctor.db",
    configs_dir: str | Path = "configs",
    lists_dir: str | Path = "lists",
    logs_dir: str | Path = "logs",
    working_dir: str | Path | None = None,
    bin_dir: str | Path | None = None,
    replace_pid: int | None = None,
    auto_start: bool = False,
    autostart: bool = False,
    minimized: bool = False,
    legacy: bool = False,
) -> dict[str, Any]:
    """Launch an elevated GUI instance natively via Win32 ShellExecuteW('runas') without a console."""
    cwd = Path(working_dir).resolve() if working_dir is not None else resolve_workspace_root(db_path)
    src_root = cwd if (cwd / "src" / "netdoctor").is_dir() else resolve_repo_root()
    elev_env = _build_python_env(src_root, prepend_src=True)
    if sys.platform == "win32":
        launcher, prefix_args = resolve_gui_launcher()
        all_args = [
            *prefix_args,
            *_build_gui_cli_args(
                db_path=db_path,
                configs_dir=configs_dir,
                lists_dir=lists_dir,
                logs_dir=logs_dir,
                bin_dir=bin_dir,
                working_dir=cwd,
                replace_pid=replace_pid,
                auto_start=auto_start,
                autostart=autostart,
                minimized=minimized,
                legacy=legacy,
            ),
        ]
        params = subprocess.list2cmdline(all_args)
        prev_pythonpath = os.environ.get("PYTHONPATH")
        try:
            if (src_root / "src").is_dir():
                os.environ["PYTHONPATH"] = elev_env["PYTHONPATH"]
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            shell32.ShellExecuteW.argtypes = [
                wintypes.HWND,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                ctypes.c_int,
            ]
            shell32.ShellExecuteW.restype = ctypes.c_void_p
            show_cmd = 0 if (minimized or Path(launcher).name.lower() == "python.exe") else 1
            rc_ptr = shell32.ShellExecuteW(
                None,
                "runas",
                launcher,
                params,
                str(cwd),
                show_cmd,
            )
            raw_rc = getattr(rc_ptr, "value", rc_ptr)
            rc = int(raw_rc or 0)
            if rc > 32:
                return {
                    "ok": True,
                    "launched": True,
                    "pid": None,
                    "launcher": launcher,
                    "command": [launcher, *all_args],
                }
            err = ctypes.get_last_error()
            cancelled = rc == 5 or err == 1223
            return {
                "ok": False,
                "launched": False,
                "cancelled": cancelled,
                "error": (
                    "Запрос прав администратора отменён пользователем (UAC)"
                    if cancelled
                    else f"ShellExecuteW failed (code={rc}, winerr={err})"
                ),
                "command": [launcher, *all_args],
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "launched": False,
                "cancelled": False,
                "error": str(exc),
                "command": [launcher, *all_args],
            }
        finally:
            if prev_pythonpath is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = prev_pythonpath

    cmd = build_elevate_command(
        db_path=db_path,
        configs_dir=configs_dir,
        lists_dir=lists_dir,
        logs_dir=logs_dir,
        working_dir=cwd,
        bin_dir=bin_dir,
        replace_pid=replace_pid,
        auto_start=auto_start,
    )
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=elev_env,
            **hidden_subprocess_kwargs(),
        )
        return {"ok": True, "launched": True, "pid": proc.pid, "command": cmd}
    except OSError as exc:
        return {"ok": False, "launched": False, "error": str(exc), "command": cmd}


def launch_gui_detached(
    db_path: str | Path = "netdoctor.db",
    configs_dir: str | Path = "configs",
    lists_dir: str | Path = "lists",
    logs_dir: str | Path = "logs",
    working_dir: str | Path | None = None,
    bin_dir: str | Path | None = None,
    replace_pid: int | None = None,
    auto_start: bool = False,
    minimized: bool = False,
    no_elevate: bool = False,
    legacy: bool = False,
) -> dict[str, Any]:
    """Spawn the non-console GUI process detached from the caller's console."""
    cwd = Path(working_dir).resolve() if working_dir is not None else resolve_workspace_root(db_path)
    src_root = cwd if (cwd / "src" / "netdoctor").is_dir() else resolve_repo_root()
    env = _build_python_env(src_root, prepend_src=True)
    launcher, prefix_args = resolve_gui_launcher()
    cmd = [
        launcher,
        *prefix_args,
        *_build_gui_cli_args(
            db_path=db_path,
            configs_dir=configs_dir,
            lists_dir=lists_dir,
            logs_dir=logs_dir,
            bin_dir=bin_dir,
            working_dir=cwd,
            replace_pid=replace_pid,
            auto_start=auto_start,
            minimized=minimized,
            no_elevate=no_elevate,
            legacy=legacy,
        ),
    ]
    try:
        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        if not minimized and Path(launcher).name.lower() in ("pythonw.exe", "netdoctor-gui.exe"):
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs.update(hidden_subprocess_kwargs(new_process_group=True))
        proc = subprocess.Popen(cmd, **popen_kwargs)
        return {"ok": True, "launched": True, "pid": proc.pid, "command": cmd}
    except OSError as exc:
        return {"ok": False, "launched": False, "error": str(exc), "command": cmd}


_WEB_KEEPALIVE_PORTS: frozenset[int] = frozenset({53, 80, 443, 8080, 8443})
_ACTIVE_FLOW_IDLE_SEC: float = 15.0
_ACTIVE_SESSION_GRACE_SEC: float = 60.0
_LOCAL_UDP_NOISE_PORTS: frozenset[int] = frozenset({137, 138, 1900, 5353, 5355})
_INFRA_VPN_PROC_EXCLUSIONS: frozenset[str] = frozenset(
    {p.lower() for p in DEFAULT_BYPASS_PROCESSES} | {"sing-box", "sing-box.exe", "python.exe", "pythonw.exe"}
)


def _probe_socks5_udp_sync(proxy_host: str = "127.0.0.1", proxy_port: int = 2081, timeout: float = 1.5) -> bool:
    """Verify real UDP forwarding via sing-box mixed/SOCKS5 UDP ASSOCIATE + DNS query to 1.1.1.1:53."""
    import struct

    tcp_sock: socket.socket | None = None
    udp_sock: socket.socket | None = None
    try:
        tcp_sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        tcp_sock.settimeout(timeout)
        tcp_sock.sendall(b"\x05\x01\x00")
        greeting = tcp_sock.recv(2)
        if len(greeting) < 2 or greeting[0] != 5 or greeting[1] != 0:
            return False
        tcp_sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = tcp_sock.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            return False
        atyp = hdr[3]
        if atyp == 1:
            relay_ip = socket.inet_ntoa(tcp_sock.recv(4))
        elif atyp == 4:
            relay_ip = socket.inet_ntop(socket.AF_INET6, tcp_sock.recv(16))
        elif atyp == 3:
            alen = tcp_sock.recv(1)[0]
            relay_ip = tcp_sock.recv(alen).decode("ascii", errors="ignore")
        else:
            return False
        relay_port = struct.unpack("!H", tcp_sock.recv(2))[0]
        if relay_ip in ("0.0.0.0", "::", "") or relay_port <= 0:
            relay_ip = proxy_host

        dns_q = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x03one\x03one\x03one\x03one\x00\x00\x01\x00\x01"
        )
        socks_udp_hdr = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53)
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)
        udp_sock.sendto(socks_udp_hdr + dns_q, (relay_ip, relay_port))
        resp, _ = udp_sock.recvfrom(512)
        return len(resp) > len(socks_udp_hdr) + 12 and resp[len(socks_udp_hdr) : len(socks_udp_hdr) + 2] == b"\x12\x34"
    except OSError:
        return False
    finally:
        for s in (udp_sock, tcp_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def _is_tcp_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _sanitize_vpn_processes(procs: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for p in procs:
        name = Path(str(p or "").strip().replace("\\", "/")).name.strip()
        low = name.lower()
        if name and low not in _INFRA_VPN_PROC_EXCLUSIONS and low not in seen:
            seen.add(low)
            cleaned.append(name)
    return cleaned


def merge_domain_and_live_rows(
    domain_rows: list[dict[str, Any]],
    active_connections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Unify SQLite decision rows (`direct`/`smartdns:*`/`dpi`/`vpn`) with live connections by normalized key."""
    merged: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    by_dom: dict[str, dict[str, Any]] = {}

    for row in domain_rows:
        item = dict(row)
        item.setdefault("active_sockets", 0)
        item.setdefault("processes", [])
        item.setdefault("source", "decision")
        dom_k = str(item.get("domain") or "").strip().lower().rstrip(".")
        proto_k = str(item.get("protocol") or "tls").strip().lower() or "tls"
        if not dom_k or (dom_k, proto_k) in by_key:
            continue
        by_key[(dom_k, proto_k)] = item
        by_dom.setdefault(dom_k, item)
        merged.append(item)

    now_iso = _now_iso()
    for conn in active_connections:
        raw_dom = str(conn.get("domain") or "").strip().lower().rstrip(".")
        matched_dom = str(conn.get("matched_domain") or "").strip().lower().rstrip(".")
        if raw_dom in ("", "—") and matched_dom in ("", "—"):
            continue
        proto = str(conn.get("protocol") or "tls").strip().lower() or "tls"
        norm_proto = "quic" if proto == "quic" else ("tls" if proto in ("tls", "http", "tcp") else proto)
        proc = str(conn.get("process") or "").strip()

        target_row = (
            (by_key.get((raw_dom, norm_proto)) if raw_dom and raw_dom != "—" else None)
            or (by_key.get((raw_dom, "tls")) if raw_dom and raw_dom != "—" else None)
            or (by_key.get((matched_dom, norm_proto)) if matched_dom and matched_dom != "—" else None)
            or (by_key.get((matched_dom, "tls")) if matched_dom and matched_dom != "—" else None)
            or (by_dom.get(raw_dom) if raw_dom and raw_dom != "—" else None)
            or (by_dom.get(matched_dom) if matched_dom and matched_dom != "—" else None)
        )
        if target_row is not None:
            target_row["active_sockets"] = int(target_row.get("active_sockets") or 0) + 1
            if proc and proc not in target_row["processes"]:
                target_row["processes"].append(proc)
            if conn.get("health") == "needs_fix":
                target_row["live_health"] = "needs_fix"
            continue

        dom_k = raw_dom if (raw_dom and raw_dom != "—") else matched_dom
        if not dom_k or is_ip_address(dom_k):
            continue

        live_row = {
            "network_key": str(conn.get("network_key") or ""), "domain": dom_k, "probe_host": "",
            "protocol": norm_proto, "layer": str(conn.get("layer") or "direct"),
            "strategy_id": conn.get("strategy_id"), "fallback_strategies": [],
            "ttfb_ms": None, "throughput_kbps": None,
            "consecutive_fails": 1 if conn.get("health") == "needs_fix" else 0,
            "status": "degraded" if conn.get("health") == "needs_fix" else "active",
            "updated_at": now_iso, "ttl_sec": 0, "pinned": False,
            "verdicts": [], "confidence": 0.0, "probes": {}, "strategy_args": [],
            "strategy_description": "Активное подключение (без сохранённого правила)" if not conn.get("has_decision") else "",
            "tier": None, "test_total": 0, "test_passed": 0, "success_rate": None,
            "last_test_ok": None, "last_test_latency_ms": None, "last_test_stage": "",
            "last_test_error": "", "last_tested_at": "", "recent_tests": [],
            "active_sockets": 1, "processes": [proc] if proc else [],
            "live_health": str(conn.get("health") or "direct"), "source": "live",
        }
        by_key[(dom_k, norm_proto)] = live_row
        by_dom.setdefault(dom_k, live_row)
        merged.append(live_row)

    return merged


def _extract_subscription_hosts(storage: Storage) -> list[str]:
    """Return sorted unique non-IP hostnames from active subscription URLs (for dns-local bypass)."""
    hosts: set[str] = set()
    try:
        subs = storage.get_subscriptions()
    except Exception:  # noqa: BLE001
        return []
    for sub in subs:
        url = str(sub.get("url_or_uri") or "").strip()
        if not url:
            continue
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            continue
        host = parsed.hostname.strip().lower().rstrip(".")
        if not host:
            continue
        if is_ip_address(host):
            continue
        hosts.add(host)
    return sorted(hosts)


def _recover_xray_bridge_ports_from_disk(configs_dir: Path) -> dict[str, int]:
    """Recover live `{node_tag: local_socks_port}` map from sing-box.json intersected with xray.json (or xray.json inbounds fallback)."""
    sb_path = configs_dir / "sing-box.json"
    xr_path = configs_dir / "xray.json"
    xray_inbounds_map: dict[str, int] = {}
    xray_ports: set[int] | None = None
    if xr_path.is_file():
        try:
            xr = json.loads(xr_path.read_text(encoding="utf-8-sig"))
            parsed_ports: set[int] = set()
            for ib in (xr.get("inbounds") or []):
                if (
                    isinstance(ib, dict)
                    and str(ib.get("protocol") or "").lower() == "socks"
                    and isinstance(ib.get("port"), int)
                ):
                    port = int(ib["port"])
                    parsed_ports.add(port)
                    ib_tag = str(ib.get("tag") or f"in-{port}").strip() or f"in-{port}"
                    xray_inbounds_map[ib_tag] = port
            xray_ports = parsed_ports
        except (OSError, ValueError, TypeError):
            xray_ports = None
            xray_inbounds_map = {}
    recovered: dict[str, int] = {}
    if sb_path.is_file():
        try:
            sb = json.loads(sb_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            sb = {}
        for ob in sb.get("outbounds") or []:
            if not isinstance(ob, dict):
                continue
            if str(ob.get("type") or "").lower() != "socks":
                continue
            if str(ob.get("server") or "").strip() != "127.0.0.1":
                continue
            port = ob.get("server_port")
            tag = str(ob.get("tag") or "").strip()
            if not tag or not isinstance(port, int):
                continue
            if xray_ports is not None and port not in xray_ports:
                continue
            recovered[tag] = port
    if recovered:
        return recovered
    return dict(xray_inbounds_map)


class NetdoctorEngine:
    """Thread-safe core engine bridging netdoctor diagnostics, storage, configs, VPNs, and supervised processes."""

    def __init__(
        self,
        db_path: str | Path = "netdoctor.db",
        configs_dir: str | Path = "configs",
        lists_dir: str | Path = "lists",
        logs_dir: str | Path = "logs",
        bin_dir: str | Path = "bin",
        hosts_path: str | Path | None = None,
        clash_api_addr: str = "127.0.0.1:19090",
        presets_dir: str | Path | None = None,
        zdy_presets_dir: str | Path | None = None,
        bundles_path: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.configs_dir = Path(configs_dir)
        self.lists_dir = Path(lists_dir)
        self.logs_dir = Path(logs_dir)
        self.bin_dir = Path(bin_dir)
        self.hosts_path = Path(hosts_path) if hosts_path is not None else None
        self.presets_dir = Path(presets_dir) if presets_dir is not None else DEFAULT_ZAPRET2_PRESETS_DIR
        self.zdy_presets_dir = Path(zdy_presets_dir) if zdy_presets_dir is not None else Path("presets") / "zapret-discord-youtube"
        self.bundles_path = Path(bundles_path) if bundles_path is not None else (self.configs_dir / "bundles.yaml")
        setup_netdoctor_logging(self.logs_dir)
        self._supervisor: ProcessSupervisor | None = None
        self._lock = threading.RLock()
        self._storage_lock = threading.RLock()
        self._storage_cache: Storage | None = None
        self._storage_cache_path: Path | None = None
        self._deps_lock = threading.Lock()
        self._first_run_dns_started = False
        self.app_graph = AppGraphIndexer()
        self._app_groups_cache: list[dict[str, Any]] | None = None
        self._app_groups_cache_ts: float = 0.0
        from netdoctor.core.geo_region import GeoRegionManager

        self.geo_region = GeoRegionManager(
            rules_dir=(self.configs_dir / "rules").resolve(),
            on_srs_updated=lambda _cc, _p: (None if self._shutting_down else self.trigger_apply_configs()),
            on_country_detected=lambda _nk, _cc: (None if self._shutting_down else self.trigger_apply_configs()),
        )
        from netdoctor.core.demotion import AdaptiveDemotionManager

        self.demotion = AdaptiveDemotionManager(db_path=self.db_path)
        self._demotion_stop_event = threading.Event()
        self._demotion_thread: threading.Thread | None = None
        self._auto_heal_stop_event = threading.Event()
        self._auto_heal_thread: threading.Thread | None = None
        self._health_watchdog_stop_event = threading.Event()
        self._health_watchdog_thread: threading.Thread | None = None
        self._health_watchdog_interval_sec = 13.0
        self._auto_heal_poll_interval_sec: float = 2.0
        self._dpi_calib_in_progress: bool = False
        self._toast_callback: Callable[[str, str], None] | None = None
        self.orchestrator = MasterRoutingOrchestrator()
        self.orchestrator.monitor.app_graph = self.app_graph

        persisted_procs = inspect_supervisor_state(logs_dir=self.logs_dir)
        persisted_meta = read_supervisor_meta(logs_dir=self.logs_dir) if (persisted_procs.get("sing-box") or {}).get("running") else {}

        saved_clash_addr = str(persisted_meta.get("clash_api_addr") or "").strip()
        effective_clash_addr = saved_clash_addr if (saved_clash_addr and clash_api_addr == "127.0.0.1:19090") else clash_api_addr
        saved_clash_secret = str(persisted_meta.get("clash_api_secret") or "").strip()
        self.clash_api = ClashApiClient(
            controller_addr=effective_clash_addr,
            secret=saved_clash_secret or secrets.token_urlsafe(24),
        )

        self._mixed_port: int = int(persisted_meta.get("mixed_port") or 2080)
        self._vpn_probe_port: int = int(persisted_meta.get("vpn_probe_port") or 2081)
        self._byedpi_port: int = 10809  # deprecated no-op (byedpi removed)
        self._xray_base_port: int = 18100
        raw_xray_map = persisted_meta.get("xray_bridge_ports")
        self._running_xray_bridge_ports: dict[str, int] = (
            {str(k): int(v) for k, v in raw_xray_map.items() if str(k) and isinstance(v, int)}
            if isinstance(raw_xray_map, dict)
            else {}
        )
        if not self._running_xray_bridge_ports and (
            (persisted_procs.get("xray") or {}).get("running")
            or (persisted_procs.get("sing-box") or {}).get("running")
        ):
            self._running_xray_bridge_ports = _recover_xray_bridge_ports_from_disk(self.configs_dir)
        self._xray_bridge_ports: dict[str, int] = dict(self._running_xray_bridge_ports)
        self._tg_port_warning: str = ""
        self._shutting_down: bool = False
        self._tun_interface_name: str = "tako-tun"
        self._last_rulesets_payload_hash: str = ""
        self._last_ruleset_file_hashes: dict[str, str] = {}
        self._dpi_palette_index: dict[str, int] = {}
        self._dpi_routes_cache: dict[str, int] = {}
        self._last_pass_domains_sig: tuple[str, ...] = ()
        self._last_game_udp_dpi: bool = False
        self._cached_dns_health: dict[str, Any] = {}
        self._cached_dns_pings: dict[str, dict[str, Any]] = {}
        self._smartdns_healthy: bool | None = None
        self._active_smartdns_id: str | None = None
        self._last_smartdns_check_ts: float = 0.0
        self._cached_vpn_health: dict[str, Any] = {}
        self._cached_vpn_nodes: dict[str, dict[str, Any]] = {}
        # Watchdog & safe hot-reload tracking (prevents winws2 WinDivert reload storms & silent crashes)
        self._last_winws2_hash: str = ""
        self._last_winws2_svc_hashes: dict[str, str] = {}
        self._last_winws2_reload_ts: float = 0.0
        self._last_singbox_hash: str = ""
        self._last_singbox_reload_ts: float = 0.0
        self._last_xray_hash: str = ""
        self._hydrate_adopted_hashes(persisted_procs)
        self._pending_winws2_reload: bool = False
        self._pending_singbox_reload: bool = False
        self._pending_reasons: dict[str, list[str]] = {"winws2": [], "singbox": []}
        self._clash_conn_traffic: dict[str, tuple[int, float]] = {}
        self._last_stateful_session_ts: float = 0.0
        self._desired_running: bool = False
        self._starting: bool = False
        self._stopping: bool = False
        self._mode_switching: bool = False
        self._last_stack_transition_ts: float = 0.0
        self._conflict_grace_sec: float = 4.0
        self._stop_epoch: int = 0
        self._watchdog_restarts: int = 0
        self._watchdog_timestamps: deque[float] = deque(maxlen=20)
        self._watchdog_next_retry_ts: float = 0.0
        self._last_crash_at: str = ""
        self._last_crash_reason: str = ""
        self._last_preset_error: str = ""
        self._last_gateway_ip: str = ""
        self._gw_change_pending: str = ""
        self._service_retry_ts: dict[str, float] = {}
        self._service_fail_counts: dict[str, int] = {}
        self._strategies_seeded_sig: tuple[Any, ...] | None = None
        self._last_singbox_check: tuple[str, int] | None = None
        self._last_xray_check: tuple[str, int] | None = None
        self._last_xray_config_hash: str = ""
        self._sub_refresh_in_progress: bool = False
        self._smartdns_check_in_progress: bool = False
        self._sub_event_cooldowns: dict[str, float] = {}
        self._last_sub_auto_check_ts: float = 0.0
        self._singbox_x509_log_offset: int = 0
        self._singbox_bridge_log_offset: int = 0
        self._last_vpn_reconcile_ts: float = 0.0
        self._last_reactive_vpn_trigger_ts: float = 0.0
        self._reactive_vpn_errors: deque[tuple[float, str]] = deque()
        self._last_vpn_alive_probe_ts: float = 0.0
        self._last_vpn_failover_switch_ts: float = 0.0
        self._vpn_reconciling: bool = False
        self._vpn_reconcile_lock = threading.Lock()
        self._enforce_winws2_storm_guard: bool = False
        self._vpn_degraded_no_alive: bool = False
        self._clock_drift_sec: float | None = None
        self._clock_drift_checked_at: float = 0.0
        self._clock_drift_in_progress: bool = False

    @property
    def pending_core_reload(self) -> bool:
        return bool(self._pending_singbox_reload)

    @pending_core_reload.setter
    def pending_core_reload(self, value: bool) -> None:
        self._pending_singbox_reload = bool(value)

    @staticmethod
    def _winws2_args_hash(winws_args: list[str]) -> str:
        hasher = hashlib.sha256("\n".join(winws_args).encode("utf-8", errors="ignore"))
        list_prefixes = ("--hostlist=", "--hostlist-exclude=", "--ipset=", "--ipset-exclude=", "--wf-raw-part=@")
        for arg in winws_args:
            for prefix in list_prefixes:
                if arg.startswith(prefix):
                    fpath = Path(arg[len(prefix) :].strip().strip('"'))
                    try:
                        if fpath.is_file():
                            hasher.update(b"\0")
                            hasher.update(arg.encode("utf-8", errors="ignore"))
                            hasher.update(b"\0")
                            hasher.update(fpath.read_bytes())
                    except OSError:
                        pass
                    break
        return hasher.hexdigest()

    def _is_winws2_debug_log_enabled(self) -> bool:
        try:
            st = self._get_storage()
            return st.get_setting("winws2_debug_log", "0") == "1"
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _winws2_split_hash(applied: dict[str, Any]) -> str:
        dbg_marker = ["--DEBUG-LOG=1"] if applied.get("winws2_debug_log") else []
        tcp_args = applied.get("winws2_tcp_args")
        udp_args = applied.get("winws2_udp_args")
        if tcp_args is not None or udp_args is not None:
            combined = [*(tcp_args or []), "--SPLIT-UDP--", *(udp_args or []), *dbg_marker]
            return NetdoctorEngine._winws2_args_hash(combined)
        return NetdoctorEngine._winws2_args_hash([*list(applied.get("winws2_args") or []), *dbg_marker])

    def _record_winws2_hashes(self, applied: dict[str, Any]) -> None:
        dbg = (
            bool(applied.get("winws2_debug_log"))
            if "winws2_debug_log" in applied
            else self._is_winws2_debug_log_enabled()
        )
        dbg_marker = ["--DEBUG-LOG=1"] if dbg else []
        self._last_winws2_hash = self._winws2_split_hash({**applied, "winws2_debug_log": dbg})
        svc_hashes: dict[str, str] = {}
        tcp_args = applied.get("winws2_tcp_args")
        udp_args = applied.get("winws2_udp_args")
        if tcp_args is not None or udp_args is not None:
            if tcp_args:
                svc_hashes["winws2-tcp"] = self._winws2_args_hash([*list(tcp_args), *dbg_marker])
            if udp_args:
                svc_hashes["winws2-udp"] = self._winws2_args_hash([*list(udp_args), *dbg_marker])
        elif applied.get("winws2_args"):
            svc_hashes["winws2"] = self._winws2_args_hash([*list(applied["winws2_args"]), *dbg_marker])
        self._last_winws2_svc_hashes = svc_hashes

    def _hydrate_adopted_hashes(self, persisted_procs: dict[str, Any]) -> None:
        """Populate last config hashes from disk when adopting already-running services."""
        try:
            if (persisted_procs.get("sing-box") or {}).get("running"):
                sb_f = self.configs_dir / "sing-box.json"
                if sb_f.is_file():
                    self._last_singbox_hash = hashlib.sha256(sb_f.read_bytes()).hexdigest()
                xr_f = self.configs_dir / "xray.json"
                if xr_f.is_file():
                    self._last_xray_hash = hashlib.sha256(xr_f.read_bytes()).hexdigest()

            def _read_args(p: Path) -> list[str]:
                return [ln for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]

            tcp_f = self.configs_dir / "winws2_tcp_preset.txt"
            udp_f = self.configs_dir / "winws2_udp_preset.txt"
            leg_f = self.configs_dir / "winws2_preset.txt"
            applied_snap: dict[str, Any] = {}
            if (persisted_procs.get("winws2-tcp") or {}).get("running") and tcp_f.is_file():
                applied_snap["winws2_tcp_args"] = _read_args(tcp_f)
            if (persisted_procs.get("winws2-udp") or {}).get("running") and udp_f.is_file():
                applied_snap["winws2_udp_args"] = _read_args(udp_f)
            if (persisted_procs.get("winws2") or {}).get("running") and leg_f.is_file() and not applied_snap:
                applied_snap["winws2_args"] = _read_args(leg_f)
            if applied_snap:
                adopted_cmds: list[Any] = []
                for svc_name in ("winws2-tcp", "winws2-udp", "winws2"):
                    proc_info = persisted_procs.get(svc_name) or {}
                    if proc_info.get("running") and isinstance(proc_info.get("cmd"), list):
                        adopted_cmds.extend(proc_info["cmd"])
                if adopted_cmds:
                    applied_snap["winws2_debug_log"] = any(str(a).strip() == "--debug=1" for a in adopted_cmds)
                else:
                    applied_snap["winws2_debug_log"] = self._is_winws2_debug_log_enabled()
                self._record_winws2_hashes(applied_snap)
        except OSError:
            pass

    def _resolve_active_zapret_preset(
        self,
        storage: Storage,
    ) -> tuple[str, str, dict[str, Any] | None]:
        pid = storage.get_setting("active_zapret_preset_id", "auto").strip()
        if not pid or pid == "auto":
            return "auto", "Авто-оркестратор (подбор по доменам)", None
        all_presets = list_all_zapret_presets(
            storage,
            presets_dir=self.presets_dir,
        )
        match = next((p for p in all_presets if p["id"] == pid), None)
        if match is None:
            return "auto", "Авто-оркестратор (подбор по доменам)", None
        return str(match["id"]), str(match["name"]), match

    def _seed_default_strategies(self, storage: Storage) -> None:
        db_key = str(self.db_path)
        db_sig: tuple[Any, ...] | None = None
        if db_key != ":memory:":
            try:
                st = self.db_path.stat()
                db_sig = (str(self.db_path.resolve()), int(st.st_dev), int(st.st_ino), int(st.st_ctime_ns))
            except OSError:
                db_sig = None
        with self._lock:
            if db_sig is not None and self._strategies_seeded_sig == db_sig:
                return
        existing_args = storage.get_strategy_args_map()
        to_upsert = [
            s for s in DEFAULT_STRATEGIES if existing_args.get(s.id) != json.dumps(s.args_template)
        ]
        if to_upsert:
            storage.upsert_strategies(to_upsert, source="builtin")
        if len(DEFAULT_STRATEGIES) > 1 and hasattr(storage, "prune_strategies_not_in"):
            valid_ids = {s.id for s in DEFAULT_STRATEGIES}
            if set(existing_args.keys()) - valid_ids:
                storage.prune_strategies_not_in(valid_ids)
        if db_sig is not None:
            with self._lock:
                self._strategies_seeded_sig = db_sig

    def _resolve_network_info(
        self,
        storage: Storage,
        net_key: str | None = None,
    ) -> tuple[str, int, str, str]:
        if net_key is not None:
            row = storage.get_network_row(net_key)
            if row:
                return str(row["network_key"]), int(row["asn"]), str(row["kind"]), str(row["isp"] or "")
            return net_key, 0, "home", ""

        row = storage.get_network_row()
        if row:
            return str(row["network_key"]), int(row["asn"]), str(row["kind"]), str(row["isp"] or "")

        dec_net_key = storage.get_latest_decision_network_key()
        if dec_net_key:
            return dec_net_key, 12389, "home", ""

        return DEFAULT_NETWORK_KEY, 12389, "home", ""

    @staticmethod
    def _build_domain_layers_map(rows: list[Any]) -> dict[str, str]:
        layers: dict[str, str] = {}
        for r in rows:
            dom = str(r["domain"] if isinstance(r, dict) else r["domain"]).strip().lower()
            proto = str(r["protocol"] if isinstance(r, dict) else r["protocol"]).strip().lower()
            layer = str(r["layer"] if isinstance(r, dict) else r["layer"]).strip().lower()
            if not dom or not layer:
                continue
            if dom not in layers or proto == "tls":
                layers[dom] = layer
        return layers

    def _get_storage(self) -> Storage:
        """Return a cached, thread-safe Storage instance bound to `self.db_path`.

        Automatically invalidates and reopens if `self.db_path` changed (e.g. in tests)
        or if the cached Storage instance was closed externally.
        """
        cur_path = Path(self.db_path)
        with self._storage_lock:
            cached = self._storage_cache
            if (
                cached is not None
                and self._storage_cache_path == cur_path
                and not getattr(cached, "_closed", False)
            ):
                return cached
            if cached is not None and not getattr(cached, "_closed", False):
                try:
                    cached.close()
                except Exception:  # noqa: BLE001
                    pass
            st = Storage(cur_path)
            self._storage_cache = st
            self._storage_cache_path = cur_path
            return st

    def close_storage(self) -> None:
        """Close the cached Storage connection if open (useful for clean shutdown/tests)."""
        self._stop_demotion_loop()
        self._stop_auto_heal_loop()
        self._stop_health_watchdog_loop()
        with self._storage_lock:
            cached = self._storage_cache
            self._storage_cache = None
            self._storage_cache_path = None
            if cached is not None and not getattr(cached, "_closed", False):
                try:
                    cached.close()
                except Exception:  # noqa: BLE001
                    pass

    def _query_domain_rows(
        self,
        storage: Storage,
        net_key: str,
        *,
        routing_mode: str | None = None,
        bundle_dpi_domains: set[str] | None = None,
        bundle_direct_domains: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        self._seed_default_strategies(storage)
        rows = storage.query_domain_decision_rows(net_key)
        vpn_infra_hosts = collect_vpn_infrastructure_domains(
            storage.get_all_subscription_nodes(),
            storage.get_subscriptions() if hasattr(storage, "get_subscriptions") else (),
        )
        if vpn_infra_hosts:
            vpn_infra_etld1 = {normalize_domain_etld1(h) for h in vpn_infra_hosts}
            rows = [
                r
                for r in rows
                if not is_self_excluded_host(str(r["domain"] or ""), vpn_infra_hosts, set())
                and str(r["domain"] or "").strip().lower().rstrip(".") not in vpn_infra_etld1
            ]

        dns_map = {s["id"]: s for s in self.orchestrator.dns.get_all_dns_servers(storage)}
        domain_layers = self._build_domain_layers_map(rows)
        test_stats = storage.get_domain_test_stats(net_key, window=10, domain_layers=domain_layers)
        is_vpn_first = routing_mode == "vpn_first"
        b_dpi = bundle_dpi_domains or set()
        b_dir = bundle_direct_domains or set()

        result: list[dict[str, Any]] = []
        for r in rows:
            sid = r["strategy_id"]
            desc = str(r["strategy_description"] or "")
            tier = int(r["tier"]) if r["tier"] is not None else None
            if str(r["layer"]) == "dns" and isinstance(sid, str):
                if sid.startswith("smartdns:"):
                    dns_id = sid.split(":", 1)[1]
                    srv = dns_map.get(dns_id)
                    desc = (
                        f"SmartDNS: {srv['name']} ({srv['ip']}) — {srv.get('description', '')}"
                        if srv
                        else f"SmartDNS: {dns_id}"
                    )
                    tier = 1
                elif sid == "smartdns":
                    desc = "SmartDNS пул (подбор провайдера)"
                    tier = 1
                elif sid.startswith("dns:"):
                    dns_id = sid.split(":", 1)[1]
                    srv = dns_map.get(dns_id)
                    desc = (
                        f"Персональный DNS: {srv['name']} ({srv['ip']}) — {srv.get('description', '')}"
                        if srv
                        else f"Персональный DNS: {dns_id}"
                    )
                    tier = 1
            dom_low = str(r["domain"]).lower()
            row_layer = str(r["layer"])
            row_pinned = bool(r["pinned"])
            eff_layer = row_layer
            if (
                is_vpn_first
                and str(r["protocol"]).lower() != "quic"
                and row_layer in ("dpi", "direct")
                and not row_pinned
                and str(r["status"]).lower() != "offloaded"
                and dom_low not in b_dpi
                and dom_low not in b_dir
            ):
                eff_layer = "vpn"
            ts = test_stats.get(dom_low)
            result.append(
                {
                    "network_key": str(r["network_key"]),
                    "domain": str(r["domain"]),
                    "probe_host": str(r["probe_host"] or ""),
                    "protocol": str(r["protocol"]),
                    "layer": row_layer,
                    "effective_layer": eff_layer,
                    "strategy_id": sid,
                    "fallback_strategies": list(_safe_json_loads(r["fallback_json"], list)),
                    "ttfb_ms": r["ttfb_ms"],
                    "throughput_kbps": r["throughput_kbps"],
                    "consecutive_fails": int(r["consecutive_fails"]),
                    "status": str(r["status"]),
                    "updated_at": str(r["updated_at"]),
                    "ttl_sec": int(r["ttl_sec"]),
                    "pinned": row_pinned,
                    "source": (str(r["source"]).strip() or "runtime") if "source" in r.keys() and r["source"] else "runtime",
                    "verdicts": list(_safe_json_loads(r["verdicts_json"], list)),
                    "confidence": float(r["confidence"]) if r["confidence"] is not None else 0.0,
                    "probes": dict(_safe_json_loads(r["probes_json"], dict)),
                    "strategy_args": list(_safe_json_loads(r["args_json"], list)),
                    "strategy_description": desc,
                    "tier": tier,
                    "test_total": int(ts["total_runs"]) if ts else 0,
                    "test_passed": int(ts["passed_runs"]) if ts else 0,
                    "success_rate": ts["success_rate"] if ts else None,
                    "last_test_ok": ts["last_ok"] if ts else None,
                    "last_test_latency_ms": ts["last_latency_ms"] if ts else None,
                    "last_test_layer": ts["last_layer"] if ts else "",
                    "last_test_stage": ts["last_stage"] if ts else "",
                    "last_test_error": ts["last_error"] if ts else "",
                    "last_tested_at": ts["last_tested_at"] if ts else "",
                    "recent_tests": list(ts["recent"]) if ts else [],
                }
            )
        return result

    def _collect_processes_state(self) -> dict[str, dict[str, Any]]:
        processes = inspect_supervisor_state(logs_dir=self.logs_dir)
        if self._supervisor is not None:
            for name, info in self._supervisor.status().items():
                running = bool(info.get("running"))
                processes[name] = {
                    "pid": info.get("pid"),
                    "running": running,
                    "status": "running" if running else "stopped",
                    "exit_code": info.get("exit_code"),
                }
        return processes

    def get_fast_status_snapshot(self) -> dict[str, Any]:
        """Lightweight status snapshot for UI v2 cold-start polling without YAML/psutil/Clash/network I/O."""
        from netdoctor.core.policy_engine import PolicyEngine

        processes = self._collect_processes_state()
        is_running = any(bool(p.get("running")) for p in processes.values())

        storage = self._get_storage()
        try:
            net_key, net_asn, net_kind, net_isp = self._resolve_network_info(storage)
            stack_mode = storage.get_setting("stack_mode", "hybrid").strip() or "hybrid"
            if stack_mode not in ("hybrid", "dpi_only"):
                stack_mode = "hybrid"
            expert_mode = storage.get_setting("expert_mode", "0") == "1"
            game_filter = storage.get_setting("game_filter", "1") == "1"
            def_pol = PolicyEngine(storage).get_default_policy()
            local_cc_setting = self.geo_region.get_local_country_setting(storage)
            direct_cc = self.geo_region.get_effective_country(net_key, storage=storage)
            vpn_nodes = storage.get_all_subscription_nodes()
            vpn_health_map = storage.get_vpn_node_health_map()
            vpn_policy = storage.get_vpn_selection_policy()
            active_dns = self.orchestrator.dns.get_active_dns(storage)
            net_prof = storage.get_network_profile(net_key)
            dpi_calib_strat = storage.get_setting(f"dpi_only_calibrated:{net_key}", "").strip()
            active_dpi_strategy = (
                dpi_calib_strat
                or str((net_prof or {}).get("best_tls_strategy") or "").strip()
            )
            domains_count, apps_count, subs_count = storage.get_status_counts(net_key)
        finally:
            pass

        recent_conns = (
            (self.orchestrator.monitor.get_recent_connections(net_key, max_age_sec=2.0) or [])
            if is_running
            else []
        )

        with self._lock:
            cached_vpn = dict(self._cached_vpn_health) if self._cached_vpn_health else {}
            pending_vpn_node = getattr(self.orchestrator.vpn, "_pending_optimal_node", None)
            pending_count = (
                int(bool(self._pending_winws2_reload))
                + int(bool(self._pending_singbox_reload))
                + int(bool(pending_vpn_node))
            )
            vpn_degraded = bool(self._vpn_degraded_no_alive)
            sub_refreshing = bool(self._sub_refresh_in_progress)

        best_node = cached_vpn.get("best_node") or vpn_policy.get("priority_node")
        best_ping_ms = cached_vpn.get("best_ping_ms")
        alive_count = int(cached_vpn.get("alive_count") or 0)
        ai_node = vpn_policy.get("ai_node")

        enriched_vpn_nodes = self._merge_vpn_ping_cache(
            vpn_nodes,
            health_map=vpn_health_map,
            policy=vpn_policy,
            active_node_tag=best_node,
            active_ai_node_tag=ai_node,
        )

        dns_alert: str | None = None
        sb_log = self.logs_dir / "sing-box.log"
        if sb_log.is_file():
            sb_tail = _read_tail_lines(sb_log, max_lines=60)
            m_doh = re.search(
                r"cannot validate certificate for ([0-9a-fA-F:.]+) because it doesn't contain any IP SANs",
                sb_tail,
                re.IGNORECASE,
            )
            if m_doh:
                bad_ip = m_doh.group(1)
                if str(active_dns.get("ip") or "") == bad_ip or str(active_dns.get("id") or "") == "zapret_dns":
                    dns_alert = (
                        f"DoH-сервер {bad_ip} ({active_dns.get('name', 'DNS')}) отклоняет TLS-сертификат "
                        f"(нет IP SAN) — сайты не резолвятся. Переключитесь на Comss DNS или Cloudflare."
                    )
        if dns_alert is None and str(active_dns.get("id") or "") == "zapret_dns":
            dns_alert = (
                "Выбранный Zapret DNS (188.114.97.1) использует сертификат без IP SAN и ломает DoH в sing-box. "
                "Переключитесь на Comss DNS или Cloudflare."
            )

        vpn_refresh_phase = (
            "checking"
            if sub_refreshing
            else (
                "all_unavailable"
                if vpn_degraded
                else (
                    "active"
                    if (str(best_node or "").strip() and alive_count > 0)
                    else "idle"
                )
            )
        )

        return {
            "network_key": net_key,
            "network_asn": net_asn,
            "network_kind": net_kind,
            "network_isp": net_isp,
            "is_admin": _is_admin(),
            "running": is_running,
            "stack_mode": stack_mode,
            "expert_mode": expert_mode,
            "default_policy": {
                "action": "direct" if def_pol.action == "direct" else "vpn",
                "auto_escalate": bool(def_pol.auto_escalate),
            },
            "local_country_setting": local_cc_setting,
            "direct_country": direct_cc,
            "processes": processes,
            "orchestrators": {
                "vpn": {
                    "best_node": best_node,
                    "best_ping_ms": best_ping_ms,
                    "alive_count": alive_count,
                    "ai_node": ai_node,
                },
                "realtime": {"active_connections": len(recent_conns)},
            },
            "live_connections_count": len(recent_conns),
            "vpn_nodes": enriched_vpn_nodes,
            "vpn_nodes_count": len(enriched_vpn_nodes),
            "domains_count": domains_count,
            "apps_count": apps_count,
            "subscriptions_count": subs_count,
            "dns_alert": dns_alert,
            "pending_changes": {"count": pending_count},
            "vpn_degraded": vpn_degraded,
            "vpn_degraded_reason": (
                "VPN-серверы не отвечают — включён безопасный режим без VPN"
                if vpn_degraded
                else ""
            ),
            "vpn_refresh_phase": vpn_refresh_phase,
            "active_dpi_strategy": active_dpi_strategy,
            "game_filter": game_filter,
            "preflight": self._get_cached_preflight_checks(stack_mode=stack_mode),
        }

    def _invalidate_preflight_cache(self) -> None:
        self._preflight_cache = None

    def _is_external_bypass_check_suppressed(self) -> bool:
        if self._starting or self._stopping or self._mode_switching or self._shutting_down:
            return True
        ts = self._last_stack_transition_ts
        return ts > 0.0 and (time.monotonic() - ts) < self._conflict_grace_sec

    def _is_external_bypass_active(self) -> bool:
        if self._is_external_bypass_check_suppressed():
            return False
        try:
            return bool(
                detect_external_bypass_active(
                    self.logs_dir,
                    bin_dir=self.bin_dir,
                    own_tun_names=(self._tun_interface_name, "tako-tun", "netdoctor-tun"),
                )
            )
        except TypeError:
            # Preserve compatibility with tests that monkeypatch a 1-arg lambda.
            return bool(detect_external_bypass_active(self.logs_dir))

    def _get_cached_preflight_checks(self, *, stack_mode: str, ttl_sec: float = 10.0) -> dict[str, Any]:
        now = time.monotonic()
        cached = getattr(self, "_preflight_cache", None)
        if cached is not None and cached[0] == stack_mode and (now - cached[1]) < ttl_sec:
            return cached[2]
        res = self.run_preflight_checks(stack_mode=stack_mode)
        self._preflight_cache = (stack_mode, now, res)
        return res

    def get_status_snapshot(self) -> dict[str, Any]:
        """Return full system, network, decisions, domain rows, VPN nodes, and process status snapshot."""
        storage = self._get_storage()
        try:
            with self._lock:
                self._seed_default_strategies(storage)
            net_key, net_asn, net_kind, net_isp = self._resolve_network_info(storage)
            decisions = storage.get_decisions(net_key, active_only=True)
            vpn_nodes = storage.get_all_subscription_nodes()
            vpn_health_map = storage.get_vpn_node_health_map()
            vpn_policy = storage.get_vpn_selection_policy()
            stack_mode = storage.get_setting("stack_mode", "hybrid").strip() or "hybrid"
            if stack_mode not in ("hybrid", "dpi_only"):
                stack_mode = "hybrid"
            has_real_vpn_snap = stack_mode != "dpi_only" and has_usable_vpn_nodes(vpn_nodes)
            routing_mode_snap = "vpn_first" if has_real_vpn_snap else "no_vpn"
            compiled_snap_bundles = self._compile_dynamic_routing_rules(storage, net_key, vpn_first=has_real_vpn_snap)
            domain_rows = self._query_domain_rows(
                storage,
                net_key,
                routing_mode=routing_mode_snap,
                bundle_dpi_domains={
                    str(d).strip().lower()
                    for d in (compiled_snap_bundles.get("dpi_auth_domains") or ())
                    if str(d).strip()
                },
                bundle_direct_domains={
                    str(d).strip().lower()
                    for d in (compiled_snap_bundles.get("direct_domains") or ())
                    if str(d).strip()
                },
            )
            vpn_sub_auto_update = storage.get_vpn_sub_auto_update_settings()
            subs_meta = [
                {
                    "id": s["id"],
                    "url_or_uri": s["url_or_uri"],
                    "name": s.get("name") or derive_subscription_name(s.get("url_or_uri") or ""),
                    "updated_at": s["updated_at"],
                    "update_interval_hours": s.get("update_interval_hours"),
                    "last_status": s.get("last_status", ""),
                    "last_attempt_at": s.get("last_attempt_at", ""),
                    "nodes_count": len(s.get("nodes") or []),
                }
                for s in storage.get_subscriptions()
            ]
            active_dns = self.orchestrator.dns.get_active_dns(storage)
            base_dns = self.orchestrator.dns.get_base_dns(storage, net_key=net_key)
            all_dns = self._merge_dns_ping_cache(self.orchestrator.dns.get_all_dns_servers(storage))
            dns_mode = storage.get_setting("dns_selection_mode", "auto").strip().lower() or "auto"
            smartdns_state = self._compute_smartdns_state(storage, decisions, all_dns)
            game_filter = storage.get_setting("game_filter", "1") == "1"
            auto_start_protection = storage.get_setting("auto_start_protection", "0") == "1"
            auto_heal_enabled = storage.get_setting("auto_heal_enabled", "1") != "0"
            byedpi_fallback = storage.get_setting("byedpi_fallback", "0") == "1"
            winws2_debug_log = storage.get_setting("winws2_debug_log", "0") == "1"
            vpn_processes = self.get_vpn_processes(storage, net_key=net_key)
            stack_mode = storage.get_setting("stack_mode", "hybrid").strip() or "hybrid"
            if stack_mode not in ("hybrid", "dpi_only"):
                stack_mode = "hybrid"
            tun_stack = storage.get_setting("tun_stack", "mixed").strip() or "mixed"
            if tun_stack not in ("gvisor", "mixed", "system"):
                tun_stack = "mixed"
            expert_mode = storage.get_setting("expert_mode", "0") == "1"
            ui_theme = self.get_ui_theme(storage)
            telegram_mode = self.get_telegram_mode(storage)
            network_profile = storage.get_network_profile(net_key)
            bundles_status = self.get_bundles_status(storage=storage, net_key=net_key)
            app_groups = self.get_app_groups_snapshot(storage=storage)
            tg_secret = self.get_tg_ws_secret(storage)
            unlocker_guard = build_unlocker_protection_context(storage=storage, hosts_path=self.hosts_path)
            all_zapret_presets = list_all_zapret_presets(
                storage,
                presets_dir=self.presets_dir,
            )
            raw_preset_id = storage.get_setting("active_zapret_preset_id", "auto").strip()
            preset_match = next((p for p in all_zapret_presets if p["id"] == raw_preset_id), None) if raw_preset_id and raw_preset_id != "auto" else None
            active_preset_id, active_preset_name = (
                (str(preset_match["id"]), str(preset_match["name"]))
                if preset_match is not None
                else ("auto", "Авто-оркестратор (подбор по доменам)")
            )
            tls_first_layers: dict[str, str] = {}
            for r in domain_rows:
                d_l = str(r.get("domain") or "").strip().lower()
                l_v = str(r.get("layer") or "").strip().lower()
                if d_l and l_v and (d_l not in tls_first_layers or str(r.get("protocol") or "").lower() == "tls"):
                    tls_first_layers[d_l] = l_v
            test_summary = storage.get_overall_test_summary(net_key, window=10, domain_layers=tls_first_layers)
            desired_setting = storage.get_setting("stack_desired_running", "0") == "1"
        finally:
            pass

        processes = self._collect_processes_state()
        is_running = any(bool(p.get("running")) for p in processes.values())
        recent_conns = (
            (self.orchestrator.monitor.get_recent_connections(net_key, max_age_sec=2.0) or [])
            if is_running
            else []
        )
        if getattr(self.get_orchestrators_summary, "__func__", None) is NetdoctorEngine.get_orchestrators_summary:
            orchestrators = self.get_orchestrators_summary(
                probe_live=False,
                processes=processes,
                connections=recent_conns if is_running else [],
            )
        else:
            orchestrators = self.get_orchestrators_summary(probe_live=False, processes=processes)
        enriched_vpn_nodes = self._merge_vpn_ping_cache(
            vpn_nodes,
            health_map=vpn_health_map,
            policy=vpn_policy,
            active_node_tag=(orchestrators.get("vpn") or {}).get("best_node"),
            active_ai_node_tag=(orchestrators.get("vpn") or {}).get("ai_node"),
        )
        dns_alert: str | None = None
        sb_tail = _read_tail_lines(self.logs_dir / "sing-box.log", max_lines=60)
        m_doh = re.search(
            r"cannot validate certificate for ([0-9a-fA-F:.]+) because it doesn't contain any IP SANs",
            sb_tail,
            re.IGNORECASE,
        )
        if m_doh:
            bad_ip = m_doh.group(1)
            if str(active_dns.get("ip") or "") == bad_ip or str(active_dns.get("id") or "") == "zapret_dns":
                dns_alert = (
                    f"DoH-сервер {bad_ip} ({active_dns.get('name', 'DNS')}) отклоняет TLS-сертификат "
                    f"(нет IP SAN) — сайты не резолвятся. Переключитесь на Comss DNS или Cloudflare."
                )
        elif str(active_dns.get("id") or "") == "zapret_dns":
            dns_alert = (
                "Выбранный Zapret DNS (188.114.97.1) использует сертификат без IP SAN и ломает DoH в sing-box. "
                "Переключитесь на Comss DNS или Cloudflare."
            )

        with self._lock:
            watchdog_state = {
                "desired_running": bool(self._desired_running or desired_setting),
                "restarts_count": int(self._watchdog_restarts),
                "last_crash_at": self._last_crash_at,
                "last_crash_reason": self._last_crash_reason,
                "backoff_active": time.monotonic() < self._watchdog_next_retry_ts,
            }
            preset_compile_error = self._last_preset_error
            pending_vpn_node = getattr(self.orchestrator.vpn, "_pending_optimal_node", None)
            pending_items: list[str] = []
            short_parts: list[str] = []
            if self._pending_winws2_reload:
                w_reasons = list(self._pending_reasons.get("winws2") or ())
                pending_items.append(
                    "DPI (winws2): " + ", ".join(w_reasons[:3]) + ("…" if len(w_reasons) > 3 else "")
                    if w_reasons
                    else "Правила DPI (winws2)"
                )
                short_parts.append(f"DPI ({w_reasons[0]})" if len(w_reasons) == 1 else "DPI")
            if self._pending_singbox_reload:
                sb_reasons = list(self._pending_reasons.get("singbox") or ())
                pending_items.append(
                    "Маршруты/DNS (sing-box): " + ", ".join(sb_reasons[:3]) + ("…" if len(sb_reasons) > 3 else "")
                    if sb_reasons
                    else "Маршруты и DNS (sing-box)"
                )
                short_parts.append(f"VPN/DNS ({sb_reasons[0]})" if len(sb_reasons) == 1 else "VPN/DNS")
            if pending_vpn_node:
                pending_items.append(f"Смена VPN-сервера → {pending_vpn_node}")
                short_parts.append(f"VPN → {pending_vpn_node}")
            pending_changes = {
                "winws2": bool(self._pending_winws2_reload),
                "singbox": bool(self._pending_singbox_reload),
                "vpn_node": pending_vpn_node,
                "count": int(bool(self._pending_winws2_reload))
                + int(bool(self._pending_singbox_reload))
                + int(bool(pending_vpn_node)),
            }
            pending_changes_details = {
                "items": pending_items,
                "summary": " + ".join(short_parts),
            }

        return {
            "network_key": net_key,
            "network_asn": net_asn,
            "network_kind": net_kind,
            "network_isp": net_isp,
            "is_admin": _is_admin(),
            "bypass_active": detect_bypass_active(),
            "external_bypass_active": self._is_external_bypass_active(),
            "decisions_count": len(decisions),
            "decisions": [d.model_dump(mode="json") for d in decisions],
            "domain_rows": domain_rows,
            "vpn_nodes_count": len(enriched_vpn_nodes),
            "vpn_nodes": enriched_vpn_nodes,
            "vpn_policy": vpn_policy,
            "vpn_sub_auto_update": vpn_sub_auto_update,
            "subscriptions_meta": subs_meta,
            "processes": processes,
            "running": any(bool(p.get("running")) for p in processes.values()),
            "orchestrators": orchestrators,
            "live_connections_count": orchestrators["realtime"]["active_connections"],
            "active_dns": self._merge_dns_ping_cache([active_dns])[0],
            "active_dns_id": active_dns["id"],
            "base_dns": self._merge_dns_ping_cache([base_dns])[0] if base_dns else None,
            "base_dns_id": str(base_dns["id"]) if base_dns else "",
            "dns_selection_mode": dns_mode,
            "smartdns_enabled": smartdns_state["enabled"],
            "smartdns_disabled_ids": sorted(smartdns_state["disabled_ids"]),
            "smartdns_summary": smartdns_state["summary"],
            "dns_alert": dns_alert,
            "dns_servers_count": len(all_dns),
            "game_filter": game_filter,
            "auto_start_protection": auto_start_protection,
            "auto_heal_enabled": auto_heal_enabled,
            "vpn_processes": ", ".join(vpn_processes),
            "byedpi_fallback": byedpi_fallback,
            "winws2_debug_log": winws2_debug_log,
            "stack_mode": stack_mode,
            "tun_stack": tun_stack,
            "telegram_proxy": self.get_telegram_proxy_info(processes=processes, secret=tg_secret),
            "unlocker_guard": unlocker_guard,
            "active_preset_id": active_preset_id,
            "active_preset_name": active_preset_name,
            "zapret_mode": "preset" if active_preset_id != "auto" else "auto",
            "zapret_presets_count": len(all_zapret_presets),
            "preset_compile_error": preset_compile_error,
            "pending_changes": pending_changes,
            "pending_changes_details": pending_changes_details,
            "test_summary": test_summary,
            "watchdog": watchdog_state,
            "expert_mode": expert_mode,
            "ui_theme": ui_theme,
            "telegram_mode": telegram_mode,
            "network_profile": network_profile,
            "active_dpi_strategy": str((network_profile or {}).get("best_tls_strategy") or "").strip(),
            "bundles": bundles_status,
            "app_groups": app_groups,
            "pending_bundle_alerts": self.get_pending_bundle_alerts(),
            "pending_core_reload": bool(self._pending_singbox_reload),
            "vpn_degraded": bool(self._vpn_degraded_no_alive),
            "vpn_degraded_reason": (
                "VPN-серверы не отвечают — включён безопасный режим без VPN"
                if self._vpn_degraded_no_alive
                else ""
            ),
            "vpn_refresh_phase": (
                "checking"
                if bool(self._sub_refresh_in_progress)
                else (
                    "all_unavailable"
                    if bool(self._vpn_degraded_no_alive)
                    else (
                        "active"
                        if (
                            str((orchestrators.get("vpn") or {}).get("best_node") or "").strip()
                            and int((orchestrators.get("vpn") or {}).get("alive_count") or 0) > 0
                        )
                        else "idle"
                    )
                )
            ),
            "vpn_refresh_status_text": (
                "Проверка серверов..."
                if bool(self._sub_refresh_in_progress)
                else (
                    "Все ноды недоступны"
                    if bool(self._vpn_degraded_no_alive)
                    else (
                        f"Активная нода: {str((orchestrators.get('vpn') or {}).get('best_node') or '').strip()}"
                        if (
                            str((orchestrators.get("vpn") or {}).get("best_node") or "").strip()
                            and int((orchestrators.get("vpn") or {}).get("alive_count") or 0) > 0
                        )
                        else ""
                    )
                )
            ),
            "clock_drift_sec": self._clock_drift_sec,
            "preflight": self.run_preflight_checks(stack_mode=stack_mode),
        }

    def run_preflight_checks(self, *, stack_mode: str | None = None) -> dict[str, Any]:
        """Run fast local preflight diagnostics (arch, required binaries, admin, external bypass, TG port)."""
        issues: list[dict[str, str]] = []
        if sys.maxsize <= 2**32:
            issues.append(
                {
                    "id": "arch_32bit",
                    "severity": "error",
                    "title": "Обнаружен 32-битный Python",
                    "detail": "Tako требует 64-битный Python (x64). Переустановите окружение через install.bat.",
                }
            )

        mode = (stack_mode or self.get_stack_mode()).strip().lower()
        bin_path = self.bin_dir.resolve()
        req_files = [
            "winws2.exe",
            "WinDivert.dll",
            "WinDivert64.sys",
            "cygwin1.dll",
            "lua/zapret-lib.lua",
            "lua/zapret-antidpi.lua",
            "lua/zapret-auto.lua",
            "sing-box.exe",
        ]
        missing = [rel for rel in req_files if not (bin_path / rel).is_file()]
        if missing:
            issues.append(
                {
                    "id": "missing_binaries",
                    "severity": "error",
                    "title": "Отсутствуют компоненты защиты (bin/)",
                    "detail": (
                        f"Не найдены: {', '.join(missing)}. Возможно, антивирус/Defender удалил файлы в карантин. "
                        f"Добавьте {bin_path} в исключения и запустите install.bat."
                    ),
                }
            )

        if not _is_admin():
            issues.append(
                {
                    "id": "not_admin",
                    "severity": "warning",
                    "title": "Нет прав администратора",
                    "detail": "Для запуска драйвера WinDivert и TUN требуются права администратора.",
                }
            )

        if self._is_external_bypass_active():
            issues.append(
                {
                    "id": "external_bypass",
                    "severity": "warning",
                    "title": "Активен сторонний VPN или обход DPI",
                    "detail": "Сторонний VPN/прокси или zapret/GoodbyeDPI может конфликтовать с защитой Tako.",
                }
            )

        nrpt_conflicts = detect_conflicting_nrpt_rules()
        if nrpt_conflicts:
            issues.append(
                {
                    "id": "nrpt_conflict",
                    "severity": "warning",
                    "title": "Конфликт DNS-правил Windows NRPT",
                    "detail": format_nrpt_conflict_warning(nrpt_conflicts),
                }
            )

        if self._tg_port_warning:
            issues.append(
                {
                    "id": "tg_port_changed",
                    "severity": "warning",
                    "title": "Порт Telegram-прокси изменён",
                    "detail": self._tg_port_warning,
                }
            )

        if self._vpn_degraded_no_alive:
            issues.append(
                {
                    "id": "vpn_zero_alive_degraded",
                    "severity": "warning",
                    "title": "Нет живых VPN-нод (0 alive)",
                    "detail": "Режим vpn_first временно деградирован: dns.final переключён на dns-local, catch-all TLS/HTTP отключён.",
                }
            )

        self._schedule_clock_drift_check()
        drift_sec = self._clock_drift_sec
        if isinstance(drift_sec, (int, float)) and abs(float(drift_sec)) > 30.0:
            issues.append(
                {
                    "id": "clock_drift",
                    "severity": "warning",
                    "title": "Сбиты системные часы Windows",
                    "detail": f"Рассинхрон времени {float(drift_sec):+.1f}с (>30с) — VLESS Reality может не работать. Синхронизируйте время в Windows.",
                }
            )

        return {
            "ok": not any(i["severity"] == "error" for i in issues),
            "issues": issues,
        }

    def _merge_dns_ping_cache(self, servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with self._lock:
            cache = dict(self._cached_dns_pings)
        if not cache:
            return [dict(s) for s in servers]
        merged: list[dict[str, Any]] = []
        for s in servers:
            item = dict(s)
            cached = cache.get(str(s.get("id") or ""))
            if cached:
                item["ping_ms"] = cached.get("ping_ms")
                item["alive"] = cached.get("alive")
                item["probe_port"] = cached.get("probe_port")
            merged.append(item)
        return merged

    def _merge_vpn_ping_cache(
        self,
        nodes: list[dict[str, Any]],
        health_map: dict[str, dict[str, Any]] | None = None,
        policy: dict[str, Any] | None = None,
        active_node_tag: str | None = None,
        active_ai_node_tag: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            cache = dict(self._cached_vpn_nodes)
        hmap = health_map or {}
        pref_node = str((policy or {}).get("priority_node") or "").strip()
        ai_pref = str((policy or {}).get("ai_node") or "").strip()
        active_clean = str(active_node_tag or "").strip()
        ai_clean = str(active_ai_node_tag or "").strip()
        merged: list[dict[str, Any]] = []
        for n in nodes:
            tag = str(n.get("tag") or "").strip()
            item = dict(n)
            item["is_placeholder"] = is_placeholder_node(item)
            item["is_builtin_auto"] = is_auto_select_node(item)
            try:
                prio = int(item.get("priority") if item.get("priority") is not None else 100)
            except (TypeError, ValueError):
                prio = 100
            item["priority"] = prio
            item["enabled"] = bool(item.get("enabled", True))
            item["is_priority"] = bool((pref_node and tag == pref_node) or prio < 100)
            item["is_active"] = bool(active_clean and tag == active_clean)
            item["is_ai_active"] = bool(ai_clean and tag == ai_clean)
            item["is_ai_manual"] = bool(ai_pref and tag == ai_pref)
            h = hmap.get(tag)
            if h:
                item["cb_state"] = h.get("cb_state", "closed")
                item["consecutive_fails"] = h.get("consecutive_fails", 0)
                item["protocol_ok"] = bool(h.get("protocol_ok", 1))
                item["last_error"] = str(h.get("last_error") or "")
                item["quarantined_until"] = str(h.get("quarantined_until") or "")
                item["egress_country"] = str(h.get("egress_country") or h.get("effective_geo") or "")
                item["effective_geo"] = str(h.get("effective_geo") or h.get("egress_country") or "")
                item["geo_ru_tainted"] = bool(h.get("ru_egress")) or is_egress_ru_tainted(h)
                item["geo_checked_at"] = str(h.get("geo_checked_at") or "")
                item["https_verified"] = bool(h.get("https_verified"))
                item["verified_country"] = str(h.get("verified_country") or "")
                item["http_ttfb_ms"] = h.get("http_ttfb_ms")
                item["ru_egress"] = bool(h.get("ru_egress")) or (
                    str(h.get("verified_country") or "").strip().upper() == "RU"
                )
                tcaps = dict(h.get("target_caps") or {}) if isinstance(h.get("target_caps"), dict) else {}
                item["target_caps"] = tcaps
                if "clean_egress" in tcaps:
                    item["clean_egress"] = tcaps.get("clean_egress")
                if tcaps.get("clean_egress_reason"):
                    item["clean_egress_reason"] = str(tcaps.get("clean_egress_reason") or "")
                if h.get("ewma_rtt_ms") is not None and "ping_ms" not in item:
                    item["ping_ms"] = h.get("ewma_rtt_ms")
                if (
                    tag not in cache
                    and str(h.get("cb_state") or "closed") == "closed"
                    and int(h.get("consecutive_fails") or 0) == 0
                    and h.get("ewma_rtt_ms") is not None
                    and not str(h.get("last_error") or "").strip()
                ):
                    item["alive"] = True
            cached = cache.get(tag)
            if cached:
                item["ping_ms"] = cached.get("ping_ms")
                item["alive"] = cached.get("alive")
                item["probe_result"] = cached.get("probe_result")
                if "tunnel_verified" in cached:
                    item["tunnel_verified"] = cached["tunnel_verified"]
                if "cb_state" in cached:
                    item["cb_state"] = cached["cb_state"]
                if "consecutive_fails" in cached:
                    item["consecutive_fails"] = int(cached.get("consecutive_fails") or 0)
                if "protocol_ok" in cached:
                    item["protocol_ok"] = cached["protocol_ok"]
                if "last_error" in cached:
                    item["last_error"] = str(cached.get("last_error") or "")
                if "quarantined_until" in cached:
                    item["quarantined_until"] = str(cached.get("quarantined_until") or "")
                if cached.get("alive") is True:
                    item["cb_state"] = "closed"
                    item["consecutive_fails"] = 0
                    item["last_error"] = ""
                    item["quarantined_until"] = ""
                if "effective_geo" in cached:
                    item["effective_geo"] = str(cached.get("effective_geo") or "")
                if "geo_ru_tainted" in cached:
                    item["geo_ru_tainted"] = bool(cached["geo_ru_tainted"])
                if "geo_checked_at" in cached:
                    item["geo_checked_at"] = str(cached.get("geo_checked_at") or "")
                if "https_verified" in cached:
                    item["https_verified"] = bool(cached.get("https_verified"))
                if "verified_country" in cached:
                    item["verified_country"] = str(cached.get("verified_country") or "")
                if "http_ttfb_ms" in cached:
                    item["http_ttfb_ms"] = cached.get("http_ttfb_ms")
                if "ru_egress" in cached:
                    item["ru_egress"] = bool(cached.get("ru_egress"))
                if isinstance(cached.get("target_caps"), dict):
                    merged_tcaps = dict(item.get("target_caps") or {})
                    merged_tcaps.update(cached["target_caps"])
                    item["target_caps"] = merged_tcaps
                if "clean_egress" in cached:
                    item["clean_egress"] = cached["clean_egress"]
                if cached.get("clean_egress_reason"):
                    item["clean_egress_reason"] = str(cached.get("clean_egress_reason") or "")
            if (
                (item["is_active"] or item["is_ai_active"])
                and item.get("alive") is not False
                and item.get("ping_ms") is not None
            ):
                item["alive"] = True
                item["cb_state"] = "closed"
                item["consecutive_fails"] = 0
                item["last_error"] = ""
                item["quarantined_until"] = ""
            merged.append(item)
        return merged

    def get_orchestrators_summary(
        self,
        probe_live: bool = False,
        processes: dict[str, Any] | None = None,
        connections: list[dict[str, Any]] | None = None,
        *,
        use_clash: bool = True,
    ) -> dict[str, Any]:
        """Return telemetry across all 4 orchestrator layers (DNS, DPI, VPN, Live Radar)."""
        proc_state = processes if processes is not None else self._collect_processes_state()
        sb_running = bool((proc_state.get("sing-box") or {}).get("running"))
        clash_client = self.clash_api if (sb_running and use_clash) else None
        storage = self._get_storage()
        try:
            with self._lock:
                self._seed_default_strategies(storage)
            net_key, _, _, _ = self._resolve_network_info(storage)
            report = _run_coro_sync(
                self.orchestrator.get_full_orchestrator_report(
                    storage=storage,
                    logs_dir=self.logs_dir,
                    network_key=net_key,
                    processes=proc_state,
                    probe_live=probe_live,
                    connections=connections,
                    hosts_path=self.hosts_path,
                    clash_client=clash_client,
                )
            )
        finally:
            pass

        with self._lock:
            if probe_live:
                self._cached_dns_health = {
                    k: report["dns"].get(k)
                    for k in ("status", "best_server", "best_name", "best_rtt_ms", "healthy_count", "total_count")
                    if k in report["dns"]
                }
                self._cached_vpn_health = {
                    k: report["vpn"].get(k)
                    for k in ("alive_count", "best_node", "best_ping_ms", "tg_proxy_alive")
                    if k in report["vpn"]
                }
                for n in report["vpn"].get("nodes") or []:
                    self._cached_vpn_nodes[str(n.get("tag") or "")] = n
            else:
                if self._cached_dns_health:
                    report["dns"].update(self._cached_dns_health)
                if self._cached_vpn_health:
                    for k, v in self._cached_vpn_health.items():
                        if v is None:
                            continue
                        if k == "best_node" and report["vpn"].get("running") and report["vpn"].get("best_node"):
                            continue
                        if k == "best_ping_ms" and report["vpn"].get("running"):
                            if report["vpn"].get("best_ping_ms") is not None:
                                continue
                            if (
                                report["vpn"].get("best_node")
                                and report["vpn"].get("best_node") != self._cached_vpn_health.get("best_node")
                            ):
                                continue
                        report["vpn"][k] = v
        return report

    def get_connections_snapshot(
        self,
        *,
        net_key: str | None = None,
        include_live: bool = True,
    ) -> dict[str, Any]:
        """Single source of truth for both `all_connections` (all layers + live) and `active_connections`."""
        proc_state = self._collect_processes_state()
        clash_client = self.clash_api if bool((proc_state.get("sing-box") or {}).get("running")) else None
        shared_clash_conns: list[dict[str, Any]] = []
        if include_live and clash_client is not None:
            try:
                raw_payload = clash_client.get_connections_sync()
                raw_list = (raw_payload.get("connections") or []) if isinstance(raw_payload, dict) else []
                shared_clash_conns = [c for c in raw_list if isinstance(c, dict)]
            except Exception:  # noqa: BLE001
                shared_clash_conns = []
        storage = self._get_storage()
        try:
            resolved_key, _, _, _ = self._resolve_network_info(storage, net_key=net_key)
            decision_rows = self._query_domain_rows(storage, resolved_key)
            dpi_routes_map = self._dpi_routes_cache or self._read_current_dpi_routes_map()[0]
            slot_to_sid = {int(v): str(k) for k, v in (self._dpi_palette_index or {}).items()}
            active_connections = (
                self.orchestrator.monitor.scan_active_connections(
                    storage=storage,
                    logs_dir=self.logs_dir,
                    net_key=resolved_key,
                    hosts_path=self.hosts_path,
                    clash_client=None,
                    clash_connections=shared_clash_conns,
                    dpi_routes_map=dpi_routes_map,
                    dpi_slot_to_strategy=slot_to_sid,
                )
                if include_live
                else []
            )
            if active_connections:
                try:
                    from netdoctor.clash_api import classify_clash_connection
                    from netdoctor.core.policy_engine import PolicyEngine

                    pe = PolicyEngine(storage)
                    country_cc = self.geo_region.get_effective_country(resolved_key, storage=storage)
                    winws2_udp_active = bool(
                        (proc_state.get("winws2-udp") or {}).get("running")
                        or (proc_state.get("winws2") or {}).get("running")
                    )
                    game_filter_active = storage.get_setting("game_filter", "1") == "1" or bool(
                        getattr(self, "_last_game_udp_dpi", False)
                    )
                    for conn in active_connections:
                        cur_layer = str(conn.get("layer") or "").strip().lower()
                        raw_route = str(conn.get("route_display") or "").strip().lower()
                        dom = str(conn.get("domain") or conn.get("matched_domain") or "").strip()
                        c_chains = conn.get("clash_chains") or conn.get("chains") or []
                        if (c_chains or conn.get("clash_rule")) and cur_layer != "unlocker":
                            c_layer, matched_outbound = classify_clash_connection(
                                conn,
                                dpi_routes_map=dpi_routes_map,
                                winws2_udp_active=winws2_udp_active,
                                game_filter=game_filter_active,
                            )
                            if c_layer in ("ai", "vpn"):
                                conn["layer"] = c_layer
                                conn["effective_layer"] = c_layer
                                if not conn.get("strategy_id") or str(conn.get("strategy_id") or "").strip().lower() in (
                                    "direct",
                                    "direct-out",
                                    "auto_demotion",
                                ):
                                    conn["strategy_id"] = matched_outbound
                                if conn.get("health") == "direct":
                                    conn["health"] = "protected"
                                continue
                            cur_layer = c_layer
                            conn["layer"] = c_layer
                            conn["effective_layer"] = c_layer
                        if (
                            dpi_routes_map
                            and (cur_layer in ("direct", "dpi") or raw_route in ("", "direct", "direct-out"))
                            and dom
                            and dom != "—"
                        ):
                            eff = pe.resolve_effective_route(
                                dom,
                                process_name=conn.get("process"),
                                active_dpi_routes=dpi_routes_map,
                                country_cc=country_cc,
                                network_key=resolved_key,
                                singbox_outbound=("direct" if raw_route in ("", "direct", "direct-out") else raw_route),
                                strategy_palette=slot_to_sid,
                            )
                            if eff.layer == "dpi":
                                conn["layer"] = "dpi"
                                conn["effective_layer"] = "dpi"
                                if raw_route in ("", "direct", "direct-out"):
                                    conn["route_display"] = "dpi"
                                cur_sid = str(conn.get("strategy_id") or "").strip().lower()
                                if eff.strategy_id and (
                                    not cur_sid
                                    or cur_sid in ("direct", "direct-out", "auto_demotion", "vpn-select", "vpn-auto", "vpn-ai")
                                ):
                                    conn["strategy_id"] = eff.strategy_id
                                if conn.get("health") == "direct":
                                    conn["health"] = "protected"
                        if not conn.get("effective_layer"):
                            if cur_layer == "dpi" and raw_route in ("", "direct", "direct-out"):
                                conn["effective_layer"] = "dpi"
                                conn["route_display"] = "dpi"
                            else:
                                conn["effective_layer"] = cur_layer or (raw_route or "direct")
                except Exception:  # noqa: BLE001
                    pass
        finally:
            pass
        all_connections = merge_domain_and_live_rows(decision_rows, active_connections)
        with self.orchestrator.monitor._lock:
            events = list(self.orchestrator.monitor.recent_events)
        return {
            "network_key": resolved_key,
            "all_connections": all_connections,
            "active_connections": active_connections,
            "events": events,
        }

    def get_closed_ips(self) -> dict[str, str]:
        """Return currently cached closed/blackholed IPs mapped to their domain."""
        return self.orchestrator.monitor.unanswered_watch.list_closed_ips()

    def scan_live_connections(self) -> dict[str, Any]:
        """Scan active outbound host sockets and return unified snapshot (`connections` + `all_connections`)."""
        snap = self.get_connections_snapshot(include_live=True)
        return {
            "network_key": snap["network_key"],
            "connections": snap["active_connections"],
            "all_connections": snap["all_connections"],
            "events": snap["events"],
        }

    def run_realtime_auto_heal_tick(
        self,
        max_domains_per_tick: int = 2,
        *,
        require_running: bool = False,
    ) -> dict[str, Any]:
        """Inspect live connections/rotations and automatically pick working strategies for failing hosts."""
        if require_running:
            procs = self._collect_processes_state()
            stack_active = bool(
                _is_winws_running(procs)
                or (procs.get("sing-box") or {}).get("running")
            )
            if not stack_active:
                scan = self.scan_live_connections()
                scan["healed"] = []
                scan["stack_stopped"] = True
                return scan
        return _run_coro_sync(
            self.orchestrator.monitor.auto_heal_connections(
                self,
                max_domains_per_tick=max_domains_per_tick,
            )
        )

    def _compute_verified_top5_tags(
        self,
        raw_vpn_nodes: list[dict[str, Any]],
        health_map: dict[str, Any],
        *,
        quarantined_tags: set[str] | None = None,
        hard_blocked_tags: set[str] | None = None,
        geo_ru_tainted_tags: set[str] | None = None,
    ) -> list[str]:
        """Compute Top-5 verified non-RU VPN tags sorted by fresh ping first."""
        q_tags = quarantined_tags or set()
        hb_tags = hard_blocked_tags or set()
        gt_tags = geo_ru_tainted_tags or set()
        with self._lock:
            cached_raw = getattr(self, "_cached_vpn_nodes", None) or {}
            cached_iter = cached_raw.values() if isinstance(cached_raw, dict) else cached_raw
            cached_by_tag: dict[str, dict[str, Any]] = {
                str(cn.get("tag") or "").strip(): cn
                for cn in cached_iter
                if isinstance(cn, dict) and str(cn.get("tag") or "").strip()
            }

        v_cands: list[dict[str, Any]] = []
        for n in raw_vpn_nodes:
            if not n.get("enabled", True) or is_placeholder_node(n):
                continue
            tag = str(n.get("tag") or "").strip()
            if not tag or tag in q_tags or tag in hb_tags or tag in gt_tags:
                continue
            if str(n.get("region") or "").strip().lower() == "ru":
                continue
            rec = health_map.get(tag) or {}
            cached = cached_by_tag.get(tag) or {}
            cb_state = str(cached.get("cb_state") or rec.get("cb_state") or "closed").strip().lower()
            if cb_state == "open":
                continue
            if cached and cached.get("alive") is False:
                continue
            https_verified = bool(cached["https_verified"]) if "https_verified" in cached else bool(rec.get("https_verified"))
            if not https_verified:
                continue
            verified_cc = str(cached.get("verified_country") or rec.get("verified_country") or "").strip().upper()
            ru_egress = bool(cached.get("ru_egress")) or bool(rec.get("ru_egress")) or verified_cc == "RU"
            if ru_egress or is_egress_ru_tainted(rec) or (cached and is_egress_ru_tainted(cached)):
                continue
            v_cands.append(n)

        def _top5_metric(n: dict[str, Any]) -> tuple[float, str]:
            tag = str(n.get("tag") or "").strip()
            rec = health_map.get(tag) or {}
            cached = cached_by_tag.get(tag) or {}
            ping = cached.get("ping_ms")
            if ping is None:
                ping = n.get("ping_ms")
            if ping is None:
                ping = rec.get("ping_ms")
            ewma = rec.get("ewma_rtt_ms")
            ttfb = rec.get("http_ttfb_ms")
            val = (
                ping
                if ping is not None
                else (ewma if ewma is not None else (ttfb if ttfb is not None else 99999.0))
            )
            return (float(val), tag)

        v_cands.sort(key=_top5_metric)
        return [str(n.get("tag") or "").strip() for n in v_cands[:5]]

    def probe_all_vpn_nodes(self) -> list[dict[str, Any]]:
        """Measure TCP + isolated Clash delay across VPN nodes without mutating live `vpn-select`."""
        acquired = self._vpn_reconcile_lock.acquire(timeout=30.0)
        if not acquired:
            return []
        try:
            proc_state = self._collect_processes_state()
            sb_running = bool((proc_state.get("sing-box") or {}).get("running"))
            clash_client = self.clash_api if sb_running else None
            probe_proxy_url = f"http://127.0.0.1:{self._vpn_probe_port}" if clash_client is not None else None
            geo_changed = False
            storage = self._get_storage()
            try:
                nodes = storage.get_all_subscription_nodes()
                recheck_tags = [
                    str(n.get("tag") or "").strip()
                    for n in nodes
                    if n.get("enabled", True)
                    and not is_placeholder_node(n)
                    and str(n.get("tag") or "").strip()
                ]
                if recheck_tags:
                    storage.reset_all_quarantined_to_half_open(recheck_tags)
                prev_health_map = storage.get_vpn_node_health_map()
                prev_top5 = self._compute_verified_top5_tags(nodes, prev_health_map)
                prev_geo_tainted = {
                    tag: (is_egress_ru_tainted(rec), is_ai_ru_tainted(rec))
                    for tag, rec in prev_health_map.items()
                }
                health = _run_coro_sync(
                    self.orchestrator.vpn.check_health(
                        nodes,
                        clash_client=clash_client,
                        storage=storage,
                        vpn_probe_proxy_url=probe_proxy_url,
                        force_geo=True,
                        xray_bridge_ports=dict(self._running_xray_bridge_ports or self._xray_bridge_ports or {}),
                    )
                )
                probed = list(health.get("nodes") or [])
                newly_tainted: set[str] = set()
                tainted_now: set[str] = set()
                for p_node in probed:
                    ptag = str(p_node.get("tag") or "").strip()
                    if not ptag:
                        continue
                    is_now_egress = is_egress_ru_tainted(p_node)
                    is_now_ai = is_ai_ru_tainted(p_node)
                    is_now_pair = (is_now_egress, is_now_ai)
                    if is_now_egress:
                        tainted_now.add(ptag)
                    was_pair = prev_geo_tainted.get(ptag, (False, False))
                    if is_now_pair != was_pair:
                        geo_changed = True
                        if is_now_egress and not was_pair[0]:
                            newly_tainted.add(ptag)
                latest_health_map = storage.get_vpn_node_health_map()
                vpn_policy_snap = storage.get_vpn_selection_policy()
            finally:
                pass
            with self._lock:
                self._cached_vpn_nodes = {str(n.get("tag") or "").strip(): n for n in probed if str(n.get("tag") or "").strip()}
                self._cached_vpn_health = {
                    "alive_count": health.get("alive_count"),
                    "best_node": health.get("best_node"),
                    "best_ping_ms": health.get("best_ping_ms"),
                    "tg_proxy_alive": health.get("tg_proxy_alive"),
                }
            new_top5 = self._compute_verified_top5_tags(nodes, latest_health_map)
            top5_changed = new_top5 != prev_top5
            self._maybe_trigger_sub_refresh_from_probes(nodes, probed)
            if sb_running:
                # Never mutate healthy live `vpn-select` from probe_all_vpn_nodes; unconditionally evacuate RU-tainted leaves.
                self._sync_singbox_vpn_selector(retries=1, sync_main=False, sync_ai=True)
                self._evacuate_ru_tainted_selectors(nodes, latest_health_map, vpn_policy_snap)
            self._ensure_auto_ai_node(sync_clash=False)
            now_degraded = self._is_all_vpn_dead(nodes, latest_health_map)
            with self._lock:
                prev_degraded = self._vpn_degraded_no_alive
                self._vpn_degraded_no_alive = now_degraded
            degraded_changed = now_degraded != prev_degraded
            if degraded_changed:
                if now_degraded:
                    logger.warning(
                        "All enabled VPN nodes are dead/quarantined (0 alive); degrading vpn_first."
                    )
                else:
                    logger.info("At least one VPN node recovered; restoring full vpn_first.")
                if sb_running:
                    self.reload_singbox_if_changed(
                        min_interval_sec=3.0,
                        defer_if_active=False,
                        reason="vpn_zero_alive_fallback" if now_degraded else "vpn_recovered_from_zero_alive",
                    )
                else:
                    self.trigger_apply_configs()
            elif geo_changed or top5_changed:
                reason = "Обновлён GeoIP VPN" if geo_changed else "Обновлён пул Top-5 VPN"
                if sb_running and self._active_working_connections(service="sing-box"):
                    self.trigger_apply_configs()
                    with self._lock:
                        self._pending_singbox_reload = True
                        self._note_pending_reason("singbox", reason)
                elif not sb_running:
                    self.trigger_apply_configs()
                else:
                    self._reload_running_services(singbox=True, defer_if_active=True, reason=reason)
            return probed
        finally:
            self._vpn_reconcile_lock.release()

    def reset_vpn_quarantine(self, node_tag: str | None = None) -> int:
        """Reset quarantine/circuit-breaker state for one node or all unhealthy VPN nodes."""
        clean_tag = str(node_tag or "").strip()
        updated = 0
        try:
            storage = self._get_storage()
            try:
                updated = storage.reset_vpn_node_quarantine(clean_tag or None)
            finally:
                pass
        except Exception as exc:  # noqa: BLE001
            logger.warning("reset_vpn_quarantine failed (returning 0): %s", exc)
            return 0

        with self._lock:
            targets = [clean_tag] if clean_tag else list(self._cached_vpn_nodes.keys())
            for t in targets:
                cached = self._cached_vpn_nodes.get(t)
                if isinstance(cached, dict):
                    cached["cb_state"] = "closed"
                    cached["consecutive_fails"] = 0
                    cached["quarantined_until"] = ""
                    cached["protocol_ok"] = True
                    cached["last_error"] = ""
        return updated

    def probe_vpn_node(self, node_tag: str, *, reset_quarantine: bool = True) -> dict[str, Any]:
        """Probe a single VPN node (optionally clearing quarantine first) and update cache."""
        clean_tag = str(node_tag or "").strip()
        if not clean_tag:
            raise ValueError("Node tag cannot be empty")
        acquired = self._vpn_reconcile_lock.acquire(timeout=30.0)
        if not acquired:
            raise RuntimeError("VPN reconciliation is busy")
        try:
            proc_state = self._collect_processes_state()
            sb_running = bool((proc_state.get("sing-box") or {}).get("running"))
            clash_client = self.clash_api if sb_running else None
            probe_proxy_url = f"http://127.0.0.1:{self._vpn_probe_port}" if clash_client is not None else None
            storage = self._get_storage()
            try:
                nodes = storage.get_all_subscription_nodes()
                target = next((n for n in nodes if str(n.get("tag") or "").strip() == clean_tag), None)
                if target is None:
                    raise ValueError(f"VPN node not found: {clean_tag}")
                if reset_quarantine:
                    storage.mark_vpn_node_half_open(clean_tag)
                health = _run_coro_sync(
                    self.orchestrator.vpn.check_health(
                        [target],
                        clash_client=clash_client,
                        storage=storage,
                        vpn_probe_proxy_url=probe_proxy_url,
                        force_geo=False,
                        xray_bridge_ports=dict(self._running_xray_bridge_ports or self._xray_bridge_ports) or None,
                    )
                )
                probed_list = list(health.get("nodes") or [])
                probed = probed_list[0] if probed_list else dict(target)
            finally:
                pass
            with self._lock:
                self._cached_vpn_nodes[clean_tag] = probed
            return probed
        finally:
            self._vpn_reconcile_lock.release()

    def run_calibration_sync(
        self,
        *,
        timeout: float = 2.5,
        progress_cb: Any = None,
        apply_configs: bool = True,
    ) -> dict[str, Any]:
        """Run clean-network startup calibration (base DNS + ISP beacon probes + TSPU profile)."""
        async def _cal() -> dict[str, Any]:
            storage = self._get_storage()
            try:
                self._seed_default_strategies(storage)
                return await calibrate_network(
                    storage,
                    dns_orch=self.orchestrator.dns,
                    bin_dir=self.bin_dir,
                    timeout=timeout,
                    progress_cb=progress_cb,
                )
            finally:
                pass

        res = _run_coro_sync(_cal())
        if apply_configs:
            self.trigger_apply_configs()
        return res

    def _schedule_background_calibration(self) -> bool:
        """Run clean-network calibration in a daemon thread so cold start never blocks."""
        if self._shutting_down or self._stopping:
            return False
        with self._lock:
            if getattr(self, "_bg_calib_in_progress", False):
                return False
            self._bg_calib_in_progress = True

        def _worker() -> None:
            try:
                self.run_calibration_sync(apply_configs=True)
            except Exception:  # noqa: BLE001
                logger.debug("Background calibration failed", exc_info=True)
            finally:
                with self._lock:
                    self._bg_calib_in_progress = False

        threading.Thread(target=_worker, name="netdoctor-bg-calibrate", daemon=True).start()
        return True

    def start_autopilot(
        self,
        iface: int | None = None,
        force: bool = True,
        *,
        defer_calibration: bool = True,
    ) -> dict[str, Any]:
        """One-click workflow: check admin first, generate configs, start stack fast, and calibrate in background."""
        epoch = self._stop_epoch
        is_admin = _is_admin()
        storage = self._get_storage()
        try:
            with self._lock:
                self._seed_default_strategies(storage)
            net_key, _, _, _ = self._resolve_network_info(storage)
            existing_decisions = storage.get_decisions(net_key, active_only=True)
            network_profile = storage.get_network_profile(net_key)
        finally:
            pass

        needs_calibration = network_profile is None or not existing_decisions
        diagnosed_now = False
        calibration_result: dict[str, Any] | None = None
        if needs_calibration and not defer_calibration:
            calibration_result = self.run_calibration_sync(apply_configs=False)
            diagnosed_now = True

        if self._stopping or self._stop_epoch != epoch:
            return {
                "ok": False,
                "started_services": False,
                "requires_admin": not is_admin,
                "error": "stopping",
                "configs_ready": False,
            }
        with self._lock:
            if self._stopping or self._stop_epoch != epoch:
                return {
                    "ok": False,
                    "started_services": False,
                    "requires_admin": not is_admin,
                    "error": "stopping",
                    "configs_ready": False,
                }
        if is_admin:
            srv_res = self.start_services(iface=iface, force=force)
            applied = srv_res.get("applied") or {}
        else:
            applied = self.trigger_apply_configs(iface=iface, skip_network_probes=defer_calibration)
            srv_res = self.start_services(iface=iface, force=force)
        if self.get_stack_mode() != "dpi_only":
            self._ensure_auto_ai_node(sync_clash=bool(srv_res.get("started")))
        if needs_calibration and defer_calibration:
            if not (self.get_stack_mode() == "dpi_only" and srv_res.get("started")):
                self._schedule_background_calibration()
        orchestrators = self.get_orchestrators_summary(probe_live=False, use_clash=False)

        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            decisions_count = len(storage.get_decisions(net_key, active_only=True))
        finally:
            pass

        return {
            "ok": bool(srv_res.get("ok")),
            "started_services": bool(srv_res.get("started")),
            "requires_admin": bool(srv_res.get("requires_admin")),
            "error": srv_res.get("error"),
            "configs_ready": True,
            "diagnosed_now": diagnosed_now,
            "calibration": calibration_result,
            "decisions_count": decisions_count,
            "applied": applied,
            "services": srv_res.get("services", []),
            "processes": srv_res.get("processes", self._collect_processes_state()),
            "live_connections": None,
            "orchestrators": orchestrators,
        }

    def get_ui_theme(self, storage: Storage | None = None) -> str:
        """Return persisted UI theme preference (`dark` or `light`, default `dark`)."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            raw = st.get_setting("ui_theme", "dark").strip().lower()
            return raw if raw in ("dark", "light") else "dark"
        finally:
            if own_st:
                pass

    def set_ui_theme(self, theme: str) -> dict[str, str]:
        """Persist UI theme (`dark` or `light`) in Storage."""
        clean = (theme or "").strip().lower()
        if clean not in ("dark", "light"):
            clean = "dark"
        st = self._get_storage()
        try:
            st.set_setting("ui_theme", clean)
        finally:
            pass
        return {"ui_theme": clean}

    def get_expert_mode(self, storage: Storage | None = None) -> bool:
        """Return True if Expert Mode is enabled in UI settings (default False)."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            return st.get_setting("expert_mode", "0") == "1"
        finally:
            if own_st:
                pass

    def set_expert_mode(self, enabled: bool) -> dict[str, Any]:
        """Persist Expert Mode toggle across restarts."""
        st = self._get_storage()
        try:
            st.set_setting("expert_mode", "1" if enabled else "0")
        finally:
            pass
        return {"expert_mode": bool(enabled)}

    def get_telegram_mode(self, storage: Storage | None = None) -> str:
        """Return Telegram bypass mode: 'mtproto' (built-in WS proxy) or 'transparent' (via TUN/DPI)."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            raw = st.get_setting("telegram_mode", "mtproto").strip().lower()
            return raw if raw in ("mtproto", "transparent") else "mtproto"
        finally:
            if own_st:
                pass

    @staticmethod
    def _is_all_vpn_dead(nodes: Sequence[Any], health_map: dict[str, dict[str, Any]]) -> bool:
        """Return True iff there is >=1 enabled non-placeholder node and all are open or TLS-cert-blocked."""
        enabled_tags: list[str] = []
        for n in nodes:
            enabled = n.get("enabled", True) if isinstance(n, dict) else getattr(n, "enabled", True)
            tag = str((n.get("tag") if isinstance(n, dict) else getattr(n, "tag", "")) or "").strip()
            if enabled and tag and not is_placeholder_node(n):
                enabled_tags.append(tag)
        if not enabled_tags:
            return False
        for tag in enabled_tags:
            rec = health_map.get(tag)
            if not isinstance(rec, dict):
                return False
            is_dead = (
                str(rec.get("cb_state") or "").strip().lower() == "open"
                or _is_tls_cert_error(str(rec.get("last_error") or ""))
            )
            if not is_dead:
                return False
        return True

    def _schedule_clock_drift_check(self, ttl_sec: float = 600.0) -> None:
        """Run non-blocking HTTP Date clock-drift check in a daemon thread when stale."""
        now_m = time.monotonic()
        with self._lock:
            if self._clock_drift_in_progress:
                return
            if self._clock_drift_checked_at > 0.0 and (now_m - self._clock_drift_checked_at) < ttl_sec:
                return
            self._clock_drift_in_progress = True

        def _worker() -> None:
            drift: float | None = None
            try:
                drift = check_system_clock_drift(timeout=3.0)
            except Exception:  # noqa: BLE001
                drift = None
            finally:
                with self._lock:
                    self._clock_drift_sec = drift
                    self._clock_drift_checked_at = time.monotonic()
                    self._clock_drift_in_progress = False
            if drift is not None and abs(drift) > 30.0:
                logger.warning(
                    "System clock drift detected: %+.1fs (>30s) — VLESS Reality handshakes may fail; sync Windows clock.",
                    drift,
                )

        threading.Thread(target=_worker, name="netdoctor-clock-drift", daemon=True).start()

    def _should_run_tg_ws_proxy(self, storage: Storage | None = None) -> bool:
        """Run local tg-ws-proxy whenever telegram_mode is `mtproto`, regardless of vpn_first vs dpi_only."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            return self.get_telegram_mode(st) == "mtproto"
        finally:
            if own_st:
                pass

    def set_telegram_mode(self, mode: str) -> dict[str, Any]:
        """Switch Telegram bypass mode between 'mtproto' and 'transparent' cleanly."""
        clean = (mode or "").strip().lower()
        if clean not in ("mtproto", "transparent"):
            raise ValueError(f"Unsupported telegram_mode: {mode!r}")
        st = self._get_storage()
        try:
            st.set_setting("telegram_mode", clean)
            should_run_tg = self._should_run_tg_ws_proxy(st)
        finally:
            pass
        applied = self.trigger_apply_configs()
        if _is_admin():
            procs = self._collect_processes_state()
            if should_run_tg:
                if _is_winws_running(procs) and not bool((procs.get("tg-ws-proxy") or {}).get("running")):
                    self._restart_tg_ws_proxy()
            elif bool((procs.get("tg-ws-proxy") or {}).get("running")) and self._supervisor is not None:
                self._supervisor.stop_process("tg-ws-proxy")
            else:
                if self._supervisor is not None:
                    self._supervisor.stop_process("tg-ws-proxy")
            self._reload_running_services(winws2=True, singbox=True)
        return {"telegram_mode": clean, "applied": applied}

    def get_pending_bundle_alerts(self) -> list[dict[str, Any]]:
        """Return unresolved game/launcher connectivity alerts detected by Live-Radar."""
        with self.orchestrator.monitor._lock:
            return [dict(item) for item in self.orchestrator.monitor.pending_bundle_alerts]

    def dismiss_bundle_alert(self, key: str) -> bool:
        """Dismiss a pending bundle recommendation alert by bundle_id or process name."""
        low = (key or "").strip().lower()
        if not low:
            return False
        removed = False
        with self.orchestrator.monitor._lock:
            kept: list[dict[str, Any]] = []
            for item in self.orchestrator.monitor.pending_bundle_alerts:
                bid = str(item.get("bundle_id") or "").lower()
                proc = str(item.get("process") or "").lower()
                if bid == low or proc == low:
                    removed = True
                else:
                    kept.append(item)
            if removed:
                self.orchestrator.monitor.pending_bundle_alerts.clear()
                self.orchestrator.monitor.pending_bundle_alerts.extend(kept)
        return removed

    def check_vpn_udp_reachability(self, *, storage: Storage | None = None) -> dict[str, Any]:
        """Check whether an active/usable VPN node supports UDP gaming traffic and is reachable."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            raw_nodes = st.get_all_subscription_nodes()
            health_map = st.get_vpn_node_health_map()
        finally:
            if own_st:
                pass
        usable = [n for n in raw_nodes if not is_placeholder_node(n) and not is_auto_select_node(n) and n.get("enabled", True)]
        if not usable:
            return {"ok": False, "node": None, "protocol": "", "reason": "Нет настроенных VPN-узлов. Добавьте подписку на вкладке VPN."}
        udp_capable_protos = {
            "vless",
            "vmess",
            "trojan",
            "wireguard",
            "amneziawg",
            "hysteria",
            "hysteria2",
            "tuic",
            "shadowsocks",
            "ss",
        }
        cached = dict(self._cached_vpn_nodes)
        best_tag = str(self._cached_vpn_health.get("best_node") or "").strip()
        cand = next((n for n in usable if str(n.get("tag") or "") == best_tag), usable[0])
        tag = str(cand.get("tag") or "")
        proto = str(cand.get("protocol") or "").strip().lower()
        if proto and proto not in udp_capable_protos:
            return {"ok": False, "node": tag, "protocol": proto, "reason": f"Протокол VPN ({proto}) не поддерживает игровой UDP-трафик."}
        rec = cached.get(tag) or health_map.get(tag) or {}
        if rec and rec.get("alive") is False and str(rec.get("cb_state") or "") == "open":
            return {"ok": False, "node": tag, "protocol": proto, "reason": f"VPN-узел «{tag}» сейчас недоступен (quarantined). Проверьте подключение на вкладке VPN."}
        if _is_tcp_port_open(self._vpn_probe_port):
            if not _probe_socks5_udp_sync("127.0.0.1", self._vpn_probe_port, timeout=1.5):
                return {"ok": False, "node": tag, "protocol": proto, "reason": f"VPN-узел «{tag}» не пропускает игровой UDP-трафик (SOCKS5 UDP тайм-аут)."}
        return {"ok": True, "node": tag, "protocol": proto, "reason": ""}

    def get_bundles_status(
        self,
        *,
        storage: Storage | None = None,
        net_key: str | None = None,
    ) -> dict[str, Any]:
        """Return all AppBundle ecosystems, active mode per bundle, running state, and alerts."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            nk = net_key or self._resolve_network_info(st)[0]
            bundles = load_bundles(self.bundles_path, storage=st)
            mode_map = st.get_bundle_modes(nk)
            raw_custom = _safe_json_loads(st.get_setting("custom_bundles", "[]"), list)
        finally:
            if own_st:
                pass

        custom_ids = {str(item.get("id") or "") for item in raw_custom if isinstance(item, dict)}
        running_map = expand_running_bundle_processes(bundles)
        items: list[dict[str, Any]] = []
        for b in bundles:
            rec = mode_map.get(b.id) or {}
            mode = str(rec.get("mode") or b.default_mode or "direct_clean")
            if mode not in BUNDLE_MODES:
                mode = b.default_mode if b.default_mode in BUNDLE_MODES else "direct_clean"
            extra_procs = list(rec.get("custom_processes") or [])
            merged_procs = list(dict.fromkeys([*b.processes, *extra_procs]))
            run_info = running_map.get(b.id) or {}
            items.append(
                {
                    "id": b.id,
                    "name": b.name,
                    "category": b.category,
                    "coupling": b.coupling,
                    "icon": "🔊" if b.category == "app" else "🎮",
                    "processes": merged_procs,
                    "auth_domains": list(b.auth_domains),
                    "download_cdn_domains": list(b.download_cdn_domains),
                    "default_mode": b.default_mode,
                    "mode": mode,
                    "pinned": bool(rec.get("pinned", False)),
                    "vpn_required": b.coupling == "tight" and b.category == "game",
                    "custom": (b.id in custom_ids) or (not b.builtin),
                    "running": bool(run_info.get("running")),
                    "running_processes": list(run_info.get("processes") or []),
                }
            )
        return {
            "network_key": nk,
            "bundles": items,
            "alerts": self.get_pending_bundle_alerts(),
        }

    def set_bundle_mode(
        self,
        bundle_id: str,
        mode: str,
        *,
        custom_processes: list[str] | None = None,
        pinned: bool | None = None,
        defer_if_active: bool = True,
    ) -> dict[str, Any]:
        """Set routing mode ('direct_clean'|'direct_dpi'|'vpn') for an AppBundle atomically."""
        clean_id = (bundle_id or "").strip()
        clean_mode = (mode or "").strip().lower()
        if clean_mode not in BUNDLE_MODES:
            raise ValueError(f"Unsupported bundle mode: {mode!r}")

        st = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(st)
            bundles = load_bundles(self.bundles_path, storage=st)
            match = next((b for b in bundles if b.id == clean_id), None)
            if match is None:
                raise ValueError(f"Unknown bundle id: {clean_id}")
            saved = st.set_bundle_mode(
                net_key,
                clean_id,
                clean_mode,
                custom_processes=custom_processes,
                pinned=pinned,
            )
            if clean_mode != "vpn":
                bundle_procs_low = {p.lower() for p in [*match.processes, *(custom_processes or [])]}
                cur_vpn_procs = self.get_vpn_processes(st, net_key=net_key)
                filtered_vpn_procs = [p for p in cur_vpn_procs if p.lower() not in bundle_procs_low]
                if len(filtered_vpn_procs) != len(cur_vpn_procs):
                    st.set_setting(f"vpn_processes:{net_key}", ", ".join(filtered_vpn_procs))
            udp_check = self.check_vpn_udp_reachability(storage=st) if clean_mode == "vpn" else {"ok": True, "reason": ""}
        finally:
            pass

        self.dismiss_bundle_alert(clean_id)
        prev_pass = self._last_pass_domains_sig
        prev_game_udp = self._last_game_udp_dpi
        applied = self.trigger_apply_configs()
        self.sync_rulesets_live()
        try:
            self.clash_api.close_connections_for_targets_sync(
                processes=[*match.processes, *(custom_processes or [])],
                domains=[*match.auth_domains, *match.game_domains],
            )
        except Exception:  # noqa: BLE001
            pass
        self.flush_windows_dns_cache()
        need_winws = (
            self._last_pass_domains_sig != prev_pass
            or self._last_game_udp_dpi != prev_game_udp
        )
        winws_reloaded = False
        reload_res: dict[str, Any] = {"ok": True, "reloaded": False, "requires_admin": False}
        if _is_admin():
            procs = self._collect_processes_state()
            if need_winws and _is_winws_running(procs):
                w_res = self.reload_winws2_if_changed(min_interval_sec=0.0, defer_if_active=defer_if_active)
                winws_reloaded = bool(isinstance(w_res, dict) and w_res.get("reloaded"))
            if bool((procs.get("sing-box") or {}).get("running")):
                self.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=defer_if_active)
        else:
            procs = self._collect_processes_state()
            if (need_winws and _is_winws_running(procs)) or bool(
                (procs.get("sing-box") or {}).get("running")
            ):
                reload_res = {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": True,
                    "error": "Настройки сохранены, но для перезапуска служб требуются права администратора.",
                }
        out: dict[str, Any] = {
            "ok": True,
            "bundle_id": clean_id,
            "mode": clean_mode,
            "pinned": bool(saved.get("pinned", False)),
            "udp_warning": "" if udp_check.get("ok") else str(udp_check.get("reason") or ""),
            "applied": applied,
            "winws_reloaded": winws_reloaded,
            "reload": reload_res,
        }
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def set_bundle_pinned(self, bundle_id: str, pinned: bool) -> bool:
        """Pin or unpin the manual route override for an AppBundle."""
        clean_id = (bundle_id or "").strip().lower()
        if not clean_id:
            return False
        st = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(st)
            return st.set_bundle_pinned(net_key, clean_id, pinned)
        finally:
            pass

    def add_custom_bundle(
        self,
        name: str,
        processes: list[str] | str,
        mode: str = "vpn",
    ) -> dict[str, Any]:
        """Create and persist a user-defined application/game bundle."""
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Введите название программы или игры")
        proc_list = (
            parse_process_list(processes)
            if isinstance(processes, str)
            else parse_process_list(", ".join(str(p) for p in processes))
        )
        if not proc_list:
            raise ValueError("Укажите хотя бы один .exe процесс")
        clean_mode = (mode or "vpn").strip().lower()
        if clean_mode not in BUNDLE_MODES:
            clean_mode = "vpn"
        slug = re.sub(r"[^a-z0-9]+", "_", clean_name.lower()).strip("_") or "app"
        bundle_id = f"custom_{slug}_{int(time.time() * 1000) % 100000}"
        entry = {
            "id": bundle_id,
            "name": clean_name,
            "category": "custom",
            "icon": "🎮",
            "processes": proc_list,
            "auth_domains": [],
            "game_domains": [],
            "default_mode": clean_mode,
            "vpn_required": False,
        }
        st = self._get_storage()
        try:
            existing = _safe_json_loads(st.get_setting("custom_bundles", "[]"), list)
            items = [x for x in existing if isinstance(x, dict)]
            items.append(entry)
            st.set_setting("custom_bundles", json.dumps(items, ensure_ascii=False))
            net_key, _, _, _ = self._resolve_network_info(st)
            st.set_bundle_mode(net_key, bundle_id, clean_mode, custom_processes=proc_list)
        finally:
            pass
        self.trigger_apply_configs()
        self.sync_rulesets_live()
        if _is_admin() and bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
            self.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=True)
        return entry

    def remove_custom_bundle(self, bundle_id: str) -> bool:
        """Delete a user-defined custom bundle by ID."""
        clean_id = (bundle_id or "").strip()
        st = self._get_storage()
        try:
            existing = _safe_json_loads(st.get_setting("custom_bundles", "[]"), list)
            kept = [x for x in existing if isinstance(x, dict) and str(x.get("id") or "") != clean_id]
            removed = len(kept) != len([x for x in existing if isinstance(x, dict)])
            if removed:
                st.set_setting("custom_bundles", json.dumps(kept, ensure_ascii=False))
                net_key, _, _, _ = self._resolve_network_info(st)
                st.delete_bundle_mode(net_key, clean_id)
        finally:
            pass
        if removed:
            self.trigger_apply_configs()
            self.sync_rulesets_live()
            if _is_admin() and bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
                self.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=True)
        return removed

    def _compile_dynamic_routing_rules(
        self,
        st: Storage,
        net_key: str,
        *,
        vpn_first: bool = False,
    ) -> dict[str, Any]:
        """Compile explicit direct/VPN/TCP-VPN app/group rules and direct_dpi domain lists (with UDP fallback hysteresis)."""
        compiled = self.app_graph.compile_vpn_group_rules(st)
        compiled.setdefault("direct_processes", [])
        compiled.setdefault("direct_path_regexes", [])
        compiled.setdefault("direct_domains", [])
        compiled.setdefault("pass_domains", [])
        compiled.setdefault("tcp_vpn_processes", [])
        compiled.setdefault("tcp_vpn_path_regexes", [])
        compiled.setdefault("tcp_vpn_domains", [])
        compiled.setdefault("dpi_auth_domains", [])
        compiled.setdefault("enable_game_udp_dpi", False)
        mode_map = st.get_bundle_modes(net_key)
        all_bundles = load_bundles(self.bundles_path, storage=st)
        app_override_procs_low: set[str] = {
            Path(str(p or "").strip().replace("\\", "/")).name.strip().lower()
            for p in (*compiled["vpn_processes"], *compiled["tcp_vpn_processes"])
            if str(p or "").strip()
        }
        selected_bundles = []
        pinned_direct_bundles: set[str] = set()
        vpn_first_storefront_bundles: list[Any] = []
        for b in all_bundles:
            rec = mode_map.get(b.id) or {}
            eff_mode = str(rec.get("mode") or b.default_mode or "direct_clean").strip().lower()
            b_overridden_by_app = any(
                Path(str(p or "").strip().replace("\\", "/")).name.strip().lower() in app_override_procs_low
                and Path(str(p or "").strip().replace("\\", "/")).name.strip().lower() not in KERNEL_ANTICHEAT_PROCESSES_LOW
                for p in b.processes
            )
            if eff_mode in ("vpn", "direct_dpi", "tcp_vpn_udp_direct"):
                selected_bundles.append(b)
            elif eff_mode == "direct_clean" and bool(rec.get("pinned")):
                pinned_direct_bundles.add(b.id)
                selected_bundles.append(b)
            elif (
                eff_mode == "direct_clean"
                and vpn_first
                and getattr(b, "coupling", "") == "storefront"
                and not b_overridden_by_app
            ):
                vpn_first_storefront_bundles.append(b)

        auto_esc_ids: set[str] = set()
        auto_esc: dict[str, list[str]] = {}
        if vpn_first and hasattr(st, "get_decisions"):
            try:
                active_decs = st.get_decisions(net_key, active_only=True)
            except Exception:
                active_decs = []
            auto_esc = resolve_auto_escalated_bundle_rules(
                all_bundles,
                active_decs,
                mode_map=mode_map,
                pinned_direct_bundle_ids=pinned_direct_bundles,
                has_usable_vpn=bool(vpn_first),
            )
            auto_esc_ids = set(auto_esc.get("escalated_bundle_ids") or ())
            if auto_esc_ids:
                vpn_first_storefront_bundles = [
                    b for b in vpn_first_storefront_bundles if b.id not in auto_esc_ids
                ]
                if auto_esc.get("tcp_vpn_domains"):
                    compiled["tcp_vpn_domains"] = list(
                        dict.fromkeys([*compiled["tcp_vpn_domains"], *auto_esc["tcp_vpn_domains"]])
                    )
                auto_esc_game_bundles = [
                    b
                    for b in all_bundles
                    if b.id in auto_esc_ids and str(b.category or "").strip().lower() == "game"
                ]
                if auto_esc_game_bundles:
                    compiled_auto_games = compile_bundle_rules(
                        auto_esc_game_bundles,
                        {b.id: {"mode": "tcp_vpn_udp_direct"} for b in auto_esc_game_bundles},
                        running_map=expand_running_bundle_processes(auto_esc_game_bundles),
                    )
                    for key in ("tcp_vpn_processes", "tcp_vpn_path_regexes", "tcp_vpn_domains"):
                        compiled[key] = list(
                            dict.fromkeys([*compiled[key], *(compiled_auto_games.get(key) or ())])
                        )

        # Always keep game download CDNs in winws2 pass_domains (slot 0); emit explicit sing-box
        # direct_processes/direct_domains when a VPN/TCP-VPN bundle is active OR in vpn_first/hybrid
        # mode (where the TLS/HTTP catch-all would otherwise divert direct_clean storefronts like Steam into VPN).
        has_active_vpn_bundle = any(
            str((mode_map.get(b.id) or {}).get("mode") or b.default_mode or "direct_clean").strip().lower()
            in ("vpn", "tcp_vpn_udp_direct")
            for b in all_bundles
        )
        emit_direct_rules = has_active_vpn_bundle or bool(vpn_first)
        pass_doms_merged = list(dict.fromkeys([*compiled["pass_domains"], *GAME_DOWNLOAD_CDN_DOMAINS]))
        direct_procs_merged = list(compiled["direct_processes"])
        direct_doms_merged = list(compiled["direct_domains"])
        if emit_direct_rules:
            direct_procs_merged = list(dict.fromkeys([*direct_procs_merged, *KERNEL_ANTICHEAT_PROCESSES]))
            direct_doms_merged = list(dict.fromkeys([*direct_doms_merged, *GAME_DOWNLOAD_CDN_DOMAINS]))
        for b in all_bundles:
            rec = mode_map.get(b.id) or {}
            eff_mode = str(rec.get("mode") or b.default_mode or "direct_clean").strip().lower()
            b_overridden_by_app = any(
                Path(str(p or "").strip().replace("\\", "/")).name.strip().lower() in app_override_procs_low
                and Path(str(p or "").strip().replace("\\", "/")).name.strip().lower() not in KERNEL_ANTICHEAT_PROCESSES_LOW
                for p in b.processes
            )
            if eff_mode == "direct_clean" and not b_overridden_by_app and b.id not in auto_esc_ids:
                for auth_dom in b.auth_domains:
                    auth_clean = str(auth_dom or "").strip().lower().lstrip(".")
                    if auth_clean and auth_clean not in pass_doms_merged:
                        pass_doms_merged.append(auth_clean)
            for cdn in b.download_cdn_domains:
                cdn_clean = str(cdn or "").strip().lower().lstrip(".")
                if cdn_clean and cdn_clean not in pass_doms_merged:
                    pass_doms_merged.append(cdn_clean)
                if emit_direct_rules and cdn_clean and cdn_clean not in direct_doms_merged:
                    direct_doms_merged.append(cdn_clean)
        compiled["direct_processes"] = direct_procs_merged
        compiled["direct_domains"] = direct_doms_merged
        compiled["pass_domains"] = pass_doms_merged
        compiled["pinned_direct_bundle_ids"] = sorted(pinned_direct_bundles)

        if selected_bundles:
            compiled_b = compile_bundle_rules(
                selected_bundles,
                mode_map,
                running_map=expand_running_bundle_processes(selected_bundles),
            )
            merge_keys = (
                "direct_path_regexes",
                "pass_domains",
                "vpn_processes",
                "vpn_path_regexes",
                "vpn_domains",
                "tcp_vpn_processes",
                "tcp_vpn_path_regexes",
                "tcp_vpn_domains",
                "dpi_auth_domains",
            )
            if has_active_vpn_bundle or pinned_direct_bundles:
                merge_keys = ("direct_processes", "direct_domains", *merge_keys)
            for key in merge_keys:
                compiled[key] = list(dict.fromkeys([*compiled[key], *(compiled_b.get(key) or ())]))
            compiled["enable_game_udp_dpi"] = bool(
                compiled["enable_game_udp_dpi"] or compiled_b.get("enable_game_udp_dpi")
            )

        if vpn_first_storefront_bundles:
            compiled_sf = compile_bundle_rules(
                vpn_first_storefront_bundles,
                mode_map,
                running_map=expand_running_bundle_processes(vpn_first_storefront_bundles),
            )
            for key in ("direct_processes", "direct_path_regexes", "direct_domains", "pass_domains"):
                compiled[key] = list(dict.fromkeys([*compiled[key], *(compiled_sf.get(key) or ())]))

        # Build hard-exclusion sets for direct/pinned-direct processes & kernel anti-cheats.
        excluded_direct_procs_low: set[str] = {
            str(p or "").strip().lower()
            for p in (*compiled["direct_processes"], *KERNEL_ANTICHEAT_PROCESSES)
            if str(p or "").strip()
        }
        excluded_direct_regexes: set[str] = {
            str(rx or "").strip() for rx in compiled["direct_path_regexes"] if str(rx or "").strip()
        }
        for app in st.get_direct_apps():
            exe_name = Path(str(app.get("exe_path") or "").strip().replace("\\", "/")).name.lower()
            if exe_name:
                excluded_direct_procs_low.add(exe_name)
        for b in all_bundles:
            if b.id in pinned_direct_bundles:
                for p in b.processes:
                    if str(p or "").strip():
                        excluded_direct_procs_low.add(str(p).strip().lower())
                for rx in b.path_patterns:
                    if str(rx or "").strip():
                        excluded_direct_regexes.add(str(rx).strip())

        def _is_direct_excluded(proc_name: str, matched_bundle: Any | None = None) -> bool:
            low = str(proc_name or "").strip().lower()
            if low in excluded_direct_procs_low or low in KERNEL_ANTICHEAT_PROCESSES_LOW:
                return True
            if matched_bundle is not None:
                if matched_bundle.id in pinned_direct_bundles:
                    return True
                if any(str(p or "").strip().lower() in excluded_direct_procs_low for p in matched_bundle.processes):
                    return True
            return False

        return compiled

    def _compute_guard_exclusions(
        self,
        storage: Storage,
        net_key: str,
        decisions: list[Decision],
        guard: dict[str, Any],
        *,
        purge_conflicts: bool = False,
    ) -> tuple[list[Decision], list[str], list[str], list[str]]:
        """Shared Unlocker Guard exclusion filter (with pinned/SmartDNS exemptions) for live & full sync."""
        if not guard.get("enabled"):
            return decisions, [], [], []

        prot_doms = set(guard.get("domains") or ())
        if "hosts_domains" in guard:
            hosts_doms = {str(d).strip().lower() for d in (guard.get("hosts_domains") or ())}
        elif int(guard.get("hosts_domains_count") or 0) > 0:
            hosts_doms = {
                str(d).strip().lower()
                for d in (parse_windows_hosts_file(hosts_path=self.hosts_path).get("domains") or ())
            }
        else:
            hosts_doms = set()

        def _in_hosts(dom: str) -> bool:
            low_d = dom.lower()
            return any(low_d == hd or low_d.endswith("." + hd) for hd in hosts_doms)

        exempt_from_guard = {
            d.domain.lower()
            for d in decisions
            if (
                getattr(d, "pinned", False)
                or (
                    d.layer == "dns"
                    and isinstance(d.strategy_id, str)
                    and (
                        d.strategy_id.startswith("dns:")
                        or (d.strategy_id == "smartdns" and not _in_hosts(d.domain))
                    )
                )
            )
        }
        if purge_conflicts:
            conflict_keys = [
                (d.domain, d.protocol.value)
                for d in decisions
                if not getattr(d, "pinned", False)
                and d.domain.lower() not in exempt_from_guard
                and d.layer in ("dpi", "vpn")
                and any(d.domain.lower() == pd or d.domain.lower().endswith("." + pd) for pd in prot_doms)
            ]
            if conflict_keys and storage.delete_decisions(net_key, conflict_keys) > 0:
                decisions = storage.get_decisions(net_key, active_only=True)

        exclude_domains = [dom for dom in (guard.get("domains") or ()) if dom.lower() not in exempt_from_guard]
        exclude_ips = list(guard.get("proxy_ips") or ())
        extra_procs = list(guard.get("processes") or ())
        return decisions, exclude_domains, exclude_ips, extra_procs

    def get_app_groups_snapshot(
        self,
        *,
        storage: Storage | None = None,
        force: bool = False,
    ) -> list[dict[str, Any]]:
        """Return read-only structural app_groups enriched with live process running state."""
        now = time.monotonic()
        if not force and self._app_groups_cache is not None and (now - self._app_groups_cache_ts) < 3.0:
            return [dict(g) for g in self._app_groups_cache]

        running_exes: set[str] = set()
        running_names: set[str] = set()
        try:
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    info = proc.info or {}
                    p_name = str(info.get("name") or "").strip()
                    try:
                        p_exe = str(proc.exe() or "").strip()
                    except (psutil.Error, OSError):
                        p_exe = ""
                    if p_exe:
                        running_exes.add(normalize_exe_path(p_exe))
                    if p_name:
                        running_names.add(p_name.lower())
                except (psutil.Error, OSError):
                    continue
        except Exception:
            pass

        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            groups = self.app_graph.list_app_groups(st, running_exes=running_exes, running_names=running_names)
            self._app_groups_cache = [dict(g) for g in groups]
            self._app_groups_cache_ts = time.monotonic()
            return groups
        finally:
            if own_st:
                pass

    def set_app_route_mode(
        self,
        exe_path: str,
        route_mode: str,
        *,
        include_group: bool = True,
        defer_if_active: bool = True,
    ) -> dict[str, Any]:
        """Explicitly set an app (and its dynamic group) to one of APP_ROUTE_MODES and apply live rulesets."""
        clean_mode = str(route_mode or "auto").strip().lower()
        if clean_mode not in APP_ROUTE_MODES:
            raise ValueError(f"Unsupported app route_mode: {route_mode!r}")
        st = self._get_storage()
        try:
            updated = self.app_graph.set_route_mode(st, exe_path, clean_mode, include_group=include_group)
            try:
                from netdoctor.core.policy_engine import PolicyEngine

                pe = PolicyEngine(st)
                mode_to_action = {
                    "vpn": "vpn",
                    "tcp_vpn_udp_direct": "tcp_vpn",
                    "direct_dpi": "dpi",
                    "direct": "direct",
                }
                for u_exe in (updated or [exe_path]):
                    if clean_mode == "auto":
                        pe.delete_policy("app", u_exe, source="user")
                    else:
                        pe.upsert_policy(
                            "app",
                            u_exe,
                            mode_to_action.get(clean_mode, "auto"),
                            source="user",
                            meta={"exe_path": str(u_exe)},
                        )
            except Exception:  # noqa: BLE001
                pass
        finally:
            pass
        self._app_groups_cache = None
        self._app_groups_cache_ts = 0.0
        applied = self.trigger_apply_configs()
        self.sync_rulesets_live()
        try:
            self.clash_api.close_connections_for_targets_sync(processes=updated)
        except Exception:  # noqa: BLE001
            pass
        self.flush_windows_dns_cache()
        if _is_admin() and bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
            self.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=defer_if_active)
        return {"ok": True, "route_mode": clean_mode, "updated_exes": updated, "applied": applied}

    def _build_rulesets_payload(self, st: Storage, decisions: list[Any], **kwargs: Any) -> dict[str, Any]:
        """Single entry point for build_singbox_rulesets_payload so live sync and full apply never drift."""
        with self._lock:
            from netdoctor.orchestrators import VpnToDpiOffloadManager

            opts: dict[str, Any] = {}
            opts["offload_enabled"] = VpnToDpiOffloadManager.is_enabled(st)
            cdn_r = st.get_setting("routing_cdn_games_direct", "1").strip().lower()
            opts["cdn_games_direct"] = cdn_r not in ("0", "false", "no", "off")
            geo_r = st.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
            opts["geo_services_mode"] = geo_r if geo_r in ("auto_region", "always_vpn", "direct") else "auto_region"
            tg_r = st.get_setting("routing_telegram_route", "").strip().lower()
            opts["telegram_route"] = (
                "ws_proxy" if tg_r == "dpi" else (tg_r if tg_r in ("ws_proxy", "vpn", "direct") else None)
            )
            quic_r = st.get_setting("routing_quic_policy", "reject").strip().lower()
            opts["quic_policy"] = quic_r if quic_r in ("reject", "allow") else "reject"
            opts.update(kwargs)
            return build_singbox_rulesets_payload(decisions, **opts)
    def sync_rulesets_live(self, *, storage: Storage | None = None) -> dict[str, Any]:
        """Update served JSON rule-sets in-place without regenerating or restarting sing-box."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(st)
            decisions = st.get_decisions(net_key, active_only=True)
            raw_vpn = st.get_all_subscription_nodes()
            vpn_hosts, vpn_ips = extract_vpn_node_targets(raw_vpn)
            try:
                self.app_graph.set_excluded_targets(vpn_hosts, vpn_ips)
            except Exception:
                pass
            has_real_vpn = (
                st.get_setting("stack_mode", "hybrid").strip().lower() != "dpi_only"
                and has_usable_vpn_nodes([VpnNode(**n) for n in raw_vpn])
            )
            sb_decs = (
                decisions
                if has_real_vpn
                else [d for d in decisions if not (d.layer == "vpn" and not getattr(d, "pinned", False))]
            )
            byedpi_fallback = st.get_setting("byedpi_fallback", "0") == "1"
            guard = build_unlocker_protection_context(storage=st, hosts_path=self.hosts_path)
            _, guard_exclude_domains, _, _ = self._compute_guard_exclusions(
                st,
                net_key,
                sb_decs,
                guard,
                purge_conflicts=False,
            )
            bypass_domains = sorted({*guard_exclude_domains, *vpn_hosts, *_extract_subscription_hosts(st)})
            compiled = self._compile_dynamic_routing_rules(st, net_key, vpn_first=has_real_vpn)
            profile = st.get_network_profile(net_key)
            quic_blocked_doms = sorted(
                {
                    *get_quic_reject_domains(),
                    *QUIC_HOSTLIST_DOMAINS,
                    *(
                        d.domain.lower()
                        for d in sb_decs
                        if d.protocol == Protocol.QUIC and d.layer in ("dpi", "direct")
                    ),
                }
            )
            vpn_procs = sorted({*self.get_vpn_processes(st, net_key=net_key), *compiled["vpn_processes"]}, key=str.lower)
            telegram_mode = self.get_telegram_mode(st)
            dns_catalog_list = self._merge_dns_ping_cache(self.orchestrator.dns.get_all_dns_servers(st))
            smartdns_state = self._compute_smartdns_state(st, sb_decs, dns_catalog_list)
            dns_catalog_map = {s["id"]: s for s in dns_catalog_list}
            smartdns_eligible = list(get_geo_sensitive_domains() or AI_GEOBLOCK_DOMAINS)
            routing_mode = "vpn_first" if has_real_vpn else "no_vpn"
            effective_smartdns_avail = False if has_real_vpn else smartdns_state["available"]
            eff_country_cc = self.geo_region.get_effective_country(net_key, storage=st)
            routing_ai_route = st.get_setting("routing_ai_route", "vpn_ai").strip().lower() or "vpn_ai"
            stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            if stack_mode not in ("hybrid", "dpi_only"):
                stack_mode = "hybrid"
            health_map = st.get_vpn_node_health_map()
            hard_blocked_tags = {
                tag
                for tag, rec in health_map.items()
                if _is_tls_cert_error(str(rec.get("last_error") or ""))
            }
            quarantined_tags = {
                tag
                for tag, rec in health_map.items()
                if tag in hard_blocked_tags
                or str(rec.get("cb_state") or "").strip().lower() == "open"
            }
            geo_ru_tainted_tags = {
                tag for tag, rec in health_map.items() if is_egress_ru_tainted(rec)
            }
            usable_tags = {
                str(n.get("tag") or "").strip()
                for n in raw_vpn
                if bool(n.get("enabled", True)) and not is_placeholder_node(n) and str(n.get("tag") or "").strip()
            }
            has_clean_ai_vpn = bool(
                has_real_vpn
                and any(
                    tag not in quarantined_tags and tag not in hard_blocked_tags and tag not in geo_ru_tainted_tags
                    for tag in usable_tags
                )
            )
            payload = self._build_rulesets_payload(
                st,
                sb_decs,
                bypass_domains=bypass_domains,
                enable_byedpi=byedpi_fallback,
                smartdns_domains=smartdns_eligible,
                bundle_rules=compiled,
                quic_blocked_domains=quic_blocked_doms,
                vpn_processes=vpn_procs,
                telegram_mode=telegram_mode,
                dns_catalog=dns_catalog_map,
                smartdns_available=effective_smartdns_avail,
                has_usable_vpn=has_real_vpn,
                routing_mode=routing_mode,
                country_cc=eff_country_cc,
                ai_route=routing_ai_route,
                stack_mode=stack_mode,
                vpn_all_dead=bool(self._vpn_degraded_no_alive),
                has_clean_ai_vpn=has_clean_ai_vpn,
            )
        finally:
            if own_st:
                pass
        rules_dir = (self.configs_dir / "rules").resolve()
        _, hashes, changed_tags = write_singbox_rulesets_atomic(
            rules_dir,
            payload,
            prev_hashes=self._last_ruleset_file_hashes,
        )
        self._last_ruleset_file_hashes = hashes
        self._last_rulesets_payload_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        return {"ok": True, "tags": sorted(hashes.keys()), "changed_tags": changed_tags, "rules_dir": str(rules_dir)}

    # ---------------------------------------------------------------- DNS Catalog & Custom DNS

    def _compute_smartdns_state(
        self,
        storage: Storage,
        decisions: list[Decision],
        all_dns_servers: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Compute SmartDNS pool enablement, per-provider domain counts, and overall availability."""
        enabled = storage.get_setting("smartdns_enabled", "1") == "1"
        raw_disabled = storage.get_setting("smartdns_disabled_ids", "[]")
        parsed_disabled = _safe_json_loads(raw_disabled, list)
        disabled_ids = {str(x).strip() for x in parsed_disabled if str(x).strip()} if isinstance(parsed_disabled, list) else set()

        enabled_providers: list[dict[str, Any]] = []
        for s in all_dns_servers:
            if is_smartdns_server(s):
                sid = str(s.get("id") or "")
                is_pool_on = sid not in disabled_ids
                s["pool_enabled"] = is_pool_on
                if is_pool_on and not s.get("doh_broken"):
                    enabled_providers.append(s)

        enabled_ids = {str(s.get("id") or "") for s in enabled_providers}
        provider_domains: dict[str, set[str]] = {}
        for d in decisions:
            if d.status == "active" and d.layer == "dns" and isinstance(d.strategy_id, str) and d.strategy_id.startswith("smartdns:"):
                pid = d.strategy_id.split(":", 1)[1].strip()
                if pid in enabled_ids and d.domain:
                    provider_domains.setdefault(pid, set()).add(d.domain.strip().lower())

        has_verified_provider_decs = bool(provider_domains)
        probed_enabled = [s for s in enabled_providers if "alive" in s or "proxy_valid" in s]
        any_probed_ok = (not probed_enabled) or any(
            s.get("alive") is True and s.get("proxy_valid") is not False for s in probed_enabled
        )
        stack_mode = str(storage.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
        in_vpn_first = stack_mode not in ("dpi_only", "no_vpn") and storage.has_usable_vpn()
        available = (
            (not in_vpn_first)
            and enabled
            and bool(enabled_providers)
            and (self._smartdns_healthy is not False)
            and any_probed_ok
            and ((self._smartdns_healthy is True) or has_verified_provider_decs)
        )
        domains_count = sum(len(v) for v in provider_domains.values()) if (enabled and not in_vpn_first) else 0
        providers_count = (len(provider_domains) if provider_domains else len(enabled_providers)) if (enabled and not in_vpn_first) else 0
        return {
            "enabled": enabled,
            "active_in_mode": not in_vpn_first,
            "disabled_ids": disabled_ids,
            "enabled_providers": enabled_providers,
            "enabled_ids": enabled_ids,
            "available": available,
            "provider_domain_counts": {k: len(v) for k, v in provider_domains.items()},
            "summary": {
                "enabled": enabled,
                "providers_count": providers_count,
                "enabled_pool_count": len(enabled_providers) if enabled else 0,
                "domains_count": domains_count,
            },
        }

    def get_dns_catalog(self) -> dict[str, Any]:
        """Return all built-in + custom DNS servers, active selection, assigned domains, and categories."""
        storage = self._get_storage()
        try:
            servers = self.orchestrator.dns.get_all_dns_servers(storage)
            active = self.orchestrator.dns.get_active_dns(storage)
            net_key, _, _, _ = self._resolve_network_info(storage)
            base_dns = self.orchestrator.dns.get_base_dns(storage, net_key=net_key)
            decisions = storage.get_decisions(net_key, active_only=True)
            dns_mode = storage.get_setting("dns_selection_mode", "auto").strip().lower() or "auto"
            enriched = self._merge_dns_ping_cache(servers)
            smartdns_state = self._compute_smartdns_state(storage, decisions, enriched)
        finally:
            pass

        assigned_map: dict[str, list[str]] = {}
        for d in decisions:
            if d.layer == "dns" and isinstance(d.strategy_id, str):
                if d.strategy_id.startswith(("dns:", "smartdns:")):
                    did = d.strategy_id.split(":", 1)[1].strip()
                    if did:
                        assigned_map.setdefault(did, []).append(d.domain)

        for item in enriched:
            item["assigned_domains"] = sorted(set(assigned_map.get(str(item["id"]), [])))
        active_enriched = self._merge_dns_ping_cache([active])[0]
        active_enriched["assigned_domains"] = sorted(set(assigned_map.get(str(active_enriched["id"]), [])))
        base_enriched = self._merge_dns_ping_cache([base_dns])[0] if base_dns else None
        return {
            "active_dns_id": active_enriched["id"],
            "active_dns": active_enriched,
            "base_dns_id": str(base_enriched["id"]) if base_enriched else "",
            "base_dns": base_enriched,
            "dns_selection_mode": dns_mode,
            "smartdns_enabled": smartdns_state["enabled"],
            "smartdns_disabled_ids": sorted(smartdns_state["disabled_ids"]),
            "smartdns_summary": smartdns_state["summary"],
            "categories": list(DNS_CATEGORIES),
            "servers": enriched,
        }

    def get_base_dns(self, storage: Storage | None = None, net_key: str | None = None) -> dict[str, Any] | None:
        """Return currently configured base non-SmartDNS resolver for the active or specified network."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            nk = net_key or self._resolve_network_info(st)[0]
            return self.orchestrator.dns.get_base_dns(st, net_key=nk)
        finally:
            if own_st:
                pass

    def select_dns_server(self, dns_id: str, *, _selection_mode: str = "manual") -> dict[str, Any]:
        """Select a built-in or custom DNS server, persist it, and regenerate sing-box.json."""
        clean_id = dns_id.strip()
        storage = self._get_storage()
        try:
            servers = self.orchestrator.dns.get_all_dns_servers(storage)
            if clean_id == "smartdns":
                preferred_sd = (self._active_smartdns_id or storage.get_setting("active_smartdns_id", "")).strip()
                match = next((s for s in servers if s["id"] == preferred_sd), None)
                if match is None:
                    match = next((s for s in servers if is_smartdns_server(s)), None)
                if match is not None:
                    clean_id = str(match["id"])
            else:
                match = next((s for s in servers if s["id"] == clean_id), None)
            if match is None:
                raise ValueError(f"Unknown DNS server ID: {clean_id}")
            is_ai_cat = is_smartdns_server(match)
            if is_ai_cat:
                storage.set_setting("active_smartdns_id", clean_id)
            else:
                storage.set_setting("active_dns_id", clean_id)
                storage.set_setting("dns_selection_mode", _selection_mode)
                net_key, _, _, _ = self._resolve_network_info(storage)
                storage.set_setting(f"base_dns_id:{net_key}", clean_id)
        finally:
            pass

        self.trigger_apply_configs()
        reload_res = self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        item = dict(self._merge_dns_ping_cache([match])[0])
        if not is_ai_cat:
            item["dns_selection_mode"] = _selection_mode
        item["reload"] = reload_res
        if reload_res.get("requires_admin"):
            item["requires_admin"] = True
            item["reload_warning"] = reload_res.get("error", "")
        return item

    def add_custom_dns(
        self,
        name: str,
        ip: str,
        description: str = "",
        doh_url: str = "",
    ) -> dict[str, Any]:
        """Validate and store a custom DNS server, select it as active, and regenerate configs."""
        clean_name = name.strip()
        clean_ip = ip.strip()
        clean_doh = doh_url.strip()
        if not clean_name:
            raise ValueError("Введите название DNS-сервера")
        if not clean_ip:
            raise ValueError("Введите IP-адрес DNS-сервера")
        if not is_ip_address(clean_ip):
            raise ValueError(f"Некорректный IP-адрес DNS: {clean_ip}")

        if clean_doh and not clean_doh.startswith("https://"):
            # Only https:// DoH URLs are valid for sing-box DoH; treat anything else as description if empty
            if not description and not clean_doh.startswith(("tls://", "http://")):
                description = clean_doh
            clean_doh = ""

        slug = re.sub(r"[^a-z0-9]+", "_", clean_name.lower()).strip("_") or "dns"
        dns_id = f"custom_{slug}_{int(time.time() * 1000) % 100000}"
        badges = ["Свой", "DoH"] if clean_doh else ["Свой", "DNS"]

        storage = self._get_storage()
        try:
            saved = storage.save_custom_dns(
                {
                    "id": dns_id,
                    "name": clean_name,
                    "ip": clean_ip,
                    "doh_url": clean_doh,
                    "description": description.strip() or "Пользовательский DNS",
                    "category": "custom",
                    "badges": badges,
                }
            )
            storage.set_setting("active_dns_id", saved["id"])
        finally:
            pass

        self.trigger_apply_configs()
        self._reload_running_services(singbox=True)
        return saved

    def remove_custom_dns(self, dns_id: str) -> bool:
        """Delete a user-defined custom DNS server and revert active DNS to Cloudflare if needed."""
        storage = self._get_storage()
        try:
            deleted = storage.delete_custom_dns(dns_id)
            if deleted and storage.get_setting("active_dns_id", "cloudflare") == dns_id:
                storage.set_setting("active_dns_id", "cloudflare")
        finally:
            pass
        if deleted:
            self.trigger_apply_configs()
            self._reload_running_services(singbox=True)
        return deleted

    def ping_dns_catalog(self, category: str | None = None) -> list[dict[str, Any]]:
        """Concurrently measure latency across all (or category-filtered) DNS servers and cache pings."""
        storage = self._get_storage()
        try:
            all_servers = self.orchestrator.dns.get_all_dns_servers(storage)
        finally:
            pass

        targets = [s for s in all_servers if not category or s.get("category") == category]
        probed = _run_coro_sync(self.orchestrator.dns.probe_dns_catalog(targets))
        with self._lock:
            for p in probed:
                self._cached_dns_pings[str(p["id"])] = p
        return self._merge_dns_ping_cache(all_servers)

    def auto_select_best_dns(self, category: str = "uncommon") -> dict[str, Any]:
        """Ping candidate DNS servers in a category and activate the lowest-latency healthy server."""
        all_probed = self.ping_dns_catalog(category=category)
        candidates = [
            s
            for s in all_probed
            if s.get("category") == category and s.get("alive") and not s.get("doh_broken")
        ]
        if not candidates:
            candidates = [s for s in all_probed if s.get("category") == category and s.get("alive")]
        if not candidates:
            candidates = [s for s in all_probed if s.get("category") == category]
        candidates.sort(key=lambda s: s["ping_ms"] if s.get("ping_ms") is not None else 99999.0)
        best = candidates[0] if candidates else all_probed[0]
        sel_mode = "manual" if is_filtered_dns_server(best) else "auto"
        selected = self.select_dns_server(best["id"], _selection_mode=sel_mode)
        selected["ping_ms"] = best.get("ping_ms")
        selected["alive"] = best.get("alive")
        return selected

    def roll_base_dns_sync(self, category: str | None = None) -> dict[str, Any]:
        """Probe ordinary non-SmartDNS resolvers via real DoH/DNS resolution and apply the fastest working one."""
        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            if category is not None:
                roll_res = _run_coro_sync(self.orchestrator.dns.roll_base_dns(storage, category=category))
            else:
                roll_res = _run_coro_sync(self.orchestrator.dns.roll_base_dns(storage))
            selected = roll_res.get("selected")
            active_dns = self.orchestrator.dns.get_active_dns(storage)
            active_is_smart = str(active_dns.get("category") or "").strip().lower() == "ai_bypass"
            dns_mode = storage.get_setting("dns_selection_mode", "auto").strip().lower() or "auto"
            with self._lock:
                for item in (roll_res.get("all_results") or roll_res.get("results") or []):
                    srv = item.get("server")
                    sid = str(item.get("dns_id") or (srv.get("id") if isinstance(srv, dict) else "") or "")
                    if sid and isinstance(srv, dict):
                        cached = dict(srv)
                        cached["alive"] = bool(item.get("ok"))
                        cached["ping_ms"] = item.get("rtt_ms")
                        self._cached_dns_pings[sid] = cached
                if selected is not None:
                    self._cached_dns_pings[str(selected["id"])] = dict(selected)
            if selected is not None and dns_mode != "manual":
                sel_id = str(selected["id"])
                storage.set_setting(f"base_dns_id:{net_key}", sel_id)
                storage.set_setting("dns_selection_mode", "auto")
                if not active_is_smart:
                    storage.set_setting("active_dns_id", sel_id)
        finally:
            pass

        if not selected:
            return {
                "ok": False,
                "selected": None,
                "active_dns": active_dns,
                "dns_selection_mode": dns_mode,
                "tested": int(roll_res.get("tested") or 0),
                "alive": 0,
                "mode": "smartdns_split" if active_is_smart else "general",
                "error": "Ни один обычный DNS-сервер не ответил в текущей сети",
            }

        self.trigger_apply_configs()
        self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        effective_selected = active_dns if (dns_mode == "manual" and not active_is_smart) else selected
        return {
            "ok": True,
            "selected": effective_selected,
            "active_dns": active_dns,
            "dns_selection_mode": dns_mode,
            "tested": int(roll_res.get("tested") or 0),
            "alive": int(roll_res.get("alive") or 0),
            "mode": "smartdns_split" if active_is_smart else "general",
            "network_key": net_key,
        }

    def roll_dns_for_domain_sync(self, domain: str) -> dict[str, Any]:
        """Roll all relevant bypass DNS servers for a specific domain, save best DNS decision, and apply configs."""
        clean_domain = domain.strip().lower()
        if not clean_domain:
            raise ValueError("Введите адрес сайта для подбора DNS")

        async def _roll() -> Decision:
            net = await detect_network_fingerprint(timeout=2.0)
            storage = self._get_storage()
            try:
                net_key = storage.upsert_network(net)
                decision = await self.orchestrator.dns.roll_dns_for_domain(
                    clean_domain,
                    network_key=net_key,
                    storage=storage,
                )
                storage.save_decision(decision)
                return decision
            finally:
                pass

        decision = _run_coro_sync(_roll())
        self.trigger_apply_configs()
        self._reload_running_services(winws2=False, singbox=True, domain_only=True)
        dns_id = (decision.strategy_id or "").split(":", 1)[-1]
        cat = self.get_dns_catalog()
        srv = next((s for s in cat["servers"] if s["id"] == dns_id), None)
        return {
            "decision": decision.model_dump(mode="json"),
            "dns_id": dns_id,
            "dns_server": srv,
        }

    def benchmark_dns_servers(self, ids: list[str] | None = None) -> list[dict[str, Any]]:
        """Probe selected (or all) DNS servers in parallel and cache integer ping_ms values."""
        storage = self._get_storage()
        try:
            all_servers = self.orchestrator.dns.get_all_dns_servers(storage)
        finally:
            pass
        clean_ids = {str(x).strip() for x in (ids or []) if str(x).strip()}
        targets = [s for s in all_servers if not clean_ids or str(s.get("id") or "") in clean_ids]
        if targets:
            probed = _run_coro_sync(self.orchestrator.dns.probe_dns_catalog(targets))
            with self._lock:
                for p in probed:
                    if isinstance(p.get("ping_ms"), (int, float)):
                        p["ping_ms"] = int(round(float(p["ping_ms"])))
                    self._cached_dns_pings[str(p["id"])] = p
        return self._merge_dns_ping_cache(all_servers)

    def auto_pick_dns_profile(self, profile: str = "fast") -> dict[str, Any]:
        """Benchmark candidate DoH servers for 'fast' or 'adblock' profile and apply the fastest alive one."""
        eff_profile = "adblock" if str(profile or "").strip().lower() == "adblock" else "fast"
        storage = self._get_storage()
        try:
            all_servers = self.orchestrator.dns.get_all_dns_servers(storage)
            net_key, _, _, _ = self._resolve_network_info(storage)
        finally:
            pass

        standard = [
            s
            for s in all_servers
            if not is_smartdns_server(s)
            and str(s.get("category") or "").strip().lower() != "custom"
            and str(s.get("doh_url") or "").strip().startswith("https://")
            and not s.get("doh_broken")
        ]
        if eff_profile == "adblock":
            preferred_order = ("adguard", "controld_adblock", "nextdns", "adguard_family")
            targets = [s for s in standard if is_filtered_dns_server(s) and str(s.get("id") or "") not in ("bizone", "opendns", "cf_security", "dns4eu_protective")]
            if not targets:
                targets = [s for s in standard if is_filtered_dns_server(s)]
            fallback_id = "adguard"
            target_mode = "auto_adblock"
        else:
            preferred_order = ("cloudflare", "quad9", "google", "controld_free", "dns4eu", "gcore")
            targets = [s for s in standard if not is_filtered_dns_server(s)]
            fallback_id = "cloudflare"
            target_mode = "auto_fast"

        probed = _run_coro_sync(self.orchestrator.dns.probe_dns_catalog(targets)) if targets else []
        with self._lock:
            for p in probed:
                if isinstance(p.get("ping_ms"), (int, float)):
                    p["ping_ms"] = int(round(float(p["ping_ms"])))
                self._cached_dns_pings[str(p["id"])] = p

        def _sort_key(srv: dict[str, Any]) -> tuple[int, float, int, str]:
            sid = str(srv.get("id") or "")
            is_alive = 0 if srv.get("alive") is True else 1
            ping = float(srv["ping_ms"]) if isinstance(srv.get("ping_ms"), (int, float)) else 99999.0
            pref_idx = preferred_order.index(sid) if sid in preferred_order else 99
            return (is_alive, ping, pref_idx, sid)

        alive_cands = [p for p in probed if p.get("alive") is True]
        ranked = sorted(alive_cands or probed, key=_sort_key)
        best = ranked[0] if ranked else next((s for s in standard if str(s.get("id") or "") == fallback_id), None)
        if best is None:
            best = {"id": fallback_id, "name": fallback_id, "ping_ms": None, "alive": False}

        sel_id = str(best.get("id") or fallback_id)
        storage = self._get_storage()
        try:
            storage.set_setting("active_dns_id", sel_id)
            storage.set_setting(f"base_dns_id:{net_key}", sel_id)
            storage.set_setting("dns_selection_mode", target_mode)
        finally:
            pass

        self.trigger_apply_configs()
        self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        return {
            "ok": True,
            "profile": eff_profile,
            "dns_selection_mode": target_mode,
            "selected": best,
            "tested": len(targets),
            "alive": len(alive_cands),
        }

    def set_dns_selection_mode(self, mode: str) -> dict[str, Any]:
        """Switch DoH selection mode between 'auto_fast', 'auto_adblock', and 'manual'."""
        raw = str(mode or "").strip().lower()
        if raw == "auto_adblock":
            return self.auto_pick_dns_profile("adblock")
        if raw in ("auto_fast", "auto"):
            return self.auto_pick_dns_profile("fast")
        clean_mode = "manual"
        storage = self._get_storage()
        try:
            storage.set_setting("dns_selection_mode", clean_mode)
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        return {"ok": True, "dns_selection_mode": clean_mode, "applied": applied, "reload": reload_res}

    def schedule_first_run_dns_pick(self, *, on_done: Any | None = None) -> bool:
        """Run one-shot background DNS auto-pick on fresh installs when auto_fast/auto_adblock is active."""
        with self._lock:
            if getattr(self, "_first_run_dns_started", False):
                return False
            storage = self._get_storage()
            try:
                if storage.get_setting("dns_first_run_picked", "") == "1":
                    return False
                raw_mode = storage.get_setting("dns_selection_mode", "auto_fast").strip().lower()
                if raw_mode == "auto":
                    adblock_on = storage.get_setting("dns_adblock_enabled", "0") == "1"
                    raw_mode = "auto_adblock" if adblock_on else "auto_fast"
                if raw_mode not in ("auto_fast", "auto_adblock"):
                    return False
            finally:
                pass
            self._first_run_dns_started = True

        profile = "adblock" if raw_mode == "auto_adblock" else "fast"

        def _worker() -> None:
            try:
                self.auto_pick_dns_profile(profile=profile)
                st = self._get_storage()
                try:
                    st.set_setting("dns_first_run_picked", "1")
                finally:
                    pass
                logger.info("First-run DNS auto-pick completed (profile=%s)", profile)
                if callable(on_done):
                    on_done()
            except Exception as exc:  # noqa: BLE001
                logger.warning("First-run DNS auto-pick failed (profile=%s): %s", profile, exc)

        threading.Thread(target=_worker, name="netdoctor-first-run-dns", daemon=True).start()
        return True

    def set_smartdns_enabled(self, enabled: bool) -> dict[str, Any]:
        """Globally enable or disable using the SmartDNS pool before VPN fallback."""
        storage = self._get_storage()
        try:
            storage.set_setting("smartdns_enabled", "1" if enabled else "0")
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        return {"ok": True, "smartdns_enabled": bool(enabled), "applied": applied, "reload": reload_res}

    def set_smartdns_provider_enabled(self, provider_id: str, enabled: bool) -> dict[str, Any]:
        """Include or exclude an individual SmartDNS provider from the active pool."""
        pid = str(provider_id or "").strip()
        if not pid:
            raise ValueError("Missing SmartDNS provider_id")
        storage = self._get_storage()
        try:
            raw = storage.get_setting("smartdns_disabled_ids", "[]")
            parsed = _safe_json_loads(raw, list)
            disabled = {str(x).strip() for x in parsed if str(x).strip()} if isinstance(parsed, list) else set()
            if enabled:
                disabled.discard(pid)
            else:
                disabled.add(pid)
            storage.set_setting("smartdns_disabled_ids", json.dumps(sorted(disabled)))
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(singbox=True)
        self.flush_windows_dns_cache()
        return {
            "ok": True,
            "provider_id": pid,
            "enabled": bool(enabled),
            "smartdns_disabled_ids": sorted(disabled),
            "applied": applied,
            "reload": reload_res,
        }

    def check_and_failover_smartdns_sync(
        self,
        *,
        force: bool = False,
        probe_fn: Any = None,
        min_interval_sec: float = 120.0,
    ) -> dict[str, Any]:
        """Validate SmartDNS pool with live proxy checks and fail over to next SmartDNS or `vpn-select`."""
        now = time.monotonic()
        if not force and self._smartdns_healthy is not None and (now - self._last_smartdns_check_ts) < min_interval_sec:
            return {
                "checked": False,
                "ok": bool(self._smartdns_healthy),
                "active_id": self._active_smartdns_id,
                "fallback_to_vpn": not bool(self._smartdns_healthy),
                "changed": False,
            }

        prev_healthy = self._smartdns_healthy
        prev_active = self._active_smartdns_id
        decisions_changed = False
        # Only run SmartDNS checks in No-VPN mode; in VPN-first mode DNS goes via dns-vpn (detour: vpn-select).
        st = self._get_storage()
        try:
            sm_now = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            if sm_now != "dpi_only" and st.has_usable_vpn():
                return {
                    "checked": False,
                    "skipped": "vpn_first_mode",
                    "ok": False,
                    "active_id": None,
                    "fallback_to_vpn": False,
                    "changed": False,
                }
            res = _run_coro_sync(
                self.orchestrator.dns.validate_and_select_smartdns(
                    storage=st,
                    probe_fn=probe_fn,
                )
            )
            all_srvs = {s["id"]: s for s in self.orchestrator.dns.get_all_dns_servers(st)}
            if st.has_usable_vpn() or sm_now == "dpi_only":
                net_key = self._resolve_network_info(st)[0]
                if net_key:
                    existing_decs = st.get_decisions(net_key, active_only=False)
                    pinned_tls = {
                        d.domain.strip().lower()
                        for d in existing_decs
                        if d.protocol == Protocol.TLS and getattr(d, "pinned", False)
                    }
                    cur_active_tls = {
                        d.domain.strip().lower(): d
                        for d in existing_decs
                        if d.protocol == Protocol.TLS and d.status == "active"
                    }
                    if sm_now != "dpi_only" and st.has_usable_vpn():
                        for dom in res.get("failed_domains") or ():
                            clean_d = str(dom or "").strip().lower()
                            if not clean_d or clean_d in pinned_tls:
                                continue
                            cur = cur_active_tls.get(clean_d)
                            if cur is None or cur.layer != "vpn" or cur.strategy_id != "vpn-select":
                                st.save_decision(
                                    Decision(
                                        network_key=net_key,
                                        domain=clean_d,
                                        protocol=Protocol.TLS,
                                        layer="vpn",
                                        strategy_id="vpn-select",
                                        status="active",
                                        consecutive_fails=0,
                                    )
                                )
                                decisions_changed = True
                    domain_providers = res.get("domain_providers") or {}
                    provider_rtts = res.get("provider_rtts") or {}
                    for dom in res.get("passed_domains") or ():
                        clean_d = str(dom or "").strip().lower()
                        if not clean_d or clean_d in pinned_tls:
                            continue
                        prov_id = str(domain_providers.get(clean_d) or res.get("active_id") or "").strip()
                        target_sid = f"smartdns:{prov_id}" if prov_id else "smartdns"
                        cur = cur_active_tls.get(clean_d)
                        if cur is None or cur.layer != "dns" or cur.strategy_id != target_sid:
                            st.save_decision(
                                Decision(
                                    network_key=net_key,
                                    domain=clean_d,
                                    protocol=Protocol.TLS,
                                    layer="dns",
                                    strategy_id=target_sid,
                                    status="active",
                                    consecutive_fails=0,
                                    ttfb_ms=provider_rtts.get(prov_id) if prov_id in provider_rtts else res.get("rtt_ms"),
                                )
                            )
                            decisions_changed = True
        finally:
            pass

        new_healthy = bool(res.get("ok"))
        new_active = str(res.get("active_id") or "").strip() or None
        with self._lock:
            for item in res.get("results") or []:
                sid = str(item.get("dns_id") or "").strip()
                if sid and sid in all_srvs:
                    cached = dict(all_srvs[sid])
                    cached["alive"] = bool(item.get("ok"))
                    cached["proxy_valid"] = bool(item.get("proxy_valid", item.get("ok")))
                    cached["ping_ms"] = item.get("rtt_ms")
                    self._cached_dns_pings[sid] = cached
            self._smartdns_healthy = new_healthy
            self._active_smartdns_id = new_active
            self._last_smartdns_check_ts = time.monotonic()

        changed = (prev_healthy is not new_healthy) or (prev_active != new_active) or decisions_changed
        applied = None
        reload_res = None
        if changed:
            sb_running = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
            if sb_running:
                self.sync_rulesets_live()
            else:
                applied = self.trigger_apply_configs(allow_live_xray_port_change=False)
            self.flush_windows_dns_cache()
            # Never restart running sing-box TUN on SmartDNS failover tick; live failover uses local fsnotify rule_sets.
            reload_res = {"ok": True, "reloaded": False, "skipped": "ruleset_live"}

        return {
            "checked": True,
            "ok": new_healthy,
            "active_id": new_active,
            "rtt_ms": res.get("rtt_ms"),
            "fallback_to_vpn": bool(res.get("fallback_to_vpn")),
            "passed_domains": list(res.get("passed_domains") or []),
            "failed_domains": list(res.get("failed_domains") or []),
            "changed": changed,
            "applied": applied,
            "reload": reload_res,
            "results": res.get("results") or [],
        }

    # ---------------------------------------------------------------- Everyday UX Helpers

    def set_game_filter(self, enabled: bool) -> dict[str, Any]:
        """Persist Game Filter setting (ports 1024-65535 for Discord voice & games) and rebuild configs."""
        storage = self._get_storage()
        try:
            storage.set_setting("game_filter", "1" if enabled else "0")
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(winws2=True, singbox=True)
        out: dict[str, Any] = {"game_filter": bool(enabled), "applied": applied, "reload": reload_res}
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def apply_service_preset(self, preset_id: str) -> dict[str, Any]:
        """One-click everyday preset: rolls per-domain DNS for AI or configures DPI/DNS strategies for a service."""
        catalog_presets = get_service_presets()
        preset = SERVICE_PRESETS.get(preset_id) or catalog_presets.get(preset_id)
        if preset is None:
            raise ValueError(f"Unknown service preset: {preset_id}")

        if preset.get("enable_game_filter"):
            storage = self._get_storage()
            try:
                storage.set_setting("game_filter", "1")
            finally:
                pass

        selected_dns: dict[str, Any] | None = None
        if preset_id == "ai":
            # Probe SmartDNS pool with differential checks and assign per-provider decisions or VPN fallback
            ai_domains = list(preset.get("domains") or get_geo_seed_domains())
            res = self.check_and_failover_smartdns_sync(force=True)
            probed = self.ping_dns_catalog(category="ai_bypass")
            alive_ai = [s for s in probed if s.get("category") == "ai_bypass" and s.get("alive")]
            if alive_ai:
                alive_ai.sort(key=lambda s: s["ping_ms"] if s.get("ping_ms") is not None else 99999.0)
                selected_dns = alive_ai[0]
            else:
                selected_dns = next(
                    (s for s in probed if s["id"] == preset["recommended_dns"]),
                    probed[0] if probed else None,
                )
            return {
                "preset": preset,
                "domains": ai_domains,
                "rows_count": len(res.get("passed_domains") or ai_domains),
                "selected_dns": selected_dns,
                "smartdns_check": res,
            }

        if preset.get("recommended_dns"):
            selected_dns = self.select_dns_server(str(preset["recommended_dns"]))

        rows = self.run_diag_sync(domains=list(preset["domains"]))
        self._reload_running_services(
            winws2=bool(preset.get("enable_game_filter")),
            singbox=True,
            domain_only=not bool(preset.get("enable_game_filter")),
        )

        return {
            "preset": preset,
            "domains": list(preset["domains"]),
            "rows_count": len(rows),
            "selected_dns": selected_dns,
        }

    def set_unlocker_exclusions(self, raw_text: str, enabled: bool = True) -> dict[str, Any]:
        """Save Unlocker Guard toggle + custom process/domain/IP exclusions and rebuild configs cleanly."""
        storage = self._get_storage()
        try:
            storage.set_setting("unlocker_guard", "1" if enabled else "0")
            storage.set_setting("unlocker_exclusions", raw_text.strip())
            guard = build_unlocker_protection_context(storage=storage, hosts_path=self.hosts_path)
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(winws2=True, singbox=True)
        out: dict[str, Any] = {"guard": guard, "applied": applied, "reload": reload_res}
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def get_vpn_processes(
        self,
        storage: Storage | None = None,
        net_key: str | None = None,
    ) -> list[str]:
        """Return list of `.exe` processes forced through `vpn-select` for the active or specified network."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            nk = net_key or self._resolve_network_info(st)[0]
            per_net = st.get_setting(f"vpn_processes:{nk}", None)
            raw = per_net if per_net is not None else st.get_setting("vpn_processes", "")
            return _sanitize_vpn_processes(parse_process_list(raw))
        finally:
            if own_st:
                pass

    def set_vpn_processes(
        self,
        raw_text: str,
        *,
        net_key: str | None = None,
    ) -> dict[str, Any]:
        """Persist `.exe` names routed via VPN for the current network, rebuild configs, and reload sing-box."""
        procs = _sanitize_vpn_processes(parse_process_list(raw_text))
        storage = self._get_storage()
        try:
            nk = net_key or self._resolve_network_info(storage)[0]
            prev = self.get_vpn_processes(storage, net_key=nk)
            prev_low = {p.lower() for p in prev}
            new_low = {p.lower() for p in procs}
            with self.orchestrator.monitor._lock:
                self.orchestrator.monitor._manual_vpn_proc_optout.update(prev_low - new_low)
                self.orchestrator.monitor._manual_vpn_proc_optout.difference_update(new_low)
            storage.set_setting(f"vpn_processes:{nk}", ", ".join(procs))
            # Keep AppBundle modes synchronized so bundle direct_* rules never contradict vpn_processes
            bundles = load_bundles(self.bundles_path, storage=storage)
            bundle_modes = storage.get_bundle_modes(nk)
            for p_added in new_low - prev_low:
                matched = match_process_to_bundle(p_added, bundles)
                if matched is not None:
                    storage.set_bundle_mode(nk, matched.id, "vpn")
            for p_removed in prev_low - new_low:
                matched = match_process_to_bundle(p_removed, bundles)
                if matched is not None:
                    b_procs_low = {bp.lower() for bp in matched.processes}
                    cur_mode = str((bundle_modes.get(matched.id) or {}).get("mode") or matched.default_mode)
                    if cur_mode == "vpn" and not (b_procs_low & new_low):
                        storage.set_bundle_mode(nk, matched.id, "direct_dpi")
        finally:
            pass
        applied = self.trigger_apply_configs()
        self.sync_rulesets_live()
        reload_res = self._reload_running_services(singbox=True)
        out: dict[str, Any] = {"vpn_processes": procs, "network_key": nk, "applied": applied, "reload": reload_res}
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def add_vpn_process(
        self,
        proc_name: str,
        *,
        net_key: str | None = None,
        apply: bool = False,
    ) -> list[str]:
        """Ensure `proc_name` is included in per-network `vpn_processes` (clear manual opt-out)."""
        parsed = parse_process_list(proc_name)
        if not parsed:
            return self.get_vpn_processes(net_key=net_key)
        clean = parsed[0]
        storage = self._get_storage()
        try:
            nk = net_key or self._resolve_network_info(storage)[0]
            cur = self.get_vpn_processes(storage, net_key=nk)
            if all(p.lower() != clean.lower() for p in cur):
                cur.append(clean)
                storage.set_setting(f"vpn_processes:{nk}", ", ".join(cur))
            with self.orchestrator.monitor._lock:
                self.orchestrator.monitor._manual_vpn_proc_optout.discard(clean.lower())
        finally:
            pass
        if apply:
            self.trigger_apply_configs()
            self._reload_running_services(singbox=True)
        return cur

    def toggle_vpn_process(self, proc_name: str) -> dict[str, Any]:
        """Toggle whether a process `.exe` routes via `vpn-select` in the active network."""
        parsed = parse_process_list(proc_name)
        if not parsed:
            raise ValueError("Не указано имя процесса (.exe)")
        clean = parsed[0]
        cur = self.get_vpn_processes()
        low = clean.lower()
        enabled_now = not any(p.lower() == low for p in cur)
        updated = [*cur, clean] if enabled_now else [p for p in cur if p.lower() != low]
        res = self.set_vpn_processes(", ".join(updated))
        return {
            "enabled": enabled_now,
            "process": clean,
            "vpn_processes": res["vpn_processes"],
            "network_key": res["network_key"],
            "applied": res["applied"],
        }

    def get_auto_heal_enabled(self, storage: Storage | None = None) -> bool:
        """Return True if Live-Radar real-time auto-heal is enabled."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            return st.get_setting("auto_heal_enabled", "1") != "0"
        finally:
            if own_st:
                pass

    def set_auto_heal_enabled(self, enabled: bool) -> dict[str, Any]:
        """Persist Live-Radar auto-heal toggle state across restarts."""
        storage = self._get_storage()
        try:
            storage.set_setting("auto_heal_enabled", "1" if enabled else "0")
        finally:
            pass
        return {"auto_heal_enabled": bool(enabled)}

    def flush_windows_dns_cache(self) -> dict[str, Any]:
        """Best-effort OS DNS resolver cache flush via dnsapi.DnsFlushResolverCache."""
        from netdoctor.core.policy_engine import flush_windows_dns_cache as _flush_dns

        ok = bool(_flush_dns())
        return {"ok": ok, "output": "DNS cache flushed" if ok else "DNS cache flush unavailable"}

    def cleanup_stale_db_rules(self) -> dict[str, Any]:
        """Remove stale unpinned direct/rDNS decisions for the active network and rebuild configs."""
        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            removed = storage.cleanup_stale_decisions(net_key)
        finally:
            pass
        applied = self.trigger_apply_configs()
        self._reload_running_services(winws2=False, singbox=True, domain_only=True)
        return {"ok": True, "removed": removed, "network_key": net_key, "applied": applied}

    def auto_tune_all_sync(
        self,
        *,
        domains: list[str] | None = None,
        timeout: float = 2.0,
    ) -> dict[str, Any]:
        """One-click full-stack recovery & tuning: reset broken state, pick best DoH DNS, re-probe VPN, re-diagnose core domains, reload & test."""
        target_domains = list(domains or get_auto_tune_seed_domains())
        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            reset = storage.reset_unhealthy_state(net_key)
            roll_res = _run_coro_sync(self.orchestrator.dns.roll_base_dns(storage, timeout=timeout))
            selected_dns = roll_res.get("selected")
            active_dns = self.orchestrator.dns.get_active_dns(storage)
            active_is_smart = str(active_dns.get("category") or "").strip().lower() == "ai_bypass"
            active_is_weak_non_doh = (
                not str(active_dns.get("doh_url") or "").strip().startswith("https://")
                or bool(active_dns.get("doh_broken"))
            )
            with self._lock:
                for item in (roll_res.get("all_results") or roll_res.get("results") or []):
                    srv = item.get("server")
                    sid = str(item.get("dns_id") or (srv.get("id") if isinstance(srv, dict) else "") or "")
                    if sid and isinstance(srv, dict):
                        cached = dict(srv)
                        cached["alive"] = bool(item.get("ok"))
                        cached["ping_ms"] = item.get("rtt_ms")
                        self._cached_dns_pings[sid] = cached
                if selected_dns is not None:
                    self._cached_dns_pings[str(selected_dns["id"])] = dict(selected_dns)
            if selected_dns is not None:
                sel_id = str(selected_dns["id"])
                storage.set_setting(f"base_dns_id:{net_key}", sel_id)
                storage.set_setting("dns_selection_mode", "auto")
                if (not active_is_smart) or active_is_weak_non_doh or is_filtered_dns_server(active_dns):
                    storage.set_setting("active_dns_id", sel_id)
            has_vpn_nodes = bool(storage.get_all_subscription_nodes())
        finally:
            pass

        vpn_alive = 0
        vpn_best: str | None = None
        if has_vpn_nodes:
            try:
                probed_vpn = self.probe_all_vpn_nodes()
                alive_vpn = [n for n in probed_vpn if n.get("alive") and not n.get("is_placeholder")]
                vpn_alive = len(alive_vpn)
                if alive_vpn:
                    vpn_best = str(alive_vpn[0].get("tag") or "") or None
            except Exception:  # noqa: BLE001
                pass

        diag_rows = self.run_diag_sync(domains=target_domains, live_eval=True, timeout=timeout, budget="interactive")
        self.flush_windows_dns_cache()

        proc_state = self._collect_processes_state()
        conn_report: dict[str, Any] | None = None
        if _is_winws_running(proc_state) or (proc_state.get("sing-box") or {}).get("running"):
            conn_report = self.run_connectivity_tests(
                include_key_services=True,
                include_picked_domains=False,
                timeout=min(timeout + 1.0, 3.0),
            )
            failing_doms = list(
                dict.fromkeys(
                    str(r.get("domain") or "").strip().lower()
                    for r in (conn_report.get("results") or [])
                    if not r.get("ok") and str(r.get("domain") or "").strip()
                )
            )
            if failing_doms:
                for fail_dom in failing_doms[:4]:
                    try:
                        self.find_best_bypass_for_domain(fail_dom, timeout=min(timeout + 1.0, 3.0), budget="interactive")
                    except Exception:  # noqa: BLE001
                        pass
                conn_report = self.run_connectivity_tests(
                    include_key_services=True,
                    include_picked_domains=False,
                    timeout=min(timeout + 1.0, 3.0),
                )

        return {
            "ok": True,
            "network_key": net_key,
            "reset": reset,
            "base_dns": selected_dns,
            "vpn_alive": vpn_alive,
            "vpn_best": vpn_best,
            "diagnosed_count": len(diag_rows),
            "connectivity": conn_report,
        }

    def get_domain_rows(self, net_key: str | None = None) -> list[dict[str, Any]]:
        """Query decisions joined with verdicts and strategies for the active or specified network."""
        storage = self._get_storage()
        try:
            resolved_key, _, _, _ = self._resolve_network_info(storage, net_key=net_key)
            return self._query_domain_rows(storage, resolved_key)
        finally:
            pass

    def get_strategies_catalog(self, protocol: str | None = None) -> list[dict[str, Any]]:
        """Return all strategies from Storage (seeded with DEFAULT_STRATEGIES), optionally filtered by protocol."""
        proto_filter: Protocol | None = None
        if protocol is not None and str(protocol).strip() and str(protocol).strip().lower() != "all":
            proto_filter = protocol if isinstance(protocol, Protocol) else Protocol(str(protocol).strip().lower())

        storage = self._get_storage()
        try:
            self._seed_default_strategies(storage)
            strategies = storage.get_strategies(proto_filter)
        finally:
            pass
        return [s.model_dump(mode="json") for s in strategies]

    def _sync_atomic_cluster_decisions(
        self,
        storage: Storage,
        net_key: str,
        dom: str,
        layer: str,
        strategy_id: str | None,
        pinned: bool,
        *,
        fallback_strategies: list[str] | None = None,
        stream_probe_host: str | None = None,
    ) -> list[str]:
        """Keep all active/primary/stream members of an `atomic_cluster` on the same layer & strategy."""
        cluster_doms = get_atomic_cluster_domains(dom)
        if not cluster_doms:
            return []
        dom_low = (dom or "").strip().lower()
        cluster_set = {d.strip().lower() for d in cluster_doms if d.strip()}
        existing_tls = {
            (d.domain or "").strip().lower(): d
            for d in storage.get_decisions(net_key, active_only=True)
            if d.protocol == Protocol.TLS and d.domain
        }
        sp = get_stream_probe_spec(dom_low)
        must_include: set[str] = set()
        if sp:
            must_include.update(d.strip().lower() for d in sp.get("primary_domains") or ())
            must_include.update(d.strip().lower() for d in sp.get("domains") or ())
        sub_targets = {
            d
            for d, dec in existing_tls.items()
            if not getattr(dec, "pinned", False) and any(d.endswith("." + c) for c in cluster_set)
        }
        targets = sorted(
            d for d in (set(existing_tls) & cluster_set) | must_include | sub_targets
            if d and d != dom_low
        )
        fb_list = list(fallback_strategies or []) if layer == "dpi" else []
        synced: list[str] = []
        for peer_dom in targets:
            prev_peer = existing_tls.get(peer_dom)
            eff_ph = prev_peer.probe_host if prev_peer is not None else None
            if stream_probe_host and is_stream_domain(peer_dom):
                eff_ph = stream_probe_host
            storage.save_decision(
                Decision(
                    network_key=net_key,
                    domain=peer_dom,
                    probe_host=eff_ph,
                    protocol=Protocol.TLS,
                    layer=layer,
                    strategy_id=strategy_id,
                    fallback_strategies=fb_list if fb_list else (list(prev_peer.fallback_strategies) if (prev_peer and layer == "dpi") else []),
                    ttfb_ms=(prev_peer.ttfb_ms if prev_peer and prev_peer.layer == layer else None),
                    throughput_kbps=(prev_peer.throughput_kbps if prev_peer and prev_peer.layer == layer else None),
                    consecutive_fails=0,
                    status="active",
                    updated_at=_now_iso(),
                    ttl_sec=int(prev_peer.ttl_sec) if prev_peer else 21600,
                    pinned=bool(pinned),
                    source=("user" if pinned else "runtime"),
                ),
                source=("user" if pinned else "runtime"),
            )
            synced.append(peer_dom)
        return synced

    def pin_domain_strategy(
        self,
        domain: str,
        protocol: str,
        layer: str,
        strategy_id: str | None,
        pinned: bool = True,
    ) -> dict[str, Any]:
        """Persist a manual domain routing/strategy override and regenerate configuration files."""
        clean_domain = domain.strip().lower()
        if not clean_domain:
            raise ValueError("Domain cannot be empty")
        proto = protocol if isinstance(protocol, Protocol) else Protocol(protocol.strip().lower())
        clean_layer = layer.strip().lower()
        clean_strategy_id = strategy_id.strip() if isinstance(strategy_id, str) and strategy_id.strip() else None
        if clean_layer == "vpn" and not clean_strategy_id:
            clean_strategy_id = "vpn-select"
        elif clean_layer == "dns" and not clean_strategy_id:
            clean_strategy_id = "smartdns"

        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            existing = storage.get_decision_row(net_key, clean_domain, proto.value)

            decision = Decision(
                network_key=net_key,
                domain=clean_domain,
                protocol=proto,
                layer=clean_layer,
                strategy_id=clean_strategy_id,
                fallback_strategies=list(_safe_json_loads(existing["fallback_json"], list)) if existing else [],
                ttfb_ms=existing["ttfb_ms"] if existing else None,
                throughput_kbps=existing["throughput_kbps"] if existing else None,
                consecutive_fails=0,
                status="active",
                updated_at=_now_iso(),
                ttl_sec=int(existing["ttl_sec"]) if existing else 21600,
                pinned=bool(pinned),
                source=("user" if pinned else "runtime"),
            )
            storage.save_decision(decision, source=("user" if pinned else "runtime"))
            if clean_layer == "vpn" and pinned:
                try:
                    self.demotion.rollback_host(
                        clean_domain,
                        storage=storage,
                        network_key=net_key,
                        reason="manual_vpn_override",
                    )
                except Exception:  # noqa: BLE001
                    pass
            if proto == Protocol.TLS:
                self._sync_atomic_cluster_decisions(
                    storage,
                    net_key,
                    clean_domain,
                    clean_layer,
                    clean_strategy_id,
                    bool(pinned),
                    fallback_strategies=decision.fallback_strategies,
                )
            try:
                from netdoctor.core.policy_engine import PolicyEngine

                pe = PolicyEngine(storage)
                if pinned:
                    layer_to_action = {
                        "direct": "direct",
                        "dpi": "dpi",
                        "vpn": "vpn",
                        "ai": "ai",
                        "vpn-ai": "ai",
                        "block": "block",
                        "dns": "dns",
                    }
                    pe.upsert_policy(
                        "domain",
                        clean_domain,
                        layer_to_action.get(clean_layer, "auto"),
                        source="user",
                        meta={"strategy_id": clean_strategy_id, "protocol": proto.value},
                    )
                else:
                    pe.delete_policy("domain", clean_domain, source="user")
            except Exception:  # noqa: BLE001
                pass
        finally:
            pass

        self.trigger_apply_configs()
        reload_res = self._reload_running_services(winws2=False, singbox=True, domain_only=True)
        try:
            self.clash_api.close_connections_for_targets_sync(
                domains=[clean_domain, *get_companion_domains(clean_domain)],
            )
        except Exception:  # noqa: BLE001
            pass
        self.flush_windows_dns_cache()
        out = decision.model_dump(mode="json")
        out["reload"] = reload_res
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def set_domain_pinned(self, domain: str, protocol: str, pinned: bool) -> dict[str, Any]:
        """Toggle the pinned lock on a picked domain strategy so auto-heal does not overwrite it."""
        clean_domain = domain.strip().lower()
        if not clean_domain:
            raise ValueError("Domain cannot be empty")
        proto = protocol if isinstance(protocol, Protocol) else Protocol(protocol.strip().lower())
        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            updated = storage.set_decision_pinned(net_key, clean_domain, proto, bool(pinned))
        finally:
            pass
        return {"ok": updated, "domain": clean_domain, "protocol": proto.value, "pinned": bool(pinned)}

    # ---------------------------------------------------------------- Zapret2 Presets & Working User Presets

    def get_zapret_presets(self) -> dict[str, Any]:
        """Return all user-saved and built-in Zapret2 presets plus active mode metadata."""
        storage = self._get_storage()
        try:
            active_id, active_name, _ = self._resolve_active_zapret_preset(storage)
            presets = list_all_zapret_presets(
                storage,
                presets_dir=self.presets_dir,
            )
        finally:
            pass

        external_dirs = [str(d) for d in DEFAULT_EXTERNAL_ZAPRET_DIRS if d.is_dir()]
        return {
            "active_preset_id": active_id,
            "active_preset_name": active_name,
            "zapret_mode": "preset" if active_id != "auto" else "auto",
            "presets": presets,
            "external_dirs": external_dirs,
        }

    def select_zapret_preset(self, preset_id: str) -> dict[str, Any]:
        """Activate a fixed Zapret2 preset (locking orchestrator churn) or return to 'auto' orchestrator."""
        clean_id = (preset_id or "").strip() or "auto"
        storage = self._get_storage()
        try:
            if clean_id == "auto":
                storage.set_setting("active_zapret_preset_id", "auto")
                active_name = "Авто-оркестратор (подбор по доменам)"
            else:
                all_presets = list_all_zapret_presets(
                    storage,
                    presets_dir=self.presets_dir,
                )
                match = next((p for p in all_presets if p["id"] == clean_id), None)
                if match is None:
                    raise ValueError(f"Пресет Zapret2 не найден: {clean_id}")
                # Validate compilation before activating
                compile_zapret_preset(
                    str(match["content"]),
                    bin_dir=self.bin_dir,
                    lists_dir=self.lists_dir,
                    game_filter=storage.get_setting("game_filter", "1") == "1",
                )
                storage.set_setting("active_zapret_preset_id", clean_id)
                active_name = str(match["name"])
        finally:
            pass

        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(winws2=True, singbox=True)
        out: dict[str, Any] = {
            "ok": True,
            "active_preset_id": clean_id,
            "active_preset_name": active_name,
            "zapret_mode": "preset" if clean_id != "auto" else "auto",
            "applied": applied,
            "reload": reload_res,
        }
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    def add_user_zapret_preset(
        self,
        name: str,
        content: str,
        description: str = "",
        is_working: bool = True,
        activate: bool = True,
        preset_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate, compile-check, and store a user's working Zapret2 preset (full file, .bat, or --lua-desync)."""
        # Dry-run compile first so broken presets fail loudly with a clear message
        compile_zapret_preset(
            content,
            bin_dir=self.bin_dir,
            lists_dir=self.lists_dir,
            game_filter=True,
        )
        storage = self._get_storage()
        try:
            saved = save_user_zapret_preset(
                storage,
                name=name,
                content=content,
                description=description,
                is_working=is_working,
                source="user",
                preset_id=preset_id,
            )
        finally:
            pass

        selected: dict[str, Any] | None = None
        if activate:
            selected = self.select_zapret_preset(saved["id"])
        return {
            "ok": True,
            "preset": saved,
            "activated": bool(activate),
            "selected": selected,
        }

    def import_zapret_preset_file(
        self,
        file_path: str | Path,
        name: str | None = None,
        is_working: bool = True,
        activate: bool = True,
    ) -> dict[str, Any]:
        """Import a .txt (winws2) or .bat (zapret1) preset file into user presets and optionally activate."""
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"Файл пресета не найден: {p}")
        storage = self._get_storage()
        try:
            saved = import_preset_from_file(storage, p, name=name, is_working=is_working)
            try:
                compile_zapret_preset(
                    str(saved["content"]),
                    bin_dir=self.bin_dir,
                    lists_dir=self.lists_dir,
                    game_filter=True,
                )
            except Exception:
                storage.delete_zapret_preset(saved["id"])
                raise
        finally:
            pass

        selected = self.select_zapret_preset(saved["id"]) if activate else None
        return {
            "ok": True,
            "preset": saved,
            "activated": bool(activate),
            "selected": selected,
        }

    def import_zapret_presets_from_dir(
        self,
        dir_path: str | Path | None = None,
        max_files: int = 25,
    ) -> dict[str, Any]:
        """Bulk-import Zapret2 presets from a user-selected directory."""
        target_dir: Path | None = Path(dir_path) if dir_path is not None and str(dir_path).strip() else None
        if target_dir is None:
            for cand in DEFAULT_EXTERNAL_ZAPRET_DIRS:
                if cand.is_dir():
                    target_dir = cand
                    break
        if target_dir is None or not target_dir.is_dir():
            raise FileNotFoundError(
                f"Папка пресетов не найдена: {target_dir or '<не указана>'}"
            )

        storage = self._get_storage()
        try:
            imported = import_presets_from_directory(storage, target_dir, max_files=max_files)
        finally:
            pass

        return {
            "ok": True,
            "dir_path": str(target_dir),
            "imported_count": len(imported),
            "imported": imported,
        }

    def delete_zapret_preset(self, preset_id: str) -> dict[str, Any]:
        """Delete a user-saved Zapret2 preset and return to 'auto' if it was active."""
        clean_id = (preset_id or "").strip()
        was_active = False
        storage = self._get_storage()
        try:
            deleted = storage.delete_zapret_preset(clean_id)
            if deleted and storage.get_setting("active_zapret_preset_id", "auto") == clean_id:
                storage.set_setting("active_zapret_preset_id", "auto")
                was_active = True
        finally:
            pass
        if was_active:
            self.trigger_apply_configs()
            reload_res = self._reload_running_services(winws2=True, singbox=True)
            out: dict[str, Any] = {"ok": deleted, "deleted": deleted, "reset_to_auto": was_active, "reload": reload_res}
            if reload_res.get("requires_admin"):
                out["requires_admin"] = True
                out["reload_warning"] = reload_res.get("error", "")
            return out
        return {"ok": deleted, "deleted": deleted, "reset_to_auto": was_active}

    def _save_preset_test_rate(
        self,
        storage: Storage,
        preset_id: str,
        success_rate: float,
    ) -> None:
        if not preset_id or preset_id == "auto":
            return
        if storage.get_zapret_preset(preset_id) is not None:
            storage.update_zapret_preset_test_stats(
                preset_id,
                success_rate=success_rate,
                is_working=success_rate >= 60.0,
            )
            return
        raw_stats = storage.get_setting("builtin_preset_stats", "{}")
        stats_map = _safe_json_loads(raw_stats, dict)
        if not isinstance(stats_map, dict):
            stats_map = {}
        stats_map[preset_id] = {
            "success_rate": round(float(success_rate), 1),
            "last_tested_at": _now_iso(),
            "is_working": success_rate >= 60.0,
        }
        storage.set_setting("builtin_preset_stats", json.dumps(stats_map))

    # ---------------------------------------------------------------- Live Connectivity Tests & Success Tracking

    def run_connectivity_tests(
        self,
        domains: list[str] | None = None,
        *,
        include_key_services: bool = True,
        include_picked_domains: bool = False,
        timeout: float = 3.5,
        probe_fn: Any | None = None,
    ) -> dict[str, Any]:
        """Run real live HTTPS/TCP connectivity checks against YouTube/Discord/Telegram and/or picked domains."""
        proc_state = self._collect_processes_state()
        sb_running = bool((proc_state.get("sing-box") or {}).get("running"))

        storage = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(storage)
            active_preset_id, active_preset_name, _ = self._resolve_active_zapret_preset(storage)
            decisions = storage.get_decisions(net_key, active_only=True)
            vpn_infra_hosts = collect_vpn_infrastructure_domains(
                storage.get_all_subscription_nodes(),
                storage.get_subscriptions() if hasattr(storage, "get_subscriptions") else (),
            )
        finally:
            pass

        dec_by_dom: dict[str, Decision] = {}
        for d in decisions:
            low = d.domain.lower()
            if low not in dec_by_dom or d.protocol == Protocol.TLS:
                dec_by_dom[low] = d

        def _resolve_decision_for_domain(dom: str) -> Decision | None:
            clean = dom.strip().lower().rstrip(".")
            if not clean:
                return None
            if clean in dec_by_dom:
                return dec_by_dom[clean]
            parts = clean.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if parent in dec_by_dom:
                    return dec_by_dom[parent]
            suffixes = {clean, *(".".join(parts[i:]) for i in range(1, len(parts) - 1))}
            for cdn_parent, extras in CDN_DOMAIN_EXPANSIONS.items():
                if cdn_parent in dec_by_dom and dec_by_dom[cdn_parent].layer in ("vpn", "dns", "dpi"):
                    if any(s == ex or s.endswith("." + ex) for s in suffixes for ex in extras):
                        return dec_by_dom[cdn_parent]
            return None

        known_targets = {t["domain"].lower(): t for t in DEFAULT_SERVICE_TEST_TARGETS}
        targets: list[dict[str, Any]] = []
        seen_doms: set[str] = set()

        vpn_infra_etld1 = {normalize_domain_etld1(h) for h in vpn_infra_hosts}

        def _add_target(
            dom: str,
            *,
            label: str = "",
            url: str = "",
            service_group: str = "",
            min_bytes: int = 0,
        ) -> None:
            clean = dom.strip().lower()
            if not clean or clean in seen_doms:
                return
            if vpn_infra_hosts and (
                is_self_excluded_host(clean, vpn_infra_hosts, set())
                or clean in vpn_infra_etld1
            ):
                return
            seen_doms.add(clean)
            known = known_targets.get(clean)
            dec_for_dom = _resolve_decision_for_domain(clean)
            saved_ph = (getattr(dec_for_dom, "probe_host", None) or "").strip().lower().rstrip(".") if dec_for_dom else ""
            if url:
                resolved_url = url
                resolved_host = (urllib.parse.urlsplit(url).hostname or clean).lower()
            elif known:
                resolved_url = str(known["url"])
                resolved_host = (urllib.parse.urlsplit(resolved_url).hostname or clean).lower()
            elif saved_ph and saved_ph != clean:
                resolved_host = saved_ph
                resolved_url = f"https://{saved_ph}/"
            else:
                resolved_url, resolved_host = resolve_connectivity_probe_url(clean)
            targets.append(
                {
                    "domain": clean,
                    "label": label or (str(known["label"]) if known else clean),
                    "url": resolved_url,
                    "probe_host": resolved_host,
                    "service_group": service_group or (str(known["service_group"]) if known else infer_service_group(clean)),
                    "min_bytes": int(min_bytes or (known.get("min_bytes", 0) if known else 0)),
                }
            )

        if domains:
            for d in domains:
                _add_target(d)
        else:
            if include_key_services:
                for item in DEFAULT_SERVICE_TEST_TARGETS:
                    _add_target(
                        str(item["domain"]),
                        label=str(item["label"]),
                        url=str(item["url"]),
                        service_group=str(item["service_group"]),
                        min_bytes=int(item.get("min_bytes") or 0),
                    )
            if include_picked_domains:
                picked_sorted = sorted(
                    dec_by_dom.values(),
                    key=lambda x: (0 if x.layer in ("dpi", "vpn", "dns") else 1, x.domain.lower()),
                )
                for dec in picked_sorted[:20]:
                    _add_target(dec.domain)

        probe_accepts_min_bytes = bool(
            probe_fn is not None and "min_bytes" in inspect.signature(probe_fn).parameters
        )

        async def _run_all() -> list[dict[str, Any]]:
            import httpx

            sem = asyncio.Semaphore(max(16, len(targets)))
            direct_client = (
                httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(local_address="0.0.0.0", verify=True),
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                )
                if probe_fn is None
                else None
            )
            proxy_client = (
                httpx.AsyncClient(
                    proxy=f"http://127.0.0.1:{self._mixed_port}",
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                )
                if (probe_fn is None and sb_running)
                else None
            )

            async def _one(t: dict[str, Any]) -> dict[str, Any]:
                async with sem:
                    dom = str(t["domain"])
                    dec = _resolve_decision_for_domain(dom)
                    # Route via sing-box mixed HTTP proxy only when domain is explicitly assigned to VPN/DNS layer
                    proxy_url = (
                        f"http://127.0.0.1:{self._mixed_port}"
                        if (sb_running and dec is not None and dec.layer in ("vpn", "dns"))
                        else None
                    )
                    if probe_fn is not None:
                        if probe_accepts_min_bytes:
                            res = await probe_fn(
                                dom,
                                url=str(t["url"]),
                                service_group=str(t["service_group"]),
                                proxy_url=proxy_url,
                                timeout=timeout,
                                min_bytes=int(t.get("min_bytes") or 0),
                            )
                        else:
                            res = await probe_fn(
                                dom,
                                url=str(t["url"]),
                                service_group=str(t["service_group"]),
                                proxy_url=proxy_url,
                                timeout=timeout,
                            )
                    else:
                        res = await probe_domain_connectivity(
                            dom,
                            url=str(t["url"]),
                            service_group=str(t["service_group"]),
                            proxy_url=proxy_url,
                            timeout=timeout,
                            min_bytes=int(t.get("min_bytes") or 0),
                            client=proxy_client if proxy_url is not None else direct_client,
                        )
                    item = dict(res)
                    item["domain"] = dom
                    item["service_group"] = str(item.get("service_group") or t["service_group"])
                    item["url"] = str(t["url"])
                    item["probe_host"] = str(
                        t.get("probe_host") or urllib.parse.urlsplit(str(t["url"])).hostname or dom
                    )
                    item["label"] = str(t["label"])
                    item["layer"] = dec.layer if dec is not None else ("preset" if active_preset_id != "auto" else "direct")
                    item["strategy_id"] = (dec.strategy_id or "") if dec is not None else ""
                    # Two-phase YouTube check: Control PQ TLS + Data GGC shard sustained transfer (prevent False Green).
                    if (
                        probe_fn is None
                        and bool(item.get("ok"))
                        and str(item["service_group"]).lower() == "youtube"
                        and dom == "youtube.com"
                    ):
                        pq_res = await probe_pq_tls_handshake(
                            "www.youtube.com",
                            timeout=min(timeout, 3.0),
                        )
                        if not pq_res.get("ok"):
                            item["ok"] = False
                            item["degraded"] = True
                            item["stage"] = str(pq_res.get("stage") or "pq_tls_failed")
                            item["error"] = f"PQ TLS handshake failed: {pq_res.get('error') or item['stage']}"
                        else:
                            yt_spec = get_stream_probe_spec("googlevideo.com") or {}
                            disc_url = str(yt_spec.get("discovery_url") or "")
                            shard_rx = str(yt_spec.get("shard_regex") or "")
                            shard_host, pb_path = (
                                await discover_stream_media_target(
                                    disc_url,
                                    shard_rx,
                                    proxy_url=proxy_url,
                                    timeout=min(max(timeout, 3.5), 4.0),
                                )
                                if disc_url and shard_rx
                                else (None, None)
                            )
                            if not shard_host:
                                item["ok"] = False
                                item["degraded"] = True
                                item["stage"] = "ggc_discovery_failed"
                                item["error"] = "GGC shard discovery failed"
                            else:
                                shard_res = await probe_stream_shard(
                                    shard_host,
                                    stream_domain="googlevideo.com",
                                    probe_path=(pb_path or "/generate_204"),
                                    proxy_url=proxy_url,
                                    timeout=min(max(timeout, 4.0), 4.5),
                                    require_pq_handshake=True,
                                    require_sustained=bool(pb_path),
                                )
                                item["stream_shard"] = shard_host
                                if shard_res.get("sustained_kbps") is not None:
                                    item["sustained_kbps"] = shard_res.get("sustained_kbps")
                                if not shard_res.get("ok"):
                                    item["ok"] = False
                                    item["degraded"] = True
                                    item["stage"] = str(shard_res.get("stage") or "throttle_ggc")
                                    item["error"] = str(shard_res.get("error") or "GGC shard throttled/unreachable")
                    return item

            try:
                return list(await asyncio.gather(*(_one(t) for t in targets)))
            finally:
                if direct_client is not None:
                    await direct_client.aclose()
                if proxy_client is not None:
                    await proxy_client.aclose()

        results = _run_coro_sync(_run_all()) if targets else []
        winws_running_now = _is_winws_running(proc_state)

        storage = self._get_storage()
        try:
            for r in results:
                dom = str(r["domain"])
                dec = _resolve_decision_for_domain(dom)
                rec_kwargs = dict(
                    service_group=str(r.get("service_group") or infer_service_group(dom)),
                    preset_id=active_preset_id,
                    layer=str(r.get("layer") or ""),
                    strategy_id=str(r.get("strategy_id") or ""),
                    status_code=r.get("status_code"),
                    latency_ms=r.get("latency_ms"),
                    stage=str(r.get("stage") or "https"),
                    error=str(r.get("error") or ""),
                    decision_domain=(dec.domain if dec is not None else None),
                )
                if not r.get("ok") and dec is not None and dec.layer == "dpi" and not getattr(dec, "pinned", False):
                    if is_dpi_primary_domain(dec.domain or "") or is_dpi_primary_domain(dom):
                        storage.record_domain_test(net_key, dom, ok=False, **rec_kwargs)
                        if is_decision_expired(dec):
                            prof = storage.get_network_profile(net_key)
                            best_tls = str((prof or {}).get("best_tls_strategy") or "").strip()
                            palette_now = dict(self._dpi_palette_index)
                            if not palette_now:
                                strats_now = {s.id: s for s in storage.get_strategies()}
                                _, palette_now = build_dpi_palette(strats_now, isp_best_tls=best_tls or None)
                            if best_tls and best_tls in palette_now:
                                fallback_sid = best_tls
                            elif palette_now:
                                fallback_sid = next(iter(palette_now.keys()))
                            else:
                                fallback_sid = dec.strategy_id
                            self.apply_dpi_route_hot_reload(
                                dec.domain,
                                fallback_sid,
                                layer="dpi",
                                save=False,
                                storage=storage,
                                net_key=net_key,
                            )
                            logger.info(
                                "Expired DPI decision invalidated for dpi_primary %s after test failure -> fallback to DPI strategy %s",
                                dec.domain,
                                fallback_sid,
                            )
                        continue
                    t_meta = next((t for t in targets if str(t["domain"]) == dom), None)
                    t_url = str(t_meta["url"]) if t_meta else f"https://{dom}/"
                    t_grp = str(t_meta["service_group"]) if t_meta else infer_service_group(dom)
                    t_min_bytes = int(t_meta.get("min_bytes") or 0) if t_meta else 0
                    probe_host_direct = (urllib.parse.urlsplit(t_url).hostname or "").strip().lower()
                    direct_probe_hosts = list(
                        dict.fromkeys(
                            h for h in ((dec.domain or "").strip().lower(), dom.strip().lower(), probe_host_direct) if h
                        )
                    )
                    direct_snap = self.stage_dpi_routes_temporary(
                        direct_probe_hosts,
                        "direct",
                        slot_override=0,
                        storage=storage,
                        net_key=net_key,
                    )
                    if probe_fn is None and winws_running_now:
                        time.sleep(0.15)
                    if probe_fn is not None:
                        d_kw: dict[str, Any] = {"url": t_url, "service_group": t_grp, "proxy_url": None, "timeout": timeout}
                        if probe_accepts_min_bytes:
                            d_kw["min_bytes"] = t_min_bytes
                        direct_res = dict(_run_coro_sync(probe_fn(dom, **d_kw)))
                    else:
                        direct_res = dict(
                            _run_coro_sync(
                                probe_domain_connectivity(
                                    dom, url=t_url, service_group=t_grp, proxy_url=None, timeout=timeout, min_bytes=t_min_bytes
                                )
                            )
                        )
                    storage.record_domain_test(net_key, dom, ok=False, **rec_kwargs)
                    if bool(direct_res.get("ok")):
                        self.apply_dpi_route_hot_reload(
                            dec.domain, None, layer="direct", save=True, storage=storage, net_key=net_key, pinned=False
                        )
                        r["recovered_to_direct"] = True
                        r["layer"] = "direct"
                        r["strategy_id"] = ""
                        logger.info("DPI test failed for %s (%s) but direct OK -> switched to direct", dec.domain, r.get("error") or "")
                    else:
                        if direct_snap.get("ok"):
                            self.restore_dpi_routes_snapshot(direct_snap)
                        if is_decision_expired(dec):
                            prof = storage.get_network_profile(net_key)
                            best_tls = str((prof or {}).get("best_tls_strategy") or "").strip()
                            palette_now = dict(self._dpi_palette_index)
                            if not palette_now:
                                strats_now = {s.id: s for s in storage.get_strategies()}
                                _, palette_now = build_dpi_palette(strats_now, isp_best_tls=best_tls or None)
                            if best_tls and best_tls in palette_now:
                                fallback_sid = best_tls
                            elif palette_now:
                                fallback_sid = next(iter(palette_now.keys()))
                            else:
                                fallback_sid = dec.strategy_id
                            self.apply_dpi_route_hot_reload(
                                dec.domain,
                                fallback_sid,
                                layer="dpi",
                                save=False,
                                storage=storage,
                                net_key=net_key,
                            )
                            logger.info(
                                "Expired DPI decision invalidated for %s after test failure -> fallback to DPI strategy %s",
                                dec.domain,
                                fallback_sid,
                            )
                        else:
                            self.apply_dpi_route_hot_reload(
                                dec.domain, dec.strategy_id, layer="dpi", save=False, storage=storage, net_key=net_key
                            )
                else:
                    storage.record_domain_test(net_key, dom, ok=bool(r.get("ok")), **rec_kwargs)
            passed = sum(1 for r in results if r.get("ok"))
            total = len(results)
            rate = round((passed / total) * 100.0, 1) if total else 0.0
            if include_key_services and total > 0 and active_preset_id != "auto":
                self._save_preset_test_rate(storage, active_preset_id, rate)
            active_decs = storage.get_decisions(net_key, active_only=True)
            dom_layers: dict[str, str] = {}
            for d in active_decs:
                dk = d.domain.strip().lower()
                if dk and d.layer and (dk not in dom_layers or d.protocol == Protocol.TLS):
                    dom_layers[dk] = d.layer.strip().lower()
            summary = storage.get_overall_test_summary(net_key, window=10, domain_layers=dom_layers)
        finally:
            pass
        logger.info("Connectivity tests finished: %d/%d passed (%.1f%%)", passed, total, rate)

        return {
            "ok": True,
            "network_key": net_key,
            "active_preset_id": active_preset_id,
            "active_preset_name": active_preset_name,
            "passed": passed,
            "total": total,
            "success_rate": rate,
            "results": results,
            "summary": summary,
        }

    def test_zapret_preset(
        self,
        preset_id: str | None = None,
        *,
        activate_if_needed: bool = False,
        timeout: float = 3.5,
        probe_fn: Any | None = None,
    ) -> dict[str, Any]:
        """Test a Zapret2 preset (or the currently active one) against YouTube/Discord/Telegram and save its % rate."""
        target_id = (preset_id or "").strip()
        if target_id and activate_if_needed:
            self.select_zapret_preset(target_id)
            time.sleep(0.3)

        report = self.run_connectivity_tests(
            include_key_services=True,
            include_picked_domains=False,
            timeout=timeout,
            probe_fn=probe_fn,
        )
        effective_id = target_id or str(report.get("active_preset_id") or "")
        if effective_id and effective_id != "auto" and report["total"] > 0:
            storage = self._get_storage()
            try:
                self._save_preset_test_rate(storage, effective_id, float(report["success_rate"]))
            finally:
                pass
        return report

    def run_diag_sync(
        self,
        domains: list[str] | None = None,
        live_eval: bool = True,
        timeout: float = 2.5,
        targets_file: str | Path = "configs/targets.yaml",
        budget: str = "interactive",
    ) -> list[dict[str, Any]]:
        """Run probe diagnostics, strategy selection, DB persistence, and config generation synchronously."""
        if domains:
            target_domains = list(dict.fromkeys(d.strip() for d in domains if d and d.strip()))
        else:
            effective_targets: str | Path = targets_file
            if str(targets_file).replace("\\", "/") == "configs/targets.yaml":
                cand = self.configs_dir / "targets.yaml"
                if cand.is_file():
                    effective_targets = cand
            entries = load_targets_from_yaml(effective_targets)
            target_domains = list(dict.fromkeys(e["domain"] for e in entries if e.get("domain")))

        if not target_domains:
            return self.get_domain_rows()

        if len(target_domains) == 1 and live_eval and _is_admin() and detect_bypass_active():
            self.find_best_bypass_for_domain(target_domains[0], timeout=timeout, budget=budget)
            return self.get_domain_rows()

        async def _run() -> str:
            bypass = detect_bypass_active()
            net = await detect_network_fingerprint(timeout=timeout)
            can_live_eval = bool(live_eval and _is_admin() and not bypass)
            eval_fn = (
                (lambda d, ip, s: live_winws2_strategy_evaluator(d, ip, s, bin_dir=self.bin_dir))
                if can_live_eval
                else None
            )

            storage = self._get_storage()
            try:
                net_key = storage.upsert_network(net)
                self._seed_default_strategies(storage)
                candidates: list[Strategy] = storage.get_strategies()
                vpn_available = storage.has_usable_vpn()
                existing_map = {
                    (d.domain.lower(), d.protocol): d
                    for d in storage.get_decisions(net_key, active_only=True)
                }
                probe_hosts: dict[str, str] = {}
                for dom in target_domains:
                    prev_for_dom = (
                        existing_map.get((dom.lower(), Protocol.TLS))
                        or existing_map.get((normalize_domain_etld1(dom), Protocol.TLS))
                    )
                    probe_hosts[dom] = resolve_probe_host(dom, decision=prev_for_dom, storage=storage, net_key=net_key)

                use_fast_triage = run_domain_probes is _ORIG_RUN_DOMAIN_PROBES
                probes_list = await asyncio.gather(
                    *(
                        (
                            run_fast_triage_probes(
                                dom,
                                timeout=min(float(timeout), 1.5),
                                **({"probe_host": probe_hosts[dom]} if probe_hosts[dom] != dom else {}),
                            )
                            if use_fast_triage
                            else run_domain_probes(
                                dom,
                                timeout=timeout,
                                **({"probe_host": probe_hosts[dom]} if probe_hosts[dom] != dom else {}),
                            )
                        )
                        for dom in target_domains
                    )
                )
                reports = [
                    classify_probes(domain=dom, probes=probes, network=net, bypass_active=bypass)
                    for dom, probes in zip(target_domains, probes_list)
                ]

                domains_info: list[tuple[str, str, list[VerdictClass]]] = []
                batch_infos: list[tuple[str, str, list[VerdictClass]]] = []
                for dom, probes, report in zip(target_domains, probes_list, reports):
                    storage.save_verdict(net_key, report, protocol=Protocol.TLS)
                    ip = probes.tcp.target_ip or (
                        probes.dns.doh_ips[0]
                        if probes.dns.doh_ips
                        else (probes.dns.system_ips[0] if probes.dns.system_ips else "127.0.0.1")
                    )
                    domains_info.append((dom, ip, report.verdicts))
                    batch_infos.append((probe_hosts[dom], ip, report.verdicts))

                if not can_live_eval and len(target_domains) == 1:
                    dom0, ip0, v0 = domains_info[0]
                    dec0 = await select_best_strategy(
                        network_key=net_key, domain=dom0, ip=ip0, verdicts=v0, candidates=candidates,
                        protocol=Protocol.TLS, evaluator=eval_fn, early_stop=True, vpn_available=vpn_available, budget=budget,
                    )
                    decisions_map = {dom0: dec0.model_copy(update={"probe_host": probe_hosts[dom0]}) if probe_hosts[dom0] != dom0 else dec0}
                else:
                    eval_infos = batch_infos if can_live_eval else domains_info
                    raw_batch = await evaluate_domains_live_batch(
                        domains_info=eval_infos, network_key=net_key, candidates=candidates,
                        storage=storage if can_live_eval else None, bin_dir=self.bin_dir,
                        use_live_eval=can_live_eval, vpn_available=vpn_available, configs_dir=self.configs_dir, budget=budget,
                    )
                    decisions_map = {
                        dom: raw_batch[probe_hosts[dom] if can_live_eval else dom].model_copy(
                            update={"domain": dom, "probe_host": probe_hosts[dom] if probe_hosts[dom] != dom else None}
                        )
                        for dom, _ip, _v in domains_info
                    }

                quic_tasks = []
                for dom, ip, verdicts in domains_info:
                    cand_dec = decisions_map[dom]
                    prev_dec = (
                        existing_map.get((dom.lower(), Protocol.TLS))
                        or existing_map.get((normalize_domain_etld1(dom), Protocol.TLS))
                    )
                    # Self-probe protection: when bypass is already active and probes report OK,
                    # preserve the working active DPI/VPN/DNS rule instead of downgrading to direct.
                    if (
                        bypass
                        and cand_dec.layer == "direct"
                        and getattr(cand_dec, "status", "active") != "degraded"
                        and prev_dec is not None
                        and (
                            prev_dec.layer in ("dpi", "dns")
                            or (
                                prev_dec.layer == "vpn"
                                and (vpn_available or getattr(prev_dec, "pinned", False))
                            )
                        )
                    ):
                        continue
                    if (
                        bypass
                        and not can_live_eval
                        and prev_dec is not None
                        and prev_dec.layer == "dpi"
                        and (
                            (cand_dec.layer == "dpi" and cand_dec.strategy_id == prev_dec.strategy_id)
                            or cand_dec.status == "degraded"
                            or (VerdictClass.SNI_DPI in verdicts and cand_dec.layer == "vpn")
                        )
                    ):
                        # Check direct first before rotating a failing unpinned DPI strategy.
                        if not getattr(prev_dec, "pinned", False):
                            self.apply_dpi_route_hot_reload(prev_dec.domain, None, layer="direct", save=False, storage=storage, net_key=net_key)
                            if _is_winws_running(self._collect_processes_state()):
                                await asyncio.sleep(0.15)
                            direct_probes = (
                                await run_fast_triage_probes(dom, timeout=min(float(timeout), 1.5), **({"probe_host": probe_hosts[dom]} if probe_hosts[dom] != dom else {}))
                                if use_fast_triage
                                else await run_domain_probes(dom, timeout=timeout, **({"probe_host": probe_hosts[dom]} if probe_hosts[dom] != dom else {}))
                            )
                            direct_rep = classify_probes(domain=dom, probes=direct_probes, network=net, bypass_active=False)
                            direct_blocked = any(
                                v in direct_rep.verdicts
                                for v in (
                                    VerdictClass.SNI_DPI,
                                    VerdictClass.THROTTLE,
                                    VerdictClass.IP_BLOCK,
                                    VerdictClass.PROTOCOL_BLOCK,
                                    VerdictClass.DNS_POISON,
                                    VerdictClass.GEO_BLOCK,
                                    VerdictClass.UNKNOWN,
                                )
                            )
                            if not direct_blocked:
                                storage.save_decision(
                                    Decision(
                                        network_key=net_key,
                                        domain=prev_dec.domain,
                                        probe_host=prev_dec.probe_host,
                                        protocol=Protocol.TLS,
                                        layer="direct",
                                        strategy_id=None,
                                        status="active",
                                        consecutive_fails=0,
                                    )
                                )
                                logger.info("run_diag_sync: %s DPI failed but direct OK -> direct", prev_dec.domain)
                            elif is_decision_expired(prev_dec):
                                storage.save_decision(
                                    prev_dec.model_copy(
                                        update={
                                            "status": "degraded",
                                            "consecutive_fails": int(prev_dec.consecutive_fails or 0) + 1,
                                            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                        }
                                    )
                                )
                                logger.info("run_diag_sync: expired DPI %s invalidated", prev_dec.domain)
                            else:
                                promote_fallback_on_failure(storage, prev_dec, vpn_available=vpn_available)
                        else:
                            promote_fallback_on_failure(storage, prev_dec, vpn_available=vpn_available)
                    else:
                        storage.save_decision(cand_dec)
                    if VerdictClass.QUIC_BLOCK in verdicts:
                        report = next(r for r in reports if r.domain == dom)
                        storage.save_verdict(net_key, report, protocol=Protocol.QUIC)
                        quic_tasks.append(
                            select_best_strategy(
                                network_key=net_key,
                                domain=dom,
                                ip=ip,
                                verdicts=[VerdictClass.QUIC_BLOCK],
                                candidates=candidates,
                                protocol=Protocol.QUIC,
                                evaluator=eval_fn if len(target_domains) == 1 else None,
                                early_stop=True,
                                vpn_available=vpn_available,
                            )
                        )

                if quic_tasks:
                    quic_decisions = await asyncio.gather(*quic_tasks)
                    for qdec in quic_decisions:
                        storage.save_decision(qdec)

                return net_key
            finally:
                pass

        net_key = _run_coro_sync(_run())
        self.trigger_apply_configs(allow_live_xray_port_change=False)
        self._reload_running_services(winws2=False, singbox=True, domain_only=True)
        return self.get_domain_rows(net_key=net_key)

    def find_best_bypass_for_domain(
        self,
        domain: str,
        *,
        timeout: float = 3.0,
        probe_fn: Any | None = None,
        dns_roll_fn: Any | None = None,
        budget: str = "interactive",
        layers: tuple[str, ...] | None = None,
        respect_pinned: bool | None = None,
    ) -> dict[str, Any]:
        """Force-test across layers (`direct -> dpi -> dns -> vpn`) via unified `run_strategy_pipeline`."""
        dom = (domain or "").strip().lower()
        if not dom:
            raise ValueError("Domain cannot be empty")

        procs = self._collect_processes_state()
        winws_running = _is_winws_running(procs)
        sb_running = bool((procs.get("sing-box") or {}).get("running"))
        is_adm = _is_admin()

        storage = self._get_storage()
        try:
            self._seed_default_strategies(storage)
            net_key, _, _, _ = self._resolve_network_info(storage)
            strategies = storage.get_strategies()
            has_real_vpn = storage.has_usable_vpn()
            foreign_vpn_ok, foreign_vpn_reason = (
                storage.get_foreign_vpn_status()
                if hasattr(storage, "get_foreign_vpn_status")
                else (has_real_vpn, "ok" if has_real_vpn else "no_vpn")
            )
            stack_mode = storage.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            can_dns = True
            norm_dom = normalize_domain_etld1(dom)
            existing = next(
                (
                    d
                    for d in storage.get_decisions(net_key, active_only=False)
                    if d.domain.lower() in (dom, norm_dom) and d.protocol == Protocol.TLS
                ),
                None,
            )
            probe_host = resolve_probe_host(dom, decision=existing, storage=storage, net_key=net_key)
        finally:
            pass

        eff_probe_host: str | None = probe_host if probe_host != dom else None
        stream_spec = get_stream_probe_spec(dom)
        dom_is_stream = bool(stream_spec and is_stream_domain(dom))
        if dom_is_stream and probe_fn is None and probe_host == dom:
            discovered_direct = _run_coro_sync(
                discover_stream_shard(
                    str(stream_spec["discovery_url"]),
                    str(stream_spec["shard_regex"]),
                    proxy_url=None,
                    timeout=min(timeout, 4.0),
                )
            )
            if discovered_direct and discovered_direct != dom:
                probe_host = discovered_direct
                eff_probe_host = discovered_direct

        def _test(proxy_url: str | None = None) -> dict[str, Any]:
            target_dom = dom if probe_fn is not None else probe_host
            if probe_fn is not None:
                res = probe_fn(dom, proxy_url=proxy_url, timeout=timeout)
                return dict(_run_coro_sync(res)) if inspect.isawaitable(res) else dict(res)
            if dom_is_stream:
                if target_dom == dom:
                    return {
                        "ok": False,
                        "status_code": None,
                        "latency_ms": None,
                        "stage": "stream_shard_required",
                        "error": "stream_shard_required",
                    }
                return dict(
                    _run_coro_sync(
                        probe_stream_shard(
                            target_dom,
                            stream_domain=dom,
                            probe_path=str(stream_spec["probe_path"]),
                            proxy_url=proxy_url,
                            timeout=timeout,
                        )
                    )
                )
            return dict(_run_coro_sync(probe_domain_connectivity(target_dom, proxy_url=proxy_url, timeout=timeout)))

        temp_dirty = False

        def _sync_sb() -> None:
            if is_adm and sb_running:
                self.sync_rulesets_live()

        def _save_and_apply(dec: Decision, *, reload_winws: bool = False, reload_sb: bool = False) -> None:
            nonlocal temp_dirty
            st = self._get_storage()
            try:
                st.save_decision(dec)
                temp_dirty = True
            finally:
                pass
            self.trigger_apply_configs(allow_live_xray_port_change=False)
            if is_adm and reload_winws and winws_running:
                self.reload_winws2_if_changed(min_interval_sec=0.0)
            if reload_sb:
                _sync_sb()

        def _delete_unverified_temp(dom_to_del: str) -> None:
            st = self._get_storage()
            try:
                st.delete_decisions(net_key, [(dom_to_del, Protocol.TLS.value)])
            finally:
                pass
            self.trigger_apply_configs(allow_live_xray_port_change=False)
            _sync_sb()

        def _direct_probe() -> dict[str, Any]:
            nonlocal temp_dirty
            direct_timeout = min(max(float(timeout), 1.0), 4.5)
            if existing is not None and existing.layer == "dpi" and not getattr(existing, "pinned", False):
                self.apply_dpi_route_hot_reload(existing.domain, None, layer="direct", save=False)
                temp_dirty = True
                if probe_fn is None and winws_running:
                    time.sleep(0.15)
            if probe_fn is not None:
                res_d = _test(proxy_url=None)
                d_stage = str(res_d.get("stage") or "").lower()
                d_code = res_d.get("status_code") if res_d.get("status_code") is not None else res_d.get("http_status")
                return {
                    "ok": bool(res_d.get("ok")),
                    "latency_ms": res_d.get("latency_ms"),
                    "error": res_d.get("error", ""),
                    "body_timeout": bool(res_d.get("body_timeout")) or d_stage == "tarpit_timeout",
                    "geo_block": d_stage in ("geo_block", "geo_403") or d_code in (403, 451),
                }
            if dom_is_stream and probe_host == dom:
                return {"ok": False, "latency_ms": None, "error": "stream_shard_required", "geo_block": False}
            probes = _run_coro_sync(run_fast_triage_probes(dom, timeout=direct_timeout, **({"probe_host": probe_host} if probe_host != dom else {})))
            if probes.dns.system != "ok" and probes.dns.doh != "ok" and probe_host == dom:
                return {"ok": False, "skipped": "unresolvable_dns", "error": "unresolvable_dns"}
            rep = classify_probes(domain=dom, probes=probes, bypass_active=False)
            resolved_ip = probes.tcp.target_ip or (probes.dns.doh_ips[0] if probes.dns.doh_ips else (probes.dns.system_ips[0] if probes.dns.system_ips else ""))
            direct_ok = rep.verdicts == [VerdictClass.OK] or (
                VerdictClass.QUIC_BLOCK in rep.verdicts
                and not any(v in rep.verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.IP_BLOCK, VerdictClass.DNS_POISON, VerdictClass.GEO_BLOCK))
            )
            return {
                "ok": direct_ok, "latency_ms": probes.tls.ttfb_ms or probes.tcp.rtt_ms,
                "error": "" if direct_ok else (", ".join(v.value for v in rep.verdicts) or "probe_failed"), "ip": resolved_ip,
                "verdicts": list(rep.verdicts), "geo_block": VerdictClass.GEO_BLOCK in rep.verdicts,
            }

        def _dns_roll_and_verify(target_dom: str, target_nk: str) -> Decision | None:
            if dns_roll_fn is not None:
                rolled = dns_roll_fn(target_dom, target_nk)
                dns_dec = _run_coro_sync(rolled) if inspect.isawaitable(rolled) else rolled
            else:
                st_dns = self._get_storage()
                try:
                    dns_dec = _run_coro_sync(self.orchestrator.dns.roll_dns_for_domain(probe_host, network_key=target_nk, storage=st_dns, timeout=min(timeout, 2.0)))
                finally:
                    pass
            if not (isinstance(dns_dec, Decision) and dns_dec.layer == "dns" and (dns_dec.ttfb_ms is not None or dns_roll_fn is not None)):
                return None
            dns_dec = dns_dec.model_copy(update={"domain": dom, "probe_host": eff_probe_host})
            _save_and_apply(dns_dec, reload_winws=False, reload_sb=True)
            res_dns = _test(proxy_url=f"http://127.0.0.1:{self._mixed_port}" if (sb_running or probe_fn is not None) else None)
            dns_code = res_dns.get("status_code") if res_dns.get("status_code") is not None else res_dns.get("http_status")
            if not (bool(res_dns.get("ok")) and dns_code not in (403, 429, 451) and res_dns.get("stage") != "geo_block"):
                return None
            if res_dns.get("latency_ms") is not None:
                dns_dec.ttfb_ms = res_dns.get("latency_ms")
            return dns_dec

        def _vpn_verify() -> dict[str, Any]:
            _save_and_apply(
                Decision(network_key=net_key, domain=dom, probe_host=eff_probe_host, protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
                reload_winws=False, reload_sb=True,
            )
            p_url = f"http://127.0.0.1:{self._mixed_port}" if (sb_running or probe_fn is not None) else None
            if dom_is_stream and probe_fn is None:
                # Discover a fresh shard via the VPN proxy so a cached RU GGC shard does not cause false timeout.
                vpn_shard = _run_coro_sync(
                    discover_stream_shard(
                        str(stream_spec["discovery_url"]),
                        str(stream_spec["shard_regex"]),
                        proxy_url=p_url,
                        timeout=min(timeout, 4.5),
                    )
                )
                if vpn_shard and vpn_shard != dom:
                    return dict(
                        _run_coro_sync(
                            probe_stream_shard(
                                vpn_shard,
                                stream_domain=dom,
                                probe_path=str(stream_spec["probe_path"]),
                                proxy_url=p_url,
                                timeout=timeout,
                            )
                        )
                    )
            return _test(proxy_url=p_url)

        offload_tgt = resolve_offload_target(dom)
        in_dpi_only = stack_mode == "dpi_only"
        is_geo_cluster = bool(
            is_geoblock_or_ai_domain(dom)
            or (offload_tgt.policy == "never" and offload_tgt.key.startswith("cluster:"))
        )
        if in_dpi_only:
            eff_layers: tuple[str, ...] | None = layers if layers is not None else ("direct", "dpi", "dns")
            eff_vpn_avail = False
        else:
            eff_layers = layers if layers is not None else (("dns", "vpn") if is_geo_cluster else None)
            eff_vpn_avail = foreign_vpn_ok if is_geoblock_or_ai_domain(dom) else has_real_vpn
        winner: Decision | None = None
        pipe_res: dict[str, Any] = {"tried": [], "budget": budget, "requires_admin": False, "skipped": None}
        st_pipe = self._get_storage()
        try:
            pipe_res = _run_coro_sync(
                run_strategy_pipeline(
                    network_key=net_key,
                    domain=dom,
                    candidates=strategies,
                    protocol=Protocol.TLS,
                    budget=budget,
                    storage=st_pipe,
                    bin_dir=self.bin_dir,
                    configs_dir=self.configs_dir,
                    vpn_available=eff_vpn_avail,
                    can_dns=can_dns,
                    timeout=timeout,
                    existing_decision=existing,
                    respect_pinned=respect_pinned,
                    deep_search=(budget == "interactive"),
                    layers=eff_layers,
                    probe_host=probe_host,
                    direct_probe_fn=_direct_probe,
                    dns_roll_fn=_dns_roll_and_verify if can_dns else None,
                    dpi_probe_fn=(lambda _strat: _test(proxy_url=None)) if probe_fn is not None else None,
                    vpn_probe_fn=_vpn_verify if eff_vpn_avail else None,
                    fallback_to_degraded=False,
                    require_throughput=bool(dom_is_stream and stream_spec and stream_spec.get("require_throughput", True)),
                )
            )
            winner = pipe_res.get("decision")
        finally:
            pass
            if winner is None and temp_dirty:
                try:
                    if existing is not None:
                        _save_and_apply(existing, reload_winws=False, reload_sb=(existing.layer in ("dns", "vpn")))
                    else:
                        _delete_unverified_temp(dom)
                except Exception:  # noqa: BLE001
                    pass

        tried = list(pipe_res.get("tried") or [])
        stream_verified_shard: str | None = eff_probe_host if dom_is_stream else None
        stream_verified = True
        secondary_verified = True
        if winner is not None and winner.layer == "dpi" and stream_spec and probe_fn is None:
            stream_dom_list = tuple(stream_spec.get("domains") or ())
            dpi_strat_id = winner.strategy_id
            for s_dom in (dom, *stream_dom_list):
                if s_dom:
                    self.apply_dpi_route_hot_reload(s_dom, dpi_strat_id, layer="dpi", save=False)
            cand_shard = (
                probe_host
                if (dom_is_stream and probe_host != dom)
                else _run_coro_sync(
                    discover_stream_shard(
                        str(stream_spec["discovery_url"]),
                        str(stream_spec["shard_regex"]),
                        proxy_url=None,
                        timeout=min(timeout, 4.0),
                    )
                )
            )
            s_root = stream_dom_list[0] if stream_dom_list else dom
            s_check = _run_coro_sync(
                probe_stream_shard(
                    cand_shard or "",
                    stream_domain=s_root,
                    probe_path=str(stream_spec["probe_path"]),
                    proxy_url=None,
                    timeout=min(timeout, 4.5),
                )
            )
            if s_check.get("ok"):
                stream_verified_shard = str(s_check.get("host") or cand_shard or "").strip().lower() or None
            elif in_dpi_only:
                tried.append(
                    {
                        "layer": "dpi",
                        "strategy_id": dpi_strat_id,
                        "ok": False,
                        "latency_ms": s_check.get("latency_ms"),
                        "error": f"stream_shard_unverified:{s_check.get('error') or s_check.get('stage') or 'failed'}",
                    }
                )
                stream_verified = False
                for fb_sid in winner.fallback_strategies or ():
                    if not fb_sid or fb_sid == dpi_strat_id:
                        continue
                    for s_dom in (dom, *stream_dom_list):
                        if s_dom:
                            self.apply_dpi_route_hot_reload(s_dom, fb_sid, layer="dpi", save=False)
                    fb_check = _run_coro_sync(
                        probe_stream_shard(
                            cand_shard or "",
                            stream_domain=s_root,
                            probe_path=str(stream_spec["probe_path"]),
                            proxy_url=None,
                            timeout=min(timeout, 4.5),
                        )
                    )
                    if fb_check.get("ok"):
                        stream_verified = True
                        stream_verified_shard = str(fb_check.get("host") or cand_shard or "").strip().lower() or None
                        winner = winner.model_copy(
                            update={
                                "strategy_id": fb_sid,
                                "ttfb_ms": fb_check.get("latency_ms"),
                            }
                        )
                        tried.append(
                            {
                                "layer": "dpi",
                                "strategy_id": fb_sid,
                                "ok": True,
                                "latency_ms": fb_check.get("latency_ms"),
                                "error": "",
                            }
                        )
                        break
                    tried.append(
                        {
                            "layer": "dpi",
                            "strategy_id": fb_sid,
                            "ok": False,
                            "latency_ms": fb_check.get("latency_ms"),
                            "error": f"stream_shard_unverified:{fb_check.get('error') or fb_check.get('stage') or 'failed'}",
                        }
                    )
            else:
                tried.append(
                    {
                        "layer": "dpi",
                        "strategy_id": dpi_strat_id,
                        "ok": False,
                        "latency_ms": s_check.get("latency_ms"),
                        "error": f"stream_shard_dpi_failed:{s_check.get('error') or s_check.get('stage') or 'failed'}",
                    }
                )
                winner = None
                allow_vpn = layers is None or "vpn" in {str(l).strip().lower() for l in layers}
                if eff_vpn_avail and allow_vpn:
                    v_res = _vpn_verify()
                    v_ok = bool(v_res.get("ok"))
                    tried.append(
                        {
                            "layer": "vpn",
                            "strategy_id": "vpn-select",
                            "ok": v_ok,
                            "latency_ms": v_res.get("latency_ms"),
                            "error": str(v_res.get("error") or ""),
                        }
                    )
                    if v_ok:
                        stream_verified_shard = str(v_res.get("host") or "").strip().lower() or stream_verified_shard
                        winner = Decision(
                            network_key=net_key,
                            domain=dom,
                            probe_host=eff_probe_host,
                            protocol=Protocol.TLS,
                            layer="vpn",
                            strategy_id="vpn-select",
                            ttfb_ms=v_res.get("latency_ms"),
                        )

        if winner is not None and winner.layer == "dpi" and probe_fn is None:
            sec_hosts = tuple(getattr(resolve_offload_target(dom), "secondary_probe_hosts", ()) or ())
            if sec_hosts:
                import httpx as _httpx

                def _probe_secondary_all(hosts: tuple[str, ...]) -> bool:
                    req_to = min(float(timeout), 3.0)
                    try:
                        with _httpx.Client(
                            timeout=_httpx.Timeout(req_to, read=req_to),
                            follow_redirects=False,
                            trust_env=False,
                        ) as client:
                            for s_host in hosts:
                                url = f"https://{s_host}/"
                                resp = client.head(url, headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"})
                                if resp.status_code == 405:
                                    resp = client.get(url, headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"})
                                if not (200 <= int(resp.status_code) < 500):
                                    return False
                        return True
                    except Exception:  # noqa: BLE001
                        return False

                sec_doms = (dom, *get_companion_domains(dom))
                for s_dom in sec_doms:
                    if s_dom:
                        self.apply_dpi_route_hot_reload(s_dom, winner.strategy_id, layer="dpi", save=False)
                if not _probe_secondary_all(sec_hosts):
                    secondary_verified = False
                    for fb_sid in winner.fallback_strategies or ():
                        if not fb_sid or fb_sid == winner.strategy_id:
                            continue
                        for s_dom in sec_doms:
                            if s_dom:
                                self.apply_dpi_route_hot_reload(s_dom, fb_sid, layer="dpi", save=False)
                        if _probe_secondary_all(sec_hosts):
                            secondary_verified = True
                            winner = winner.model_copy(update={"strategy_id": fb_sid})
                            break
                    if not secondary_verified:
                        tried.append(
                            {
                                "layer": "dpi",
                                "strategy_id": winner.strategy_id,
                                "ok": False,
                                "error": "secondary_probe_unverified",
                            }
                        )

        if pipe_res.get("skipped") == "unresolvable_dns":
            return {
                "ok": False,
                "domain": dom,
                "winner": None,
                "skipped": "unresolvable_dns",
                "tried": tried,
                "budget": pipe_res.get("budget"),
                "requires_admin": False,
            }

        winner_ms = winner.ttfb_ms if winner is not None else None
        hot_reloaded = False
        if winner is not None and pipe_res.get("skipped") != "pinned":
            pin_winner = bool(existing is not None and getattr(existing, "pinned", False))
            winner = winner.model_copy(update={"pinned": pin_winner})
            quic_set = set(get_quic_reject_domains()) | set(QUIC_HOSTLIST_DOMAINS)
            quic_seeded = False
            if winner.layer == "dpi" and (dom in quic_set or norm_dom in quic_set):
                st_q = self._get_storage()
                try:
                    prof = st_q.get_network_profile(net_key)
                    if bool((prof or {}).get("quic_blocked")):
                        st_q.save_decision(
                            Decision(
                                network_key=net_key,
                                domain=dom,
                                probe_host=eff_probe_host,
                                protocol=Protocol.QUIC,
                                layer="dpi",
                                strategy_id="quic_fallback_tcp",
                                status="active",
                            )
                        )
                        quic_seeded = True
                finally:
                    pass

            st_cl = self._get_storage()
            try:
                st_cl.save_decision(winner)
                self._sync_atomic_cluster_decisions(
                    st_cl,
                    net_key,
                    dom,
                    winner.layer,
                    winner.strategy_id,
                    pin_winner,
                    fallback_strategies=winner.fallback_strategies,
                    stream_probe_host=stream_verified_shard,
                )
                if is_geo_cluster and winner.layer in ("vpn", "dns"):
                    geo_peers = {d.strip().lower() for d in get_companion_domains(dom) if d.strip()}
                    if geo_peers:
                        for peer_dec in st_cl.get_decisions(net_key, active_only=True):
                            p_dom = (peer_dec.domain or "").strip().lower()
                            if (
                                peer_dec.protocol == Protocol.TLS
                                and p_dom in geo_peers
                                and peer_dec.layer == "direct"
                                and not getattr(peer_dec, "pinned", False)
                            ):
                                st_cl.save_decision(
                                    Decision(
                                        network_key=net_key,
                                        domain=p_dom,
                                        probe_host=peer_dec.probe_host,
                                        protocol=Protocol.TLS,
                                        layer=winner.layer,
                                        strategy_id=winner.strategy_id,
                                        status="active",
                                        consecutive_fails=0,
                                        pinned=False,
                                    )
                                )
            finally:
                pass

            logger.info(
                "find_best_bypass_for_domain(%s): winner=%s/%s",
                dom,
                winner.layer,
                winner.strategy_id or "direct",
            )
            if winner.layer == "dpi":
                yt_companions: list[str] = []
                if dom in ("youtube.com", "www.youtube.com") and winner.strategy_id:
                    sibling = "www.youtube.com" if dom == "youtube.com" else "youtube.com"
                    yt_companions = [sibling, "googlevideo.com"]
                    st_yt = self._get_storage()
                    try:
                        existing_tls_map = {
                            (d.domain or "").strip().lower(): d
                            for d in st_yt.get_decisions(net_key, active_only=False)
                            if d.protocol == Protocol.TLS and d.domain
                        }
                        for yt_dom in yt_companions:
                            prev_yt = existing_tls_map.get(yt_dom)
                            if prev_yt is not None and getattr(prev_yt, "pinned", False):
                                continue
                            st_yt.save_decision(
                                Decision(
                                    network_key=net_key,
                                    domain=yt_dom,
                                    protocol=Protocol.TLS,
                                    layer="dpi",
                                    strategy_id=winner.strategy_id,
                                    fallback_strategies=list(winner.fallback_strategies or []),
                                    status="active",
                                    consecutive_fails=0,
                                    pinned=False,
                                    source="runtime",
                                ),
                                preserve_subdomain=True,
                                source="runtime",
                            )
                    finally:
                        pass
                if in_dpi_only and winner.strategy_id and stream_verified and secondary_verified:
                    st_badge = self._get_storage()
                    try:
                        now_iso = _now_iso()
                        existing_prof = st_badge.get_network_profile(net_key) or {}
                        has_best_tls = bool(str(existing_prof.get("best_tls_strategy") or "").strip())
                        if not has_best_tls or dom in ("discord.com", "www.youtube.com", "youtube.com", "googlevideo.com"):
                            meta = dict(existing_prof.get("meta") or {})
                            meta["dpi_only_calibrated_at"] = now_iso
                            st_badge.save_network_profile(
                                net_key,
                                base_dns_id=str(existing_prof.get("base_dns_id") or ""),
                                best_tls_strategy=winner.strategy_id,
                                quic_blocked=bool(existing_prof.get("quic_blocked", True)),
                                calibrated_at=str(existing_prof.get("calibrated_at") or now_iso),
                                meta=meta,
                            )
                            st_badge.set_setting(f"dpi_only_calibrated:{net_key}", winner.strategy_id)
                    finally:
                        pass
                hr = self.apply_dpi_route_hot_reload(
                    dom,
                    winner.strategy_id,
                    layer="dpi",
                    fallback_strategies=winner.fallback_strategies,
                    probe_host=winner.probe_host,
                    pinned=pin_winner,
                )
                for yt_dom in yt_companions:
                    self.apply_dpi_route_hot_reload(
                        yt_dom,
                        winner.strategy_id,
                        layer="dpi",
                        fallback_strategies=winner.fallback_strategies,
                        save=False,
                    )
                hot_reloaded = bool(hr.get("hot_reloaded"))
                self.trigger_apply_configs()
                _sync_sb()
            elif winner.layer == "direct":
                self.apply_dpi_route_hot_reload(dom, None, layer="direct", probe_host=winner.probe_host, pinned=pin_winner)
                self.trigger_apply_configs()
                _sync_sb()
            else:
                if winner.layer in ("dns", "vpn"):
                    self.apply_dpi_route_hot_reload(dom, None, layer=winner.layer, probe_host=winner.probe_host, pinned=pin_winner)
                _save_and_apply(winner, reload_winws=False, reload_sb=True)

        failure_reason = ""
        needs_vpn = False
        verdict_reason = ""
        if winner is None:
            if in_dpi_only and pipe_res.get("skipped") != "unresolvable_dns":
                needs_vpn = True
                verdict_reason = DPI_ONLY_NEEDS_VPN_REASON
                failure_reason = DPI_ONLY_NEEDS_VPN_REASON
            else:
                dns_failed = any(t.get("layer") == "dns" and not t.get("ok") for t in tried)
                if dns_failed or is_geoblock_or_ai_domain(dom):
                    if foreign_vpn_reason == "no_vpn":
                        failure_reason = "SmartDNS недоступен, VPN не настроен"
                    elif foreign_vpn_reason == "only_ru_vpn":
                        failure_reason = "SmartDNS недоступен, нет зарубежных VPN-нод (только RU)"
                    elif foreign_vpn_reason == "all_foreign_dead" or any(t.get("layer") == "vpn" and not t.get("ok") for t in tried):
                        failure_reason = "SmartDNS недоступен, нет живых зарубежных VPN-нод"
                    elif dns_failed:
                        failure_reason = "SmartDNS недоступен"
            if failure_reason:
                st_err = self._get_storage()
                try:
                    st_err.record_domain_test(
                        net_key,
                        dom,
                        ok=False,
                        layer=(
                            "dpi"
                            if needs_vpn
                            else ("vpn" if foreign_vpn_reason in ("all_foreign_dead", "only_ru_vpn") else "dns")
                        ),
                        stage=("needs_vpn" if needs_vpn else "geo_escalation"),
                        error=failure_reason,
                    )
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    pass

        return {
            "ok": winner is not None,
            "domain": dom,
            "winner": (
                {"layer": winner.layer, "strategy_id": winner.strategy_id, "latency_ms": winner_ms}
                if winner is not None
                else None
            ),
            "needs_vpn": needs_vpn,
            "verdict_reason": verdict_reason,
            "tried": tried,
            "budget": pipe_res.get("budget"),
            "hot_reloaded": hot_reloaded,
            "requires_admin": bool(pipe_res.get("requires_admin")),
            "skipped": pipe_res.get("skipped"),
            "failure_reason": failure_reason,
            "rows": self.get_domain_rows(net_key=net_key),
        }

    def _is_default_on_dpi(self, st: Storage) -> bool:
        """Mirror `generate_and_apply_configs`'s `default_on_dpi` flag so hot-reload shares slot numbering."""
        stack_mode = (st.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
        if stack_mode == "dpi_only":
            dpi_def = (st.get_setting("dpi_only_default_route", "") or "").strip().lower()
            return dpi_def != "direct"
        has_real_vpn = st.has_usable_vpn()
        def_pol_action: str | None = None
        try:
            from netdoctor.core.policy_engine import PolicyEngine as _HrPolicyEngine

            def_pol_action = _HrPolicyEngine(st).get_default_policy().action
        except Exception:  # noqa: BLE001
            def_pol_action = None
        return def_pol_action == "dpi" or (not has_real_vpn and def_pol_action != "direct")

    def apply_dpi_route_hot_reload(
        self,
        domain: str,
        strategy_id: str | None,
        *,
        layer: str = "dpi",
        storage: Storage | None = None,
        net_key: str | None = None,
        fallback_strategies: list[str] | None = None,
        probe_host: str | None = None,
        save: bool = True,
        pinned: bool | None = None,
    ) -> dict[str, Any]:
        """Persist DPI/direct/dns/vpn domain route and atomically hot-reload dpi_routes.tsv/.ver with ZERO winws2 restart."""
        dom_clean = (domain or "").strip().lower()
        if not dom_clean:
            raise ValueError("domain is required")

        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            eff_nk = net_key
            if not eff_nk:
                eff_nk, _, _, _ = self._resolve_network_info(st)
            self._seed_default_strategies(st)
            strategies = {s.id: s for s in st.get_strategies()}
            if save:
                prev_row = st.get_decision_row(eff_nk, dom_clean, Protocol.TLS.value)
                eff_pinned = bool(pinned) if pinned is not None else bool(prev_row.get("pinned", False) if prev_row else False)
                dec = Decision(
                    network_key=eff_nk,
                    domain=dom_clean,
                    probe_host=probe_host,
                    protocol=Protocol.TLS,
                    layer=layer,
                    strategy_id=strategy_id,
                    fallback_strategies=list(fallback_strategies or []),
                    status="active",
                    consecutive_fails=0,
                    pinned=eff_pinned,
                    source=("user" if eff_pinned else "runtime"),
                )
                st.save_decision(dec, source=("user" if eff_pinned else "runtime"))

            hr_stack_mode = (st.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
            has_real_vpn = hr_stack_mode != "dpi_only" and st.has_usable_vpn()
            default_on_dpi = self._is_default_on_dpi(st)
            prof = st.get_network_profile(eff_nk)
            isp_best_tls = str((prof or {}).get("best_tls_strategy") or "").strip() or None
            prof_meta = (prof or {}).get("meta") if isinstance(prof, dict) else None
            best_by_fam = prof_meta.get("best_tls_by_family") if isinstance(prof_meta, dict) else None
            general_best_tls = (
                str(best_by_fam.get("general") or "").strip()
                if isinstance(best_by_fam, dict)
                else ""
            )
            if general_best_tls and general_best_tls in strategies:
                isp_best_tls = general_best_tls

            active_decs = list(st.get_decisions(eff_nk, active_only=True))
            if not save:
                active_decs = [
                    d for d in active_decs
                    if not ((d.domain or "").strip().lower() == dom_clean and d.protocol == Protocol.TLS)
                ]
                active_decs.append(
                    Decision(
                        network_key=eff_nk,
                        domain=dom_clean,
                        probe_host=probe_host,
                        protocol=Protocol.TLS,
                        layer=layer,
                        strategy_id=strategy_id,
                        fallback_strategies=list(fallback_strategies or []),
                        status="active",
                        consecutive_fails=0,
                        pinned=bool(pinned),
                    )
                )
            # Never allow unpinned `layer='direct'` on dpi_primary domains (in ANY mode).
            active_decs = [
                d for d in active_decs
                if not (
                    d.layer == "direct"
                    and not getattr(d, "pinned", False)
                    and is_dpi_primary_domain(d.domain or "")
                )
            ]

            hr_country_cc = self.geo_region.get_effective_country(eff_nk, storage=st)
            _hr_geo_r = st.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
            hr_geo_mode = _hr_geo_r if _hr_geo_r in ("auto_region", "always_vpn", "direct") else "auto_region"
            compiled_dyn = self._compile_dynamic_routing_rules(
                st,
                eff_nk,
                vpn_first=(st.get_setting("stack_mode", "hybrid").strip().lower() != "dpi_only"),
            )
            bundle_pass_domains = list(compiled_dyn.get("pass_domains") or ())
            bundle_dpi_domains = list(compiled_dyn.get("dpi_auth_domains") or ())
            if not has_real_vpn:
                _skip_seed = {
                    *(d.strip().lower() for d in bundle_dpi_domains if d and d.strip()),
                    *(d.strip().lower() for d in bundle_pass_domains if d and d.strip()),
                }
                for p_dom in get_dpi_primary_domains():
                    p_clean = (p_dom or "").strip().lower()
                    if p_clean and p_clean not in _skip_seed:
                        bundle_dpi_domains.append(p_clean)
                        _skip_seed.add(p_clean)

            tsv_path = self.configs_dir / "dpi_routes.tsv"
            ver_path = self.configs_dir / "dpi_routes.ver"
            with self._lock:
                prev_routes = dict(self._dpi_routes_cache)
                running_palette = dict(self._dpi_palette_index)
                _, palette, routes, _ = build_dpi_routes_and_palette(
                    active_decs,
                    strategies,
                    isp_best_tls=isp_best_tls,
                    default_on_dpi=default_on_dpi,
                    bundle_pass_domains=bundle_pass_domains,
                    bundle_dpi_domains=bundle_dpi_domains,
                    existing_palette_index=running_palette or None,
                    is_vpn_first=(has_real_vpn and hr_stack_mode != "dpi_only"),
                    country_cc=hr_country_cc,
                    geo_services_mode=hr_geo_mode,
                )
                self._dpi_palette_index = palette
                self._dpi_routes_cache = routes
                matched_slot = (lookup_dpi_slot_match(dom_clean, routes) or ("", 0))[1]
                if routes == prev_routes and tsv_path.is_file() and ver_path.is_file():
                    return {
                        "ok": True,
                        "hot_reloaded": False,
                        "restarted": False,
                        "domain": dom_clean,
                        "layer": layer,
                        "strategy_id": strategy_id,
                        "strategy_slot": matched_slot,
                        "tsv_path": str(tsv_path),
                        "ver_path": str(ver_path),
                        "version": "",
                    }
                tsv_path, ver_path, ver_token = update_dpi_routes_atomic(self.configs_dir, routes)
        finally:
            if own_st:
                pass

        return {
            "ok": True,
            "hot_reloaded": True,
            "restarted": False,
            "domain": dom_clean,
            "layer": layer,
            "strategy_id": strategy_id,
            "strategy_slot": matched_slot,
            "tsv_path": str(tsv_path),
            "ver_path": str(ver_path),
            "version": ver_token,
        }

    def _read_current_dpi_routes_map(self) -> tuple[dict[str, int], bool]:
        tsv_path = self.configs_dir / "dpi_routes.tsv"
        if tsv_path.is_file():
            parsed: dict[str, int] = {}
            try:
                for line in tsv_path.read_text(encoding="ascii", errors="ignore").splitlines():
                    parts = line.strip().split("\t")
                    if len(parts) == 2 and parts[0].strip():
                        try:
                            parsed[parts[0].strip().lower()] = int(parts[1].strip())
                        except ValueError:
                            continue
                return parsed, True
            except OSError:
                pass
        with self._lock:
            return dict(self._dpi_routes_cache), False

    def stage_dpi_routes_temporary(
        self,
        domains: Iterable[str],
        strategy_id: str,
        *,
        storage: Storage | None = None,
        net_key: str | None = None,
        slot_override: int | None = None,
    ) -> dict[str, Any]:
        """Temporarily write strategy slot for domains into dpi_routes.tsv/.ver without touching DB or sing-box."""
        clean_domains = list(
            dict.fromkeys(str(d or "").strip().lower().strip(".") for d in domains if str(d or "").strip())
        )
        sid = str(strategy_id or "").strip()
        if not clean_domains or (slot_override is None and not sid):
            return {"ok": False, "error": "missing_domains_or_strategy"}

        if slot_override is not None:
            slot = int(slot_override)
        else:
            own_st = storage is None
            st = storage if storage is not None else self._get_storage()
            try:
                palette = dict(self._dpi_palette_index)
                if sid not in palette:
                    eff_nk = net_key
                    if not eff_nk:
                        eff_nk, _, _, _ = self._resolve_network_info(st)
                    self._seed_default_strategies(st)
                    strategies = {s.id: s for s in st.get_strategies()}
                    prof = st.get_network_profile(eff_nk)
                    isp_best_tls = str((prof or {}).get("best_tls_strategy") or "").strip() or None
                    start_idx = 1 if self._is_default_on_dpi(st) else 2
                    _, canonical_palette = build_dpi_palette(
                        strategies, isp_best_tls=isp_best_tls, start_index=start_idx
                    )
                    if not palette or min(palette.values(), default=0) != start_idx:
                        palette = canonical_palette
                    elif sid in canonical_palette:
                        palette.setdefault(sid, canonical_palette[sid])
            finally:
                if own_st:
                    pass

            slot = int(palette.get(sid) or 0)
            if slot <= 0:
                return {"ok": False, "error": f"strategy_not_in_palette:{sid}"}

        with self._lock:
            prev_routes, had_tsv = self._read_current_dpi_routes_map()
            staged_routes = dict(prev_routes)
            for dom in clean_domains:
                staged_routes[dom] = slot
            tsv_path, ver_path, ver_token = update_dpi_routes_atomic(self.configs_dir, staged_routes)
        return {
            "ok": True,
            "prev_routes": prev_routes,
            "had_tsv": had_tsv,
            "strategy_id": sid,
            "slot": slot,
            "domains": clean_domains,
            "tsv_path": str(tsv_path),
            "ver_path": str(ver_path),
            "version": ver_token,
        }

    def restore_dpi_routes_snapshot(self, snapshot: dict[str, Any]) -> bool:
        """Restore dpi_routes.tsv/.ver from a snapshot captured by `stage_dpi_routes_temporary`."""
        if not isinstance(snapshot, dict) or "prev_routes" not in snapshot:
            return False
        prev_routes = dict(snapshot.get("prev_routes") or {})
        snap_domains = [
            str(d or "").strip().lower().strip(".")
            for d in (snapshot.get("domains") or ())
            if str(d or "").strip()
        ]
        with self._lock:
            tsv_path = self.configs_dir / "dpi_routes.tsv"
            ver_path = self.configs_dir / "dpi_routes.ver"
            if snap_domains:
                current_routes, _ = self._read_current_dpi_routes_map()
                merged = dict(current_routes)
                for dom in snap_domains:
                    if dom in prev_routes:
                        merged[dom] = prev_routes[dom]
                    else:
                        merged.pop(dom, None)
            else:
                merged = prev_routes
            if not snapshot.get("had_tsv", True) and not merged:
                tsv_path.unlink(missing_ok=True)
                ver_path.unlink(missing_ok=True)
                self._dpi_routes_cache = {}
                return True
            update_dpi_routes_atomic(self.configs_dir, merged)
            self._dpi_routes_cache = merged
        return True

    def select_speculative_dpi_preset(self, storage: Storage | None = None, net_key: str | None = None) -> str:
        """Pick the best proven live TLS DPI preset for the current network."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            eff_nk = net_key
            if not eff_nk:
                eff_nk, _, _, _ = self._resolve_network_info(st)
            strategies = {s.id: s for s in st.get_strategies() if s.protocol == Protocol.TLS}
            if hasattr(st, "get_top_strategies_for_network"):
                for cand in st.get_top_strategies_for_network(eff_nk, limit=4):
                    if cand and (not strategies or cand in strategies):
                        return cand
            prof = st.get_network_profile(eff_nk)
            best_tls = str((prof or {}).get("best_tls_strategy") or "").strip()
            if best_tls and (not strategies or best_tls in strategies):
                return best_tls
            counts: dict[str, int] = {}
            for d in st.get_decisions(eff_nk, active_only=True):
                if (
                    d.layer == "dpi"
                    and d.strategy_id
                    and (not strategies or d.strategy_id in strategies)
                    and d.throughput_kbps is not None
                ):
                    counts[d.strategy_id] = counts.get(d.strategy_id, 0) + 1
            if counts:
                return max(counts.items(), key=lambda kv: (kv[1], kv[0]))[0]
            if strategies:
                palette_strats, _ = build_dpi_palette(strategies)
                if palette_strats:
                    return palette_strats[0].id
                return next(iter(strategies.keys()))
            return DEFAULT_STRATEGIES[0].id
        finally:
            if own_st:
                pass

    def on_internet_recovered(self) -> dict[str, Any]:
        """Refresh winws2 Lua routes on offline->online recovery without killing live sing-box sockets."""
        ver_token = None
        try:
            ver_token = bump_dpi_routes_ver_atomic(self.configs_dir)
        except Exception:
            ver_token = None
        return {
            "ok": True,
            "closed_all_connections": False,
            "bumped_dpi_ver": bool(ver_token),
            "version": ver_token or "",
        }

    def find_best_bypass_for_app(
        self,
        exe_path: str,
        *,
        timeout: float = 3.0,
        probe_fn: Any | None = None,
        dns_roll_fn: Any | None = None,
        dpi_wave_fn: Any | None = None,
        udp_check_fn: Any | None = None,
        vpn_switch_fn: Any | None = None,
        allow_downshift: bool = True,
        deep_search: bool = False,
        budget: str = "interactive",
    ) -> dict[str, Any]:
        """Universal per-app bypass selector with full ladder `direct -> dns -> dpi -> vpn`."""
        budget_prof = get_budget_profile(budget)
        raw = (exe_path or "").strip()
        if not raw:
            raise ValueError("Укажите путь или имя .exe программы")
        norm_raw = normalize_exe_path(raw) or raw

        st = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(st)
            self._seed_default_strategies(st)
            strategies = list(st.get_strategies())
            has_real_vpn = st.has_usable_vpn()
            stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            group_apps = st.get_app_group(norm_raw) or st.get_app_group(raw)
            group_exes = [str(a["exe_path"]) for a in group_apps if a.get("exe_path")] or [norm_raw]
            observed_domains: list[str] = []
            seen_doms: set[str] = set()
            for g_exe in group_exes:
                for ad in st.get_app_domains(g_exe):
                    dom = str(ad.get("domain") or "").strip().lower()
                    if dom and dom not in seen_doms:
                        seen_doms.add(dom)
                        observed_domains.append(dom)
            main_app = st.get_app(norm_raw) or st.get_app(raw) or (group_apps[0] if group_apps else None)
            prev_route_mode = str((main_app or {}).get("route_mode") or "auto").strip().lower()
            if prev_route_mode not in APP_ROUTE_MODES:
                prev_route_mode = "auto"
            has_raw_sockets = any(bool(a.get("has_raw_sockets")) for a in group_apps)
        finally:
            pass

        # Merge recent/failed events from RAM ring buffer (last 5 minutes)
        group_set_low = {g.lower() for g in group_exes}
        group_names_low = {Path(g.replace("\\", "/")).name.lower() for g in group_exes}
        raw_socket_failures: list[dict[str, Any]] = []
        recent_events = self.app_graph.get_recent_failed_sockets(window_sec=300.0)
        for ev in recent_events:
            ev_exe = str(ev.get("exe_path") or "").strip().lower()
            ev_name = Path(ev_exe.replace("\\", "/")).name.lower() if ev_exe else ""
            if ev_exe not in group_set_low and ev_name not in group_names_low:
                continue
            target = str(ev.get("target") or "").strip().lower()
            host_part = target.rsplit(":", 1)[0] if ":" in target and not target.startswith("[") else target
            is_ip_target = is_ip_address(host_part)
            if host_part and "." in host_part and not is_ip_target:
                if host_part not in seen_doms:
                    seen_doms.add(host_part)
                    observed_domains.append(host_part)
            else:
                raw_socket_failures.append(ev)

            # Step: guard empty targets — never mark an app 'direct' blindly when zero targets exist
        procs = self._collect_processes_state()
        sb_running = bool((procs.get("sing-box") or {}).get("running"))
        can_mutate_route_mode = str(budget or "").strip().lower() != "background"
        tried: list[dict[str, Any]] = []

        def _app_res(
            ok: bool,
            route_mode: str,
            winner: dict[str, Any] | None = None,
            *,
            exit_ip_changed: bool = False,
            targets: list[str] | None = None,
            **extra: Any,
        ) -> dict[str, Any]:
            out: dict[str, Any] = {
                "ok": ok, "exe_path": raw, "group": group_exes, "prev_route_mode": prev_route_mode,
                "route_mode": route_mode, "winner": winner, "exit_ip_changed": exit_ip_changed,
                "targets": observed_domains if targets is None else targets, "tried": tried,
            }
            out.update(extra)
            return out

        if not observed_domains and not raw_socket_failures:
            return _app_res(False, prev_route_mode, targets=[], reason="no_observed_targets")

        st_ph = self._get_storage()
        try:
            probe_hosts = {d: resolve_probe_host(d, storage=st_ph, net_key=net_key) for d in observed_domains}
        finally:
            pass

        def _classify_probe(dom: str, *, proxy_url: str | None = None) -> dict[str, Any]:
            p_host = probe_hosts.get(dom, dom)
            if probe_fn is not None:
                res = probe_fn(dom, proxy_url=proxy_url, timeout=timeout)
                raw_d = _run_coro_sync(res) if inspect.isawaitable(res) else res
                if isinstance(raw_d, dict):
                    ok_v = bool(raw_d.get("ok"))
                    verdicts = list(raw_d.get("verdicts") or [])
                    if not verdicts and not ok_v:
                        if raw_d.get("dns_poison"):
                            verdicts.append(VerdictClass.DNS_POISON)
                        elif raw_d.get("geo_block") or raw_d.get("http_status") in (403, 451):
                            verdicts.append(VerdictClass.GEO_BLOCK)
                        elif raw_d.get("stall"):
                            verdicts.append(VerdictClass.THROTTLE)
                        elif raw_d.get("ip_block"):
                            verdicts.append(VerdictClass.IP_BLOCK)
                        else:
                            verdicts.append(VerdictClass.SNI_DPI)
                    return {
                        "domain": dom,
                        "probe_host": p_host,
                        "ok": ok_v,
                        "verdicts": verdicts or ([VerdictClass.OK] if ok_v else [VerdictClass.SNI_DPI]),
                        "ip": str(raw_d.get("ip") or "127.0.0.1"),
                        "latency_ms": raw_d.get("latency_ms"),
                        "error": str(raw_d.get("error") or ""),
                    }
                probes = raw_d
            else:
                if proxy_url:
                    res_d = dict(_run_coro_sync(probe_domain_connectivity(p_host, proxy_url=proxy_url, timeout=timeout)))
                    ok_v = bool(res_d.get("ok"))
                    return {
                        "domain": dom,
                        "probe_host": p_host,
                        "ok": ok_v,
                        "verdicts": [VerdictClass.OK] if ok_v else [VerdictClass.SNI_DPI],
                        "ip": "127.0.0.1",
                        "latency_ms": res_d.get("latency_ms"),
                        "error": str(res_d.get("error") or ""),
                    }
                probes = _run_coro_sync(
                    run_fast_triage_probes(
                        dom,
                        timeout=timeout,
                        **({"probe_host": p_host} if p_host != dom else {}),
                    )
                )

            if probes.dns.system != "ok" and probes.dns.doh != "ok" and p_host == dom:
                return {
                    "domain": dom,
                    "probe_host": p_host,
                    "ok": True,
                    "verdicts": [VerdictClass.OK],
                    "ip": "",
                    "latency_ms": None,
                    "error": "",
                    "skipped": "unresolvable_dns",
                }
            rep = classify_probes(domain=dom, probes=probes, bypass_active=False)
            ip_val = probes.tcp.target_ip or (
                probes.dns.doh_ips[0] if probes.dns.doh_ips else (probes.dns.system_ips[0] if probes.dns.system_ips else "127.0.0.1")
            )
            ok_v = rep.verdicts == [VerdictClass.OK] or (
                VerdictClass.QUIC_BLOCK in rep.verdicts
                and not any(
                    v in rep.verdicts
                    for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.IP_BLOCK, VerdictClass.DNS_POISON, VerdictClass.GEO_BLOCK)
                )
            )
            return {
                "domain": dom,
                "probe_host": p_host,
                "ok": ok_v,
                "verdicts": list(rep.verdicts),
                "probes": probes,
                "ip": ip_val,
                "latency_ms": probes.tls.ttfb_ms or probes.tcp.rtt_ms,
                "error": "" if ok_v else (", ".join(v.value for v in rep.verdicts) or "probe_failed"),
            }

        def _save_empirical(results: list[dict[str, Any]], *, verdicts_override: list[VerdictClass] | None = None, layer: str = "direct", action: str = "none") -> None:
            if not results:
                return
            st_v = self._get_storage()
            try:
                for r in results:
                    if r.get("skipped") in ("bare_cdn_apex", "unresolvable_dns"):
                        continue
                    v_list = list(verdicts_override or r.get("verdicts") or [VerdictClass.OK])
                    p_obj = r.get("probes") or ProbesSummary()
                    st_v.save_verdict(
                        net_key,
                        build_empirical_verdict_report(
                            r["domain"],
                            p_obj,
                            v_list,
                            recommended_layer=layer,
                            recommended_action=action,
                        ),
                        protocol=Protocol.TLS,
                    )
            finally:
                pass

        def _run_auto_ladder() -> dict[str, Any] | None:
            # Step 1: direct via IP_UNICAST_IF
            direct_results = [_classify_probe(d, proxy_url=None) for d in observed_domains]
            failing = [r for r in direct_results if not r["ok"]]
            raw_broken = bool(raw_socket_failures)
            direct_ok = (not failing) and (not raw_broken)
            tried.append({"layer": "direct", "ok": direct_ok, "failed_domains": [r["domain"] for r in failing]})
            if direct_ok:
                _save_empirical(direct_results, verdicts_override=[VerdictClass.OK], layer="direct", action="none")
                st_d = self._get_storage()
                cleared_vpn = 0
                try:
                    if can_mutate_route_mode:
                        self.app_graph.set_route_mode(st_d, raw, "auto", include_group=True)
                    stale_vpn_keys = [
                        (d.domain, d.protocol.value)
                        for d in st_d.get_decisions(net_key, active_only=False)
                        if d.layer == "vpn"
                        and not getattr(d, "pinned", False)
                        and d.domain.strip().lower() in seen_doms
                    ]
                    if stale_vpn_keys:
                        cleared_vpn = st_d.delete_decisions(net_key, stale_vpn_keys)
                finally:
                    pass
                if (can_mutate_route_mode and prev_route_mode != "auto") or cleared_vpn > 0:
                    self.trigger_apply_configs()
                    if sb_running:
                        self.sync_rulesets_live()
                eff_mode = "auto" if can_mutate_route_mode else prev_route_mode
                return _app_res(
                    True,
                    eff_mode,
                    {"layer": "direct", "mode": eff_mode},
                    exit_ip_changed=(can_mutate_route_mode and prev_route_mode in ("vpn", "tcp_vpn_udp_direct")),
                )

            remaining_failing = list(failing)

            # Step 2: dns (DNS_POISON or GEO_BLOCK) — via unified pipeline
            dns_candidates = [
                r
                for r in remaining_failing
                if (VerdictClass.DNS_POISON in r["verdicts"] or VerdictClass.GEO_BLOCK in r["verdicts"])
            ]
            if dns_candidates:
                dns_resolved: list[Decision] = []
                dns_healed_doms: set[str] = set()
                st_dns = self._get_storage()
                try:
                    async def _app_dns_batch() -> list[dict[str, Any]]:
                        return await asyncio.gather(
                            *(
                                run_strategy_pipeline(
                                    network_key=net_key,
                                    domain=r["domain"],
                                    ip=str(r.get("ip") or ""),
                                    verdicts=r["verdicts"],
                                    protocol=Protocol.TLS,
                                    budget=budget,
                                    storage=st_dns,
                                    can_dns=True,
                                    vpn_available=False,
                                    layers=("dns",),
                                    probe_host=str(r.get("probe_host") or r["domain"]),
                                    dns_roll_fn=dns_roll_fn,
                                    timeout=timeout,
                                    fallback_to_degraded=False,
                                )
                                for r in dns_candidates
                            )
                        )

                    for r, p_res in zip(dns_candidates, _run_coro_sync(_app_dns_batch())):
                        dec = p_res.get("decision")
                        p_host = str(r.get("probe_host") or r["domain"])
                        eff_ph = p_host if p_host != r["domain"] else None
                        if isinstance(dec, Decision) and dec.layer == "dns" and (dec.ttfb_ms is not None or dns_roll_fn is not None):
                            dec = dec.model_copy(update={"domain": r["domain"], "probe_host": eff_ph})
                            dns_resolved.append(dec)
                            dns_healed_doms.add(r["domain"])
                    if dns_resolved:
                        for dec in dns_resolved:
                            st_dns.save_decision(dec)
                        remaining_failing = [r for r in remaining_failing if r["domain"] not in dns_healed_doms]
                        if not remaining_failing and not raw_broken and can_mutate_route_mode:
                            self.app_graph.set_route_mode(st_dns, raw, "auto", include_group=True)
                finally:
                    pass
                if dns_resolved:
                    self.trigger_apply_configs()
                    _save_empirical(
                        [r for r in dns_candidates if r["domain"] in dns_healed_doms],
                        layer="dns",
                        action=str(dns_resolved[0].strategy_id or "smartdns"),
                    )
                    if not remaining_failing and not raw_broken:
                        tried.append({"layer": "dns", "ok": True, "domains": [d.domain for d in dns_resolved]})
                        eff_mode = "auto" if can_mutate_route_mode else prev_route_mode
                        return _app_res(
                            True,
                            eff_mode,
                            {"layer": "dns", "mode": eff_mode, "strategy_id": dns_resolved[0].strategy_id},
                            exit_ip_changed=(can_mutate_route_mode and prev_route_mode in ("vpn", "tcp_vpn_udp_direct")),
                        )
                tried.append({"layer": "dns", "ok": False, "domains": [r["domain"] for r in dns_candidates]})

            # Step 3: dpi (concurrent B1 parallel waves via unified pipeline + Zero-Restart hot-reload)
            dpi_candidates = [
                r
                for r in remaining_failing
                if (probe_fn is not None or (r.get("ip") and r.get("ip") != "127.0.0.1"))
                and r.get("skipped") not in ("bare_cdn_apex", "unresolvable_dns")
                and VerdictClass.GEO_BLOCK not in r["verdicts"]
                and any(v in r["verdicts"] for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.UNKNOWN))
            ]
            if dpi_candidates and not raw_broken:
                dpi_winners: list[Decision] = []
                dpi_healed_doms: set[str] = set()
                st_dpi = self._get_storage()
                try:
                    async def _eval_dpi_batch() -> list[dict[str, Any]]:
                        sem = asyncio.Semaphore(4)

                        async def _one(rec: dict[str, Any]) -> dict[str, Any]:
                            async with sem:
                                return await run_strategy_pipeline(
                                    network_key=net_key,
                                    domain=rec["domain"],
                                    ip=str(rec.get("ip") or ""),
                                    verdicts=rec["verdicts"],
                                    candidates=strategies,
                                    protocol=Protocol.TLS,
                                    budget=budget,
                                    storage=st_dpi,
                                    bin_dir=self.bin_dir,
                                    configs_dir=self.configs_dir,
                                    vpn_available=False,
                                    can_dns=False,
                                    deep_search=deep_search,
                                    layers=("dpi",),
                                    probe_host=str(rec.get("probe_host") or rec["domain"]),
                                    dpi_wave_fn=dpi_wave_fn,
                                    fallback_to_degraded=False,
                                )

                        return await asyncio.gather(*(_one(rec) for rec in dpi_candidates))

                    raw_wave_pairs = [
                        (rec, res.get("decision"))
                        for rec, res in zip(dpi_candidates, _run_coro_sync(_eval_dpi_batch()))
                    ]

                    for r, dec in raw_wave_pairs:
                        if isinstance(dec, Decision) and dec.layer == "dpi" and dec.strategy_id:
                            p_host = str(r.get("probe_host") or r["domain"])
                            eff_ph = p_host if p_host != r["domain"] else None
                            dec = dec.model_copy(update={"domain": r["domain"], "probe_host": eff_ph})
                            dpi_winners.append(dec)
                            dpi_healed_doms.add(r["domain"])
                            self.apply_dpi_route_hot_reload(
                                r["domain"],
                                dec.strategy_id,
                                layer="dpi",
                                storage=st_dpi,
                                net_key=net_key,
                                fallback_strategies=dec.fallback_strategies,
                                probe_host=eff_ph,
                            )
                    remaining_failing = [r for r in remaining_failing if r["domain"] not in dpi_healed_doms]
                    if not remaining_failing:
                        if can_mutate_route_mode:
                            self.app_graph.set_route_mode(st_dpi, raw, "auto", include_group=True)
                        _save_empirical(
                            [r for r in dpi_candidates if r["domain"] in dpi_healed_doms],
                            layer="dpi",
                            action=str(dpi_winners[0].strategy_id or "dpi"),
                        )
                finally:
                    pass

                if not remaining_failing and dpi_winners:
                    if can_mutate_route_mode and prev_route_mode in ("vpn", "tcp_vpn_udp_direct"):
                        self.trigger_apply_configs()
                        if sb_running:
                            self.sync_rulesets_live()
                    tried.append({"layer": "dpi", "ok": True, "strategies": [d.strategy_id for d in dpi_winners]})
                    eff_mode = "auto" if can_mutate_route_mode else prev_route_mode
                    return _app_res(
                        True,
                        eff_mode,
                        {"layer": "dpi", "mode": eff_mode, "strategy_id": dpi_winners[0].strategy_id},
                        exit_ip_changed=(can_mutate_route_mode and prev_route_mode in ("vpn", "tcp_vpn_udp_direct")),
                        hot_reloaded=True,
                    )
                tried.append({"layer": "dpi", "ok": False, "domains": [r["domain"] for r in dpi_candidates]})

            return None

        def _try_vpn_escalation(*, switch_node: bool = False) -> tuple[bool, dict[str, Any], str]:
            if not has_real_vpn or stack_mode == "dpi_only":
                return False, {"ok": False, "reason": "no_usable_vpn"}, "no_usable_vpn"
            if switch_node:
                if vpn_switch_fn is not None:
                    vpn_switch_fn()
                else:
                    self.rotate_vpn_node()
            udp_check = (
                dict(udp_check_fn())
                if udp_check_fn is not None
                else self.check_vpn_udp_reachability()
            )
            if has_raw_sockets and not udp_check.get("ok"):
                return False, udp_check, str(udp_check.get("reason") or "udp_unavailable")

            if can_mutate_route_mode:
                st_v = self._get_storage()
                try:
                    self.app_graph.set_route_mode(st_v, raw, "vpn", include_group=True)
                finally:
                    pass
                self.trigger_apply_configs()

            probe_port = self._vpn_probe_port if _is_tcp_port_open(self._vpn_probe_port) else self._mixed_port
            proxy_arg = f"http://127.0.0.1:{probe_port}" if sb_running or probe_fn is not None else None
            vpn_results = [_classify_probe(d, proxy_url=proxy_arg) for d in observed_domains]
            if any(not r["ok"] for r in vpn_results):
                return False, udp_check, next(r["error"] or f"failed:{r['domain']}" for r in vpn_results if not r["ok"])
            _save_empirical(
                vpn_results,
                verdicts_override=[VerdictClass.IP_BLOCK if raw_socket_failures else VerdictClass.DPI_UNBYPASSABLE],
                layer="vpn",
                action="vpn_outbound",
            )
            return True, udp_check, ""

        # If already in VPN and failing, try rotating VPN node first and/or checking auto (direct -> dns -> dpi)
        if prev_route_mode == "vpn":
            ok_v1, udp_chk, err_v1 = _try_vpn_escalation(switch_node=False)
            tried.append({"layer": "vpn", "ok": ok_v1, "error": err_v1})
            if not ok_v1:
                ok_v2, udp_chk2, err_v2 = _try_vpn_escalation(switch_node=True)
                tried.append({"layer": "vpn_switch", "ok": ok_v2, "error": err_v2})
                if ok_v2:
                    return _app_res(True, "vpn", {"layer": "vpn", "mode": "vpn"}, udp_check=udp_chk2)
                auto_res = _run_auto_ladder()
                if auto_res is not None:
                    return auto_res
                return _app_res(False, "vpn", udp_check=udp_chk2)
            return _app_res(True, "vpn", {"layer": "vpn", "mode": "vpn"}, udp_check=udp_chk)

        auto_res = _run_auto_ladder()
        if auto_res is not None:
            return auto_res

        # Step 4: Escalate entire dynamic group to route_mode='vpn' (forbidden in `background` budget)
        if not budget_prof["allow_app_vpn_escalation"] or not can_mutate_route_mode:
            tried.append({"layer": "vpn", "ok": False, "error": "forbidden_in_background_budget"})
            return _app_res(False, prev_route_mode, udp_check={"ok": False, "reason": "forbidden_in_background_budget"})
        ok_vpn, udp_chk, err_vpn = _try_vpn_escalation(switch_node=False)
        tried.append({"layer": "vpn", "ok": ok_vpn, "error": err_vpn})
        if ok_vpn:
            return _app_res(True, "vpn", {"layer": "vpn", "mode": "vpn"}, exit_ip_changed=(prev_route_mode != "vpn"), udp_check=udp_chk)

        if can_mutate_route_mode:
            st_restore = self._get_storage()
            try:
                self.app_graph.set_route_mode(st_restore, raw, prev_route_mode, include_group=True)
            finally:
                pass
        return _app_res(False, prev_route_mode, udp_check=udp_chk)

    def find_best_bypass_for_bundle(
        self,
        bundle_id_or_exe: str,
        *,
        timeout: float = 3.0,
        probe_fn: Any | None = None,
        udp_check_fn: Any | None = None,
        allow_downshift: bool = True,
        budget: str = "interactive",
    ) -> dict[str, Any]:
        """Backward-compatible wrapper around bundle mode selection (without external CLOUD_GAMING_BEACONS / 32KB)."""
        budget_prof = get_budget_profile(budget)
        raw = (bundle_id_or_exe or "").strip()
        if not raw:
            raise ValueError("Укажите игру, программу или имя .exe процесса")

        st = self._get_storage()
        try:
            net_key, _, _, _ = self._resolve_network_info(st)
            bundles = load_bundles(self.bundles_path, storage=st)
            raw_low = raw.lower()
            bundle = next((b for b in bundles if b.id.lower() == raw_low or b.name.lower() == raw_low), None)
            if bundle is None:
                bundle = match_process_to_bundle(raw, bundles, exe_path=raw)
            if bundle is None and (".exe" in raw_low or "/" in raw or "\\" in raw):
                exe_name = Path(raw.replace("\\", "/")).name
                if exe_name:
                    created = self.add_custom_bundle(Path(exe_name).stem or exe_name, exe_name, mode="direct_clean")
                    bundles = load_bundles(self.bundles_path, storage=st)
                    bundle = next((b for b in bundles if b.id == created.get("id")), None)
            if bundle is None:
                raise ValueError(f"Не найден профиль приложения или .exe: {raw}")

            mode_map = st.get_bundle_modes(net_key)
            rec = mode_map.get(bundle.id) or {}
            prev_mode = str(rec.get("mode") or bundle.default_mode or "direct_clean").strip().lower()
            if prev_mode not in BUNDLE_MODES:
                prev_mode = "direct_clean"
            has_real_vpn = st.has_usable_vpn()
            stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            probe_targets = list(dict.fromkeys(bundle.auth_domains))
            for proc_n in bundle.processes:
                for ad in st.get_app_domains(proc_n):
                    d_s = str(ad.get("domain") or "").strip().lower()
                    if d_s and d_s not in probe_targets:
                        probe_targets.append(d_s)
            probe_hosts = {d: resolve_probe_host(d, storage=st, net_key=net_key) for d in probe_targets}
        finally:
            pass

        running_map = expand_running_bundle_processes([bundle])
        is_running = bool((running_map.get(bundle.id) or {}).get("running"))
        procs = self._collect_processes_state()
        sb_running = bool((procs.get("sing-box") or {}).get("running"))

        def _probe_targets(proxy_url: str | None) -> tuple[bool, float | None, str]:
            if not probe_targets:
                return True, None, ""
            latencies: list[float] = []
            for dom in probe_targets:
                if probe_fn is not None:
                    res = probe_fn(dom, proxy_url=proxy_url, timeout=timeout)
                    res_d = dict(_run_coro_sync(res)) if inspect.isawaitable(res) else dict(res)
                else:
                    target_host = probe_hosts.get(dom, dom)
                    res_d = dict(_run_coro_sync(probe_domain_connectivity(target_host, proxy_url=proxy_url, timeout=timeout)))
                if not res_d.get("ok"):
                    return False, None, str(res_d.get("error") or f"failed:{dom}")
                if res_d.get("latency_ms") is not None:
                    latencies.append(float(res_d["latency_ms"]))
            avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
            return True, avg_ms, ""

        bundle_procs_low = {p.lower() for p in bundle.processes}
        with self.orchestrator.monitor._lock:
            has_alert_16kb = any(
                bool(a.get("stalled_16kb"))
                and (
                    str(a.get("bundle_id") or "").lower() == bundle.id.lower()
                    or str(a.get("process") or "").lower() in bundle_procs_low
                )
                for a in self.orchestrator.monitor.pending_bundle_alerts
            )
            has_stat_16kb = any(
                int(cnt.get("stalled_16kb", 0)) > 0
                and (p_name.lower() in bundle_procs_low or match_process_to_bundle(p_name, [bundle]) is not None)
                for p_name, cnt in self.orchestrator.monitor._last_stalled_direct_procs.items()
            )
        has_16kb_tcp_stall = has_alert_16kb or has_stat_16kb

        if allow_downshift:
            ladder = ["direct_clean", "direct_dpi", "tcp_vpn_udp_direct", "vpn"]
        else:
            start_idx = BUNDLE_MODES.index(prev_mode) if prev_mode in BUNDLE_MODES else 0
            ladder = list(BUNDLE_MODES[start_idx + 1 :]) or [prev_mode]

        tried: list[dict[str, Any]] = []
        winner_mode: str | None = None
        udp_check: dict[str, Any] = {"ok": True, "reason": ""}

        for cand_mode in ladder:
            if (
                cand_mode == "direct_dpi"
                and not allow_downshift
                and has_16kb_tcp_stall
                and has_real_vpn
                and stack_mode != "dpi_only"
            ):
                tried.append({"mode": "direct_dpi", "ok": False, "latency_ms": None, "error": "skipped_16kb_tcp_stall"})
                continue
            if cand_mode in ("vpn", "tcp_vpn_udp_direct"):
                if not budget_prof["allow_app_vpn_escalation"] and prev_mode not in ("vpn", "tcp_vpn_udp_direct"):
                    tried.append({"mode": cand_mode, "ok": False, "latency_ms": None, "error": "forbidden_in_background_budget"})
                    continue
                if not has_real_vpn or stack_mode == "dpi_only":
                    tried.append({"mode": cand_mode, "ok": False, "latency_ms": None, "error": "no_usable_vpn"})
                    continue
                if cand_mode == "vpn":
                    udp_check = (
                        dict(udp_check_fn())
                        if udp_check_fn is not None
                        else self.check_vpn_udp_reachability()
                    )
                    if not udp_check.get("ok") and bundle.category == "game" and bundle.coupling == "tight":
                        tried.append(
                            {
                                "mode": "vpn",
                                "ok": False,
                                "latency_ms": None,
                                "error": str(udp_check.get("reason") or "udp_unavailable"),
                            }
                        )
                        continue

            mode_res = self.set_bundle_mode(bundle.id, cand_mode, pinned=False, defer_if_active=False)
            if probe_fn is None and isinstance(mode_res, dict) and mode_res.get("winws_reloaded"):
                time.sleep(0.25)
            if cand_mode in ("vpn", "tcp_vpn_udp_direct") and sb_running:
                probe_port = self._vpn_probe_port if _is_tcp_port_open(self._vpn_probe_port) else self._mixed_port
                proxy_arg = f"http://127.0.0.1:{probe_port}"
            else:
                proxy_arg = None
            ok_step, step_ms, step_err = _probe_targets(proxy_arg)
            tried.append({"mode": cand_mode, "ok": ok_step, "latency_ms": step_ms, "error": step_err})
            if ok_step:
                winner_mode = cand_mode
                break

        final_mode = winner_mode or prev_mode
        self.set_bundle_mode(bundle.id, final_mode, pinned=False, defer_if_active=False)
        self.dismiss_bundle_alert(bundle.id)
        exit_ip_changed = (winner_mode is not None) and (
            (prev_mode in ("vpn", "tcp_vpn_udp_direct")) != (winner_mode in ("vpn", "tcp_vpn_udp_direct"))
        )
        restart_hint = (
            "Перезапустите игру/программу, чтобы применить новый IP-маршрут."
            if exit_ip_changed
            else ""
        )
        winner_layer_map = {
            "direct_clean": "direct",
            "direct_dpi": "dpi",
            "tcp_vpn_udp_direct": "vpn",
            "vpn": "vpn",
        }
        return {
            "ok": winner_mode is not None,
            "bundle_id": bundle.id,
            "bundle_name": bundle.name,
            "prev_mode": prev_mode,
            "mode": final_mode,
            "winner": {"layer": winner_layer_map.get(winner_mode, winner_mode), "mode": winner_mode} if winner_mode else None,
            "exit_ip_changed": exit_ip_changed,
            "restart_hint": restart_hint,
            "udp_check": udp_check,
            "tried": tried,
            "running": is_running,
            "targets": probe_targets,
        }

    def trigger_apply_configs(
        self,
        iface: int | None = None,
        strategy_filter: str | None = None,
        *,
        allow_live_xray_port_change: bool = True,
        skip_network_probes: bool = False,
    ) -> dict[str, Any]:
        """Generate winws2 preset, hostlist files, and sing-box config from current DB decisions."""
        if iface is not None and (iface <= 0 or iface > 65535):
            raise ValueError(f"Invalid network interface index (iface={iface})")

        with self._lock:
            storage = self._get_storage()
            try:
                try:
                    storage.normalize_legacy_smartdns_decisions()
                    storage.normalize_legacy_vpn_decisions()
                except Exception:
                    pass
                self._seed_default_strategies(storage)
                strategies = {s.id: s for s in storage.get_strategies()}
                if strategy_filter is not None and strategy_filter not in strategies:
                    raise KeyError(f"Unknown strategy profile: {strategy_filter}")
                net_key, _, _, _ = self._resolve_network_info(storage)
                raw_vpn_nodes = storage.get_all_subscription_nodes()
                vpn_server_hosts, vpn_server_ips = extract_vpn_node_targets(raw_vpn_nodes)
                vpn_server_hosts = vpn_server_hosts | collect_vpn_infrastructure_domains(
                    raw_vpn_nodes,
                    storage.get_subscriptions() if hasattr(storage, "get_subscriptions") else (),
                )
                try:
                    self.app_graph.set_excluded_targets(vpn_server_hosts, vpn_server_ips)
                except Exception:
                    pass

                def _is_stale_infra(domain: str) -> bool:
                    if is_dns_infra_domain(domain):
                        return True
                    low = (domain or "").strip().lower().rstrip(".")
                    return bool(
                        low
                        and (
                            is_self_excluded_host(low, vpn_server_hosts, vpn_server_ips)
                            or any(low == normalize_domain_etld1(h) for h in vpn_server_hosts)
                        )
                    )

                stale_infra = [
                    d
                    for d in storage.get_decisions(net_key, active_only=False)
                    if _is_stale_infra(d.domain) and not getattr(d, "pinned", False)
                ]
                if stale_infra:
                    storage.delete_decisions(
                        net_key,
                        [(d.domain, d.protocol.value) for d in stale_infra],
                    )
                decisions = storage.get_decisions(net_key, active_only=True)
                if strategy_filter is not None:
                    decisions = [d for d in decisions if d.strategy_id == strategy_filter]
                vpn_nodes = [VpnNode(**n) for n in raw_vpn_nodes]
                game_filter = storage.get_setting("game_filter", "1") == "1"
                raw_active_id = storage.get_setting("active_dns_id", "quad9").strip()
                dns_mode = storage.get_setting("dns_selection_mode", "auto_fast").strip().lower() or "auto_fast"
                is_manual_dns = dns_mode == "manual"
                is_adblock_auto = dns_mode == "auto_adblock"
                allow_filtered_dns = is_manual_dns or is_adblock_auto
                active_dns = self.orchestrator.dns.get_active_dns(storage)
                base_dns = self.orchestrator.dns.get_base_dns(storage, net_key=net_key)
                active_cat = str(active_dns.get("category") or "").strip().lower()
                active_id = str(active_dns.get("id") or "").strip()
                active_doh = str(active_dns.get("doh_url") or "").strip()
                active_filtered_blocked = (not allow_filtered_dns) and is_filtered_dns_server(active_dns)
                if not allow_filtered_dns and is_filtered_dns_server(base_dns):
                    base_dns = None
                cached_active = self._cached_dns_pings.get(active_id)
                base_id_c = str(base_dns.get("id") or "").strip() if isinstance(base_dns, dict) else ""
                cached_base = self._cached_dns_pings.get(base_id_c) if base_id_c else None
                base_is_clean_doh = (
                    isinstance(base_dns, dict)
                    and not is_smartdns_server(base_dns)
                    and str(base_dns.get("doh_url") or "").strip().startswith("https://")
                    and (allow_filtered_dns or not is_filtered_dns_server(base_dns))
                    and not (isinstance(cached_base, dict) and cached_base.get("alive") is False)
                )
                needs_doh_validation = (
                    active_cat != "custom"
                    and not (allow_filtered_dns and not is_smartdns_server(active_dns) and raw_active_id == active_id)
                    and not (is_smartdns_server(active_dns) and base_is_clean_doh)
                    and (
                        is_smartdns_server(active_dns)
                        or active_filtered_blocked
                        or raw_active_id != active_id
                        or not active_doh.startswith("https://")
                        or (isinstance(cached_active, dict) and cached_active.get("alive") is False)
                    )
                )
                if is_smartdns_server(active_dns) and base_is_clean_doh and not needs_doh_validation:
                    active_dns = dict(base_dns)  # type: ignore[arg-type]
                if needs_doh_validation and skip_network_probes:
                    if isinstance(base_dns, dict) and not is_smartdns_server(base_dns) and str(base_dns.get("doh_url") or "").strip().startswith("https://"):
                        active_dns = dict(base_dns)
                    else:
                        fallback_srvs = [
                            s for s in self.orchestrator.dns.get_all_dns_servers(storage)
                            if not is_smartdns_server(s)
                            and str(s.get("doh_url") or "").strip().startswith("https://")
                            and (allow_filtered_dns or not is_filtered_dns_server(s))
                        ]
                        if fallback_srvs:
                            active_dns = dict(fallback_srvs[0])
                elif needs_doh_validation:
                    pref_doh = (
                        None
                        if (
                            is_smartdns_server(active_dns)
                            or active_filtered_blocked
                            or raw_active_id != active_id
                            or not active_doh.startswith("https://")
                        )
                        else active_dns
                    )
                    validated_doh = _run_coro_sync(
                        self.orchestrator.dns.select_live_doh_server(
                            preferred=pref_doh,
                            base_dns=base_dns,
                            storage=storage,
                            timeout=2.5,
                            allow_filtered_preferred=allow_filtered_dns,
                        )
                    )
                    vid = str(validated_doh.get("id") or "").strip()
                    if vid:
                        with self._lock:
                            self._cached_dns_pings[vid] = dict(validated_doh)
                    orig_active_is_smartdns = is_smartdns_server(active_dns)
                    if validated_doh.get("alive") or orig_active_is_smartdns or active_filtered_blocked or raw_active_id != active_id:
                        active_dns = validated_doh
                        should_repair_setting = (
                            not allow_filtered_dns
                            and (
                                not orig_active_is_smartdns
                                or active_filtered_blocked
                                or raw_active_id != active_id
                            )
                        )
                        if validated_doh.get("alive") and vid and vid != raw_active_id and should_repair_setting:
                            storage.set_setting("active_dns_id", vid)
                            storage.set_setting(f"base_dns_id:{net_key}", vid)
                            base_dns = validated_doh
                stored_active_smartdns_id = storage.get_setting("active_smartdns_id", "").strip()
                all_dns_servers = self._merge_dns_ping_cache(
                    self.orchestrator.dns.get_all_dns_servers(storage)
                )
                dns_catalog_map = {s["id"]: s for s in all_dns_servers}
                network_profile = storage.get_network_profile(net_key)
                bundles = load_bundles(self.bundles_path, storage=storage)
                bundle_mode_map = storage.get_bundle_modes(net_key)
                telegram_mode = self.get_telegram_mode(storage)
                byedpi_fallback = storage.get_setting("byedpi_fallback", "0") == "1"
                stack_mode = storage.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
                if stack_mode not in ("hybrid", "dpi_only"):
                    stack_mode = "hybrid"
                tun_stack = storage.get_setting("tun_stack", "mixed").strip() or "mixed"
                if tun_stack not in ("gvisor", "mixed", "system"):
                    tun_stack = "mixed"
                active_preset_id, active_preset_name, active_preset = self._resolve_active_zapret_preset(storage)
                vpn_processes = self.get_vpn_processes(storage, net_key=net_key)
                vpn_policy = storage.get_vpn_selection_policy()
                health_map = storage.get_vpn_node_health_map()
                hard_blocked_tags = {
                    tag
                    for tag, rec in health_map.items()
                    if _is_tls_cert_error(str(rec.get("last_error") or ""))
                }
                quarantined_tags = {
                    tag
                    for tag, rec in health_map.items()
                    if tag in hard_blocked_tags
                    or str(rec.get("cb_state") or "").strip().lower() == "open"
                }
                geo_ru_tainted_tags = {
                    tag for tag, rec in health_map.items() if is_egress_ru_tainted(rec)
                }
                guard = build_unlocker_protection_context(storage=storage, hosts_path=self.hosts_path)
                decisions, exclude_domains, exclude_ips, extra_procs = self._compute_guard_exclusions(
                    storage,
                    net_key,
                    decisions,
                    guard,
                    purge_conflicts=True,
                )
                if strategy_filter is not None:
                    decisions = [d for d in decisions if d.strategy_id == strategy_filter]
                has_real_vpn_pre = stack_mode != "dpi_only" and has_usable_vpn_nodes(vpn_nodes)
                compiled_bundles = self._compile_dynamic_routing_rules(storage, net_key, vpn_first=has_real_vpn_pre)
                smartdns_state = self._compute_smartdns_state(storage, decisions, all_dns_servers)
                sub_hosts = _extract_subscription_hosts(storage)
                if sub_hosts:
                    exclude_domains = sorted({*exclude_domains, *sub_hosts})
            finally:
                pass

            self.configs_dir.mkdir(parents=True, exist_ok=True)
            xray_file = self.configs_dir / "xray.json"
            xray_exe = self.bin_dir.resolve() / "xray.exe"
            xray_bridge_ports: dict[str, int] = {}
            xray_valid = True
            xray_err = ""
            sb_running_now = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
            if stack_mode != "dpi_only" and xray_exe.is_file() and any(needs_xray_bridge(n) for n in vpn_nodes):
                xray_alloc = self._xray_port_allocator(
                    exclude={self._mixed_port, self._vpn_probe_port, self._byedpi_port}
                )
                xray_tmp = self.configs_dir / f".xray.{os.getpid()}.tmp.json"
                xray_dns = str(active_dns.get("ip") or "1.1.1.1")
                _xcfg, candidate_ports = generate_xray_bridge_config(
                    vpn_nodes,
                    output_path=xray_tmp,
                    base_port=self._xray_base_port,
                    dns_server=xray_dns,
                    enable_byedpi=byedpi_fallback,
                    port_allocator=xray_alloc,
                )
                if candidate_ports:
                    if (
                        not allow_live_xray_port_change
                        and sb_running_now
                        and self._running_xray_bridge_ports
                        and candidate_ports != self._running_xray_bridge_ports
                    ):
                        xray_tmp.unlink(missing_ok=True)
                        xray_bridge_ports = dict(self._running_xray_bridge_ports)
                        self._pending_singbox_reload = True
                        self._note_pending_reason("singbox", "Обновлены порты Xray")
                    else:
                        xray_hash = hashlib.sha256(xray_tmp.read_bytes()).hexdigest()
                        try:
                            xray_mtime = int(xray_exe.stat().st_mtime_ns)
                        except OSError:
                            xray_mtime = 0
                        xray_sig = (xray_hash, xray_mtime)
                        if self._last_xray_check == xray_sig:
                            xray_valid, xray_err = True, ""
                        else:
                            xray_valid, xray_err = validate_xray_config(self.bin_dir, xray_tmp)
                            if not xray_valid:
                                bridge_idxs = [i for i, n in enumerate(vpn_nodes) if needs_xray_bridge(n)]
                                if len(bridge_idxs) > 1:
                                    logger.warning("Xray config validation failed, isolating invalid node(s): %s", xray_err)
                                    bad_idxs: set[int] = set()

                                    def _test_bridge_subset(idxs: list[int]) -> tuple[bool, str, dict[str, int]]:
                                        keep = set(idxs)
                                        subset = [
                                            n
                                            for i, n in enumerate(vpn_nodes)
                                            if i in keep or not needs_xray_bridge(n)
                                        ]
                                        _, sub_ports = generate_xray_bridge_config(
                                            subset,
                                            output_path=xray_tmp,
                                            base_port=self._xray_base_port,
                                            dns_server=xray_dns,
                                            enable_byedpi=byedpi_fallback,
                                            port_allocator=xray_alloc,
                                        )
                                        if not sub_ports:
                                            return True, "", {}
                                        ok_s, err_s = validate_xray_config(self.bin_dir, xray_tmp)
                                        return ok_s, err_s, sub_ports

                                    def _isolate_bad(idxs: list[int]) -> None:
                                        if not idxs:
                                            return
                                        ok_s, err_s, _ = _test_bridge_subset(idxs)
                                        if ok_s:
                                            return
                                        if len(idxs) == 1:
                                            bad_i = idxs[0]
                                            bad_idxs.add(bad_i)
                                            bad_tag = str(vpn_nodes[bad_i].tag or vpn_nodes[bad_i].server or bad_i)
                                            logger.warning("Excluding invalid Xray bridge node %r: %s", bad_tag, err_s)
                                            return
                                        mid = len(idxs) // 2
                                        _isolate_bad(idxs[:mid])
                                        _isolate_bad(idxs[mid:])

                                    _isolate_bad(bridge_idxs)
                                    good_idxs = [i for i in bridge_idxs if i not in bad_idxs]
                                    if good_idxs:
                                        ok_g, err_g, good_ports = _test_bridge_subset(good_idxs)
                                        if ok_g and good_ports:
                                            xray_valid, xray_err = True, ""
                                            candidate_ports = good_ports
                                            xray_hash = hashlib.sha256(xray_tmp.read_bytes()).hexdigest()
                                            xray_sig = (xray_hash, xray_mtime)
                                        else:
                                            xray_err = err_g or xray_err
                            self._last_xray_check = xray_sig if xray_valid else None
                        if xray_valid:
                            os.replace(xray_tmp, xray_file)
                            xray_bridge_ports = candidate_ports
                            if xray_hash != self._last_xray_config_hash:
                                st_xray_heal = self._get_storage()
                                try:
                                    st_xray_heal.reset_protocol_block_health_to_half_open(list(candidate_ports))
                                finally:
                                    pass
                                self._last_xray_config_hash = xray_hash
                        else:
                            logger.warning("Xray config validation failed: %s", xray_err)
                            xray_tmp.unlink(missing_ok=True)
                            if not sb_running_now:
                                xray_file.unlink(missing_ok=True)
                else:
                    xray_tmp.unlink(missing_ok=True)
                    if not (not allow_live_xray_port_change and sb_running_now and self._running_xray_bridge_ports):
                        xray_file.unlink(missing_ok=True)
            elif not (not allow_live_xray_port_change and sb_running_now and self._running_xray_bridge_ports):
                xray_file.unlink(missing_ok=True)

            active_xray_path = xray_file if (xray_bridge_ports and xray_file.is_file()) else None
            xray_hosts, xray_ips = extract_xray_server_targets(active_xray_path)
            vpn_server_hosts = vpn_server_hosts | xray_hosts
            vpn_server_ips = vpn_server_ips | xray_ips
            vpn_only_targets = sorted(
                {
                    *(n.server for n in vpn_nodes if n.server and not is_placeholder_node(n)),
                    *vpn_server_hosts,
                    *vpn_server_ips,
                }
            )
            resolved_vpn_only_ips = resolve_vpn_ips(vpn_only_targets)
            all_excluded_ips = sorted({*vpn_only_targets, *exclude_ips})
            dns_infra_ips: list[str] = []
            dns_infra_domains: list[str] = []
            for srv in all_dns_servers:
                ip_s = str(srv.get("ip") or "").strip()
                if ip_s:
                    dns_infra_ips.append(ip_s)
                doh_s = str(srv.get("doh_url") or "").strip()
                if doh_s.startswith("https://"):
                    host_s = (urllib.parse.urlparse(doh_s).hostname or "").strip().lower()
                    if host_s:
                        dns_infra_domains.append(host_s)
            isp_best_tls = str((network_profile or {}).get("best_tls_strategy") or "").strip() or None
            profile_quic_blocked = bool((network_profile or {}).get("quic_blocked"))
            bundle_pass_domains = list(compiled_bundles["pass_domains"])
            bundle_dpi_domains = list(compiled_bundles.get("dpi_auth_domains") or ())
            profile_meta = (network_profile or {}).get("meta") if isinstance(network_profile, dict) else {}
            if not isinstance(profile_meta, dict):
                profile_meta = {}
            best_by_fam = profile_meta.get("best_tls_by_family")
            general_best_tls = (
                str(best_by_fam.get("general") or "").strip()
                if isinstance(best_by_fam, dict)
                else ""
            )
            if general_best_tls and general_best_tls in strategies:
                isp_best_tls = general_best_tls
            # Do NOT force fake UDP game-filter packets onto games/anticheats just because web DPI is active.
            enable_game_udp_first_packet = bool(compiled_bundles["enable_game_udp_dpi"] or game_filter)
            self._last_pass_domains_sig = tuple(bundle_pass_domains)
            self._last_game_udp_dpi = enable_game_udp_first_packet
            effective_iface = iface if iface is not None else detect_physical_egress_iface()
            hostlists: dict[str, list[str]] = {}
            winws_args: list[str] = []
            preset_error = ""
            enable_tg_ipset = (telegram_mode != "mtproto")
            if active_preset is not None and active_preset_id != "auto":
                try:
                    winws_args = compile_zapret_preset(
                        str(active_preset["content"]),
                        bin_dir=self.bin_dir,
                        lists_dir=self.lists_dir,
                        vpn_server_ips=all_excluded_ips,
                        exclude_domains=exclude_domains,
                        iface=effective_iface,
                        game_filter=game_filter,
                        enable_telegram_ipset=enable_tg_ipset,
                    )
                except Exception as exc:  # noqa: BLE001
                    preset_error = f"Ошибка пресета «{active_preset_name}»: {exc}"
                    active_preset_id = "auto"
                    active_preset_name = "Авто-оркестратор (подбор по доменам)"
                    winws_args = []
            self._last_preset_error = preset_error

            has_vpn_nodes = has_usable_vpn_nodes(vpn_nodes)
            has_real_vpn = stack_mode != "dpi_only" and has_vpn_nodes
            all_vpn_dead = has_real_vpn and self._is_all_vpn_dead(vpn_nodes, health_map)
            with self._lock:
                self._vpn_degraded_no_alive = all_vpn_dead
            if all_vpn_dead:
                logger.warning(
                    "All enabled VPN nodes are dead/quarantined (0 alive); degrading vpn_first: "
                    "dns.final -> dns-doh and disabling TLS/HTTP VPN catch-all."
                )

            def _is_protected_demotion(d: Decision) -> bool:
                return (
                    d.layer == "direct"
                    and not getattr(d, "pinned", False)
                    and is_dpi_primary_domain(d.domain or "")
                )

            try:
                _cleaned_bogus_direct = self._get_storage().cleanup_dpi_primary_direct_demotions(
                    is_dpi_primary_domain,
                    "auto_demotion",
                )
                if _cleaned_bogus_direct > 0:
                    logger.info(
                        "trigger_apply_configs: cleaned %d bogus unpinned direct rows on dpi_primary domains",
                        _cleaned_bogus_direct,
                    )
            except Exception:  # noqa: BLE001
                logger.debug("cleanup_dpi_primary_direct_demotions in trigger_apply_configs failed", exc_info=True)

            # Strip bogus unpinned auto_demotion direct rows on dpi_primary domains in ALL modes (hybrid + dpi_only).
            decisions = [d for d in decisions if not _is_protected_demotion(d)]
            singbox_decisions = decisions
            winws_decisions = decisions
            if not has_real_vpn:
                singbox_decisions = [
                    d
                    for d in decisions
                    if not (d.layer == "vpn" and not getattr(d, "pinned", False))
                ]
                if active_preset_id == "auto":
                    tls_pool = _ordered_pool(list(strategies.values()), Protocol.TLS)
                    quic_pool = _ordered_pool(list(strategies.values()), Protocol.QUIC)
                    pool_by_proto = {
                        Protocol.TLS: tls_pool,
                        Protocol.QUIC: quic_pool,
                    }
                    remapped: list[Decision] = []
                    to_persist: list[Decision] = []
                    for d in decisions:
                        if d.layer == "vpn" and not getattr(d, "pinned", False):
                            proto_pool = pool_by_proto.get(d.protocol, [])
                            if (
                                d.protocol == Protocol.TLS
                                and isp_best_tls
                                and isp_best_tls in strategies
                            ):
                                fb_id = isp_best_tls
                            else:
                                fb_id = proto_pool[0].id if proto_pool else None
                            if fb_id:
                                converted = d.model_copy(
                                    update={
                                        "layer": "dpi",
                                        "strategy_id": fb_id,
                                        "fallback_strategies": [
                                            s.id for s in proto_pool if s.id != fb_id and s.args_template
                                        ][:2],
                                        "status": "active",
                                        "consecutive_fails": 0,
                                    }
                                )
                                remapped.append(converted)
                                if not has_vpn_nodes:
                                    to_persist.append(converted)
                            continue
                        remapped.append(d)
                    winws_decisions = remapped
                    if to_persist:
                        st = self._get_storage()
                        try:
                            for dec in to_persist:
                                st.save_decision(dec)
                        finally:
                            pass

            self.configs_dir.mkdir(parents=True, exist_ok=True)
            winws_tcp_file = self.configs_dir / "winws2_tcp_preset.txt"
            winws_udp_file = self.configs_dir / "winws2_udp_preset.txt"
            winws_file = self.configs_dir / "winws2_preset.txt"
            winws2_tcp_args: list[str] | None = None
            winws2_udp_args: list[str] | None = None
            palette_idx: dict[str, int] = {}
            routes_map: dict[str, int] = {}
            geo_sensitive_domains = list(get_geo_sensitive_domains() or AI_GEOBLOCK_DOMAINS)
            quic_catalog_domains = set(get_quic_reject_domains() or QUIC_HOSTLIST_DOMAINS)
            tcp_exclude_domains = sorted(
                {
                    *exclude_domains,
                    *(
                        d
                        for d in geo_sensitive_domains
                        if not any(
                            dec.domain.strip().lower() == d
                            and dec.protocol == Protocol.TLS
                            and dec.layer in ("dpi", "vpn")
                            for dec in winws_decisions
                        )
                    ),
                }
            )
            if active_preset_id == "auto":
                winws_args = []
                if winws_file.is_file():
                    try:
                        winws_file.unlink()
                    except OSError:
                        pass
                _eff_default_on_dpi = self._is_default_on_dpi(self._get_storage())
                eff_bundle_dpi_domains = list(bundle_dpi_domains)
                if not has_real_vpn:
                    _skip_dpi_seed = {
                        *(d.strip().lower() for d in eff_bundle_dpi_domains if d and d.strip()),
                        *(d.strip().lower() for d in bundle_pass_domains if d and d.strip()),
                        *(d.strip().lower() for d in exclude_domains if d and d.strip()),
                    }
                    for p_dom in get_dpi_primary_domains():
                        p_clean = (p_dom or "").strip().lower()
                        if p_clean and p_clean not in _skip_dpi_seed:
                            eff_bundle_dpi_domains.append(p_clean)
                            _skip_dpi_seed.add(p_clean)
                _st_dpi_geo = self._get_storage()
                _dpi_country_cc = self.geo_region.get_effective_country(net_key, storage=_st_dpi_geo)
                _dpi_geo_raw = _st_dpi_geo.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
                _dpi_geo_mode = _dpi_geo_raw if _dpi_geo_raw in ("auto_region", "always_vpn", "direct") else "auto_region"
                winws2_tcp_args, palette_idx, routes_map = generate_winws2_tcp_config(
                    decisions=winws_decisions,
                    strategies=strategies,
                    lists_dir=self.lists_dir,
                    configs_dir=self.configs_dir,
                    vpn_server_ips=all_excluded_ips,
                    iface=effective_iface,
                    exclude_domains=tcp_exclude_domains,
                    enable_telegram_ipset=enable_tg_ipset,
                    isp_best_tls=isp_best_tls,
                    bundle_pass_domains=bundle_pass_domains,
                    bundle_dpi_domains=eff_bundle_dpi_domains,
                    bin_dir=self.bin_dir,
                    dns_infra_ips=dns_infra_ips,
                    dns_infra_domains=dns_infra_domains,
                    xray_config_path=active_xray_path,
                    default_on_dpi=_eff_default_on_dpi,
                    is_vpn_first=(has_real_vpn and stack_mode != "dpi_only"),
                    country_cc=_dpi_country_cc,
                    geo_services_mode=_dpi_geo_mode,
                )
                winws2_udp_args = generate_winws2_udp_config(
                    decisions=winws_decisions,
                    strategies=strategies,
                    lists_dir=self.lists_dir,
                    vpn_server_ips=all_excluded_ips,
                    iface=effective_iface,
                    exclude_domains=exclude_domains,
                    bin_dir=self.bin_dir,
                    dns_infra_ips=dns_infra_ips,
                    enable_game_udp_first_packet=enable_game_udp_first_packet,
                    configs_dir=self.configs_dir,
                    xray_config_path=active_xray_path,
                )
                winws_tcp_file.write_text("\n".join(winws2_tcp_args) + "\n", encoding="utf-8")
                winws_udp_file.write_text("\n".join(winws2_udp_args) + "\n", encoding="utf-8")
                winws_file = winws_tcp_file
            else:
                winws_file.write_text("\n".join(winws_args) + "\n", encoding="utf-8")
                for split_f in (winws_tcp_file, winws_udp_file):
                    if split_f.is_file():
                        try:
                            split_f.unlink()
                        except OSError:
                            pass
            self._dpi_palette_index = dict(palette_idx)
            self._dpi_routes_cache = dict(routes_map)

            badges = list(active_dns.get("badges") or [])
            doh_url = str(active_dns.get("doh_url") or "")
            use_https = ("DoH" in badges) or doh_url.startswith("https://")
            dns_type = "https" if use_https else "udp"
            doh_path = "/dns-query"
            doh_port: int | None = None
            doh_host: str | None = None
            doh_tls_sni: str | None = None
            if doh_url.startswith("https://"):
                parsed = urllib.parse.urlparse(doh_url)
                if parsed.path:
                    doh_path = parsed.path
                if parsed.port:
                    doh_port = parsed.port
                if parsed.hostname:
                    doh_host = parsed.hostname
                    doh_tls_sni = parsed.hostname

            quic_blocked_domains = sorted(
                {
                    *quic_catalog_domains,
                    *(
                        d.domain.lower()
                        for d in singbox_decisions
                        if d.protocol == Protocol.QUIC and d.layer in ("dpi", "direct")
                    ),
                }
            )
            effective_vpn_procs = sorted({*vpn_processes, *compiled_bundles["vpn_processes"]}, key=str.lower)
            # Rule #0 contains only internal/unlocker infra processes — NEVER dump bundle direct_processes
            # here or Rule #0 will silently override rs-bundles-vpn / vpn_processes.
            effective_bypass_procs = sorted(set(extra_procs), key=str.lower)
            primary_is_smartdns = is_smartdns_server(active_dns)
            routing_mode = "vpn_first" if has_real_vpn else "no_vpn"
            eff_country_cc = None
            eff_local_country_setting = "auto"
            eff_local_country_action = "direct"
            eff_default_policy_action = None
            eff_geoip_srs_path = None
            routing_offload_enabled = True
            routing_ai_route = "vpn_main"
            routing_cdn_games_direct = True
            routing_geo_services_mode = "auto_region"
            routing_telegram_route: str | None = None
            routing_quic_policy = "reject"
            try:
                _st_pol = self._get_storage()
                try:
                    from netdoctor.core.policy_engine import PolicyEngine
                    from netdoctor.orchestrators import VpnToDpiOffloadManager

                    _pe = PolicyEngine(_st_pol)
                    eff_local_country_setting = self.geo_region.get_local_country_setting(_st_pol)
                    eff_country_cc = self.geo_region.get_effective_country(net_key, storage=_st_pol)
                    eff_local_country_action = _pe.get_country_local_action()
                    eff_default_policy_action = _pe.get_default_policy().action
                    routing_offload_enabled = VpnToDpiOffloadManager.is_enabled(_st_pol)
                    _ai_r = _st_pol.get_setting("routing_ai_route", "vpn_main").strip().lower()
                    if _ai_r == "vpn_ai":
                        _ai_r = "vpn_main"
                    if _ai_r in ("vpn_main", "smartdns", "direct"):
                        routing_ai_route = _ai_r
                    _cdn_r = _st_pol.get_setting("routing_cdn_games_direct", "1").strip().lower()
                    routing_cdn_games_direct = _cdn_r not in ("0", "false", "no", "off")
                    _geo_r = _st_pol.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
                    if _geo_r in ("auto_region", "always_vpn", "direct"):
                        routing_geo_services_mode = _geo_r
                    _tg_r = _st_pol.get_setting("routing_telegram_route", "").strip().lower()
                    if _tg_r == "dpi":
                        routing_telegram_route = "ws_proxy"
                    elif _tg_r in ("ws_proxy", "vpn", "direct"):
                        routing_telegram_route = _tg_r
                    _quic_r = _st_pol.get_setting("routing_quic_policy", "reject").strip().lower()
                    if _quic_r in ("reject", "allow"):
                        routing_quic_policy = _quic_r
                finally:
                    pass
                _proxy = f"http://127.0.0.1:{self._mixed_port}" if has_real_vpn else None
                if eff_country_cc is None and eff_local_country_setting == "auto" and eff_local_country_action != "off":
                    self.geo_region.schedule_detect_direct_country(
                        net_key,
                        db_path=self.db_path,
                        proxy_url=_proxy,
                    )
                elif eff_country_cc and eff_local_country_action != "off":
                    eff_geoip_srs_path = self.geo_region.get_valid_geoip_srs_path(eff_country_cc)
                    if eff_geoip_srs_path is None:
                        self.geo_region.schedule_ensure_geoip_srs(eff_country_cc, proxy_url=_proxy)
            except Exception:  # noqa: BLE001
                pass
            smartdns_available = (
                smartdns_state["available"]
                if (not has_real_vpn or routing_ai_route == "smartdns")
                else False
            )
            eligible_vpn_tags = {
                str(n.tag or "").strip()
                for n in vpn_nodes
                if bool(getattr(n, "enabled", True)) and not is_placeholder_node(n) and str(n.tag or "").strip()
            }
            vpn_all_dead = bool(
                has_real_vpn
                and eligible_vpn_tags
                and eligible_vpn_tags.issubset(quarantined_tags | hard_blocked_tags)
            )
            ai_no_clean_vpn = bool(
                has_real_vpn
                and eligible_vpn_tags
                and eligible_vpn_tags.issubset(quarantined_tags | hard_blocked_tags | geo_ru_tainted_tags)
            )
            rulesets_payload = self._build_rulesets_payload(
                storage,
                singbox_decisions,
                bypass_domains=exclude_domains,
                enable_byedpi=byedpi_fallback,
                smartdns_domains=geo_sensitive_domains,
                bundle_rules=compiled_bundles,
                quic_blocked_domains=quic_blocked_domains,
                vpn_processes=effective_vpn_procs,
                telegram_mode=telegram_mode,
                dns_catalog=dns_catalog_map,
                smartdns_available=smartdns_available,
                has_usable_vpn=has_real_vpn,
                routing_mode=routing_mode,
                country_cc=eff_country_cc,
                offload_enabled=routing_offload_enabled,
                cdn_games_direct=routing_cdn_games_direct,
                geo_services_mode=routing_geo_services_mode,
                telegram_route=routing_telegram_route,
                quic_policy=routing_quic_policy,
                ai_route=routing_ai_route,
                stack_mode=stack_mode,
                vpn_all_dead=vpn_all_dead,
                has_clean_ai_vpn=(has_real_vpn and not ai_no_clean_vpn),
            )
            rules_dir = (self.configs_dir / "rules").resolve()
            _, rs_hashes, _ = write_singbox_rulesets_atomic(
                rules_dir,
                rulesets_payload,
                prev_hashes=self._last_ruleset_file_hashes,
            )
            self._last_ruleset_file_hashes = rs_hashes
            self._last_rulesets_payload_hash = hashlib.sha256(
                json.dumps(rulesets_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            preferred_smartdns_id = self._active_smartdns_id or stored_active_smartdns_id or None
            singbox_file = self.configs_dir / "sing-box.json"
            is_custom_doh = (
                str(active_dns.get("category") or "").strip().lower() == "custom"
                or str(active_dns.get("id") or "").strip().lower() == "custom"
            )
            eff_doh_server = (
                str(doh_host or active_dns.get("ip") or "1.1.1.1")
                if is_custom_doh
                else str(active_dns.get("ip") or doh_tls_sni or "1.1.1.1")
            )
            eff_preferred_ai_node = str(vpn_policy.get("ai_node") or "").strip() or None
            if has_real_vpn and not eff_preferred_ai_node:
                try:
                    auto_ai_tag, _ = select_best_ai_node(
                        raw_vpn_nodes,
                        health_map,
                        quarantined=quarantined_tags,
                    )
                    if auto_ai_tag:
                        eff_preferred_ai_node = auto_ai_tag
                except Exception:  # noqa: BLE001
                    pass
            verified_top5_tags: list[str] = []
            if has_real_vpn:
                verified_top5_tags = self._compute_verified_top5_tags(
                    raw_vpn_nodes,
                    health_map,
                    quarantined_tags=quarantined_tags,
                    hard_blocked_tags=hard_blocked_tags,
                    geo_ru_tainted_tags=geo_ru_tainted_tags,
                )
            generate_singbox_config(
                decisions=singbox_decisions,
                vpn_nodes=(vpn_nodes if has_real_vpn else []),
                output_path=singbox_file,
                doh_server=eff_doh_server,
                dns_type=dns_type,
                doh_path=doh_path,
                doh_port=doh_port,
                dns_catalog=dns_catalog_map,
                bypass_domains=exclude_domains,
                extra_bypass_processes=effective_bypass_procs,
                clash_api_addr=self.clash_api.controller_addr,
                clash_api_secret=self.clash_api.secret,
                quarantined_tags=quarantined_tags,
                enable_byedpi=byedpi_fallback,
                use_wireguard_endpoints=True,
                doh_tls_sni=doh_tls_sni,
                tun_stack=tun_stack,
                vpn_selection_mode=vpn_policy["mode"],
                preferred_vpn_node=vpn_policy["priority_node"] or None,
                preferred_ai_node=eff_preferred_ai_node,
                clean_egress_tags={
                    tag
                    for tag, rec in health_map.items()
                    if str(rec.get("effective_geo") or rec.get("egress_country") or "").upper() not in ("", "RU")
                    and str(rec.get("cb_state") or "") == "closed"
                    and is_clean_egress_verified(rec)
                },
                dirty_egress_tags={
                    tag
                    for tag, rec in health_map.items()
                    if is_ai_ru_tainted(rec)
                },
                xray_bridge_ports=xray_bridge_ports or None,
                vpn_processes=effective_vpn_procs,
                bypass_ips=exclude_ips,
                primary_is_smartdns=primary_is_smartdns,
                smartdns_domains=geo_sensitive_domains,
                base_dns=base_dns,
                bundle_rules=compiled_bundles,
                ruleset_dir=rules_dir,
                write_rulesets=False,
                quic_blocked_domains=quic_blocked_domains,
                telegram_mode=telegram_mode,
                tun_interface_name=self._tun_interface_name,
                mixed_port=self._mixed_port,
                vpn_probe_port=self._vpn_probe_port,
                byedpi_port=self._byedpi_port,
                enable_ipv6_tun=detect_host_ipv6_available(),
                routing_mode=routing_mode,
                smartdns_available=smartdns_available,
                preferred_smartdns_id=preferred_smartdns_id,
                hard_blocked_tags=hard_blocked_tags,
                resolved_vpn_ips=resolved_vpn_only_ips,
                xray_config_path=active_xray_path,
                geo_ru_tainted_tags=geo_ru_tainted_tags,
                country_cc=eff_country_cc,
                geoip_local_srs_path=eff_geoip_srs_path,
                local_country_action=eff_local_country_action,
                default_policy=eff_default_policy_action,
                offload_enabled=routing_offload_enabled,
                ai_route=routing_ai_route,
                cdn_games_direct=routing_cdn_games_direct,
                geo_services_mode=routing_geo_services_mode,
                telegram_route=routing_telegram_route,
                quic_policy=routing_quic_policy,
                stack_mode=stack_mode,
                vpn_sticky_ip=bool(vpn_policy.get("sticky_ip", True)),
                verified_top5_tags=verified_top5_tags or None,
            )
            self._xray_bridge_ports = dict(xray_bridge_ports)
            sb_hash = hashlib.sha256(singbox_file.read_bytes()).hexdigest()
            sb_exe = self.bin_dir.resolve() / "sing-box.exe"
            try:
                sb_mtime = int(sb_exe.stat().st_mtime_ns) if sb_exe.is_file() else 0
            except OSError:
                sb_mtime = 0
            sb_sig = (sb_hash, sb_mtime)
            if self._last_singbox_check == sb_sig:
                sb_valid, sb_err = True, ""
            else:
                sb_valid, sb_err = validate_singbox_config(self.bin_dir, singbox_file)
                if not sb_valid and has_real_vpn and vpn_nodes:
                    sb_gen_kwargs: dict[str, Any] = dict(
                        decisions=singbox_decisions,
                        doh_server=eff_doh_server,
                        dns_type=dns_type,
                        doh_path=doh_path,
                        doh_port=doh_port,
                        dns_catalog=dns_catalog_map,
                        bypass_domains=exclude_domains,
                        extra_bypass_processes=effective_bypass_procs,
                        clash_api_addr=self.clash_api.controller_addr,
                        clash_api_secret=self.clash_api.secret,
                        quarantined_tags=quarantined_tags,
                        enable_byedpi=byedpi_fallback,
                        use_wireguard_endpoints=True,
                        doh_tls_sni=doh_tls_sni,
                        tun_stack=tun_stack,
                        vpn_selection_mode=vpn_policy["mode"],
                        preferred_vpn_node=vpn_policy["priority_node"] or None,
                        preferred_ai_node=eff_preferred_ai_node,
                        clean_egress_tags={
                            tag
                            for tag, rec in health_map.items()
                            if str(rec.get("effective_geo") or rec.get("egress_country") or "").upper() not in ("", "RU")
                            and str(rec.get("cb_state") or "") == "closed"
                            and is_clean_egress_verified(rec)
                        },
                        dirty_egress_tags={
                            tag
                            for tag, rec in health_map.items()
                            if is_ai_ru_tainted(rec)
                        },
                        xray_bridge_ports=xray_bridge_ports or None,
                        vpn_processes=effective_vpn_procs,
                        bypass_ips=exclude_ips,
                        primary_is_smartdns=primary_is_smartdns,
                        smartdns_domains=geo_sensitive_domains,
                        base_dns=base_dns,
                        bundle_rules=compiled_bundles,
                        ruleset_dir=rules_dir,
                        write_rulesets=False,
                        quic_blocked_domains=quic_blocked_domains,
                        telegram_mode=telegram_mode,
                        tun_interface_name=self._tun_interface_name,
                        mixed_port=self._mixed_port,
                        vpn_probe_port=self._vpn_probe_port,
                        byedpi_port=self._byedpi_port,
                        enable_ipv6_tun=detect_host_ipv6_available(),
                        routing_mode=routing_mode,
                        smartdns_available=smartdns_available,
                        preferred_smartdns_id=preferred_smartdns_id,
                        hard_blocked_tags=hard_blocked_tags,
                        resolved_vpn_ips=resolved_vpn_only_ips,
                        xray_config_path=active_xray_path,
                        geo_ru_tainted_tags=geo_ru_tainted_tags,
                        country_cc=eff_country_cc,
                        geoip_local_srs_path=eff_geoip_srs_path,
                        local_country_action=eff_local_country_action,
                        default_policy=eff_default_policy_action,
                        offload_enabled=routing_offload_enabled,
                        ai_route=routing_ai_route,
                        cdn_games_direct=routing_cdn_games_direct,
                        geo_services_mode=routing_geo_services_mode,
                        telegram_route=routing_telegram_route,
                        quic_policy=routing_quic_policy,
                        stack_mode=stack_mode,
                        vpn_sticky_ip=bool(vpn_policy.get("sticky_ip", True)),
                        verified_top5_tags=verified_top5_tags or None,
                    )
                    sb_tmp = singbox_file.with_suffix(".isolate.tmp")
                    try:
                        def _test_sb_subset(sub_idxs: list[int]) -> tuple[bool, str]:
                            generate_singbox_config(
                                vpn_nodes=[vpn_nodes[i] for i in sub_idxs],
                                output_path=sb_tmp,
                                **sb_gen_kwargs,
                            )
                            return validate_singbox_config(self.bin_dir, sb_tmp)

                        ok_empty, _ = _test_sb_subset([])
                        if ok_empty:
                            bad_sb_idxs: set[int] = set()

                            def _isolate_sb_bad(idxs: list[int]) -> None:
                                if not idxs:
                                    return
                                ok_sub, err_sub = _test_sb_subset(idxs)
                                if ok_sub:
                                    return
                                if len(idxs) == 1:
                                    bad_i = idxs[0]
                                    bad_sb_idxs.add(bad_i)
                                    bad_tag = str(vpn_nodes[bad_i].tag or vpn_nodes[bad_i].server or bad_i)
                                    logger.warning("Excluding invalid sing-box VPN node %r: %s", bad_tag, err_sub)
                                    return
                                mid = len(idxs) // 2
                                _isolate_sb_bad(idxs[:mid])
                                _isolate_sb_bad(idxs[mid:])

                            _isolate_sb_bad(list(range(len(vpn_nodes))))
                            if bad_sb_idxs:
                                good_sb_nodes = [n for i, n in enumerate(vpn_nodes) if i not in bad_sb_idxs]
                                generate_singbox_config(
                                    vpn_nodes=good_sb_nodes,
                                    output_path=sb_tmp,
                                    **sb_gen_kwargs,
                                )
                                ok_g, err_g = validate_singbox_config(self.bin_dir, sb_tmp)
                                if ok_g:
                                    os.replace(sb_tmp, singbox_file)
                                    vpn_nodes = good_sb_nodes
                                    sb_hash = hashlib.sha256(singbox_file.read_bytes()).hexdigest()
                                    sb_sig = (sb_hash, sb_mtime)
                                    sb_valid, sb_err = True, ""
                                else:
                                    sb_err = err_g or sb_err
                    finally:
                        sb_tmp.unlink(missing_ok=True)
                self._last_singbox_check = sb_sig if sb_valid else None
            logger.info(
                "Configs applied: mode=%s routing=%s singbox_valid=%s xray_bridges=%d",
                stack_mode,
                routing_mode,
                sb_valid,
                len(xray_bridge_ports),
            )
            apply_res = {
                "winws2_preset": str(winws_file),
                "singbox_config": str(singbox_file),
                "singbox_valid": sb_valid,
                "singbox_check_error": sb_err,
                "xray_config": str(xray_file) if xray_bridge_ports else "",
                "xray_bridge_count": len(xray_bridge_ports),
                "xray_valid": xray_valid,
                "xray_check_error": xray_err,
                "hostlists_count": len(hostlists),
                "hostlists": sorted(hostlists.keys()),
                "vpn_nodes_count": len(vpn_nodes),
                "winws2_args": winws_args,
                "winws2_tcp_args": winws2_tcp_args,
                "winws2_udp_args": winws2_udp_args,
                "winws2_debug_log": self._is_winws2_debug_log_enabled(),
                "dpi_palette": palette_idx,
                "active_preset_id": active_preset_id,
                "active_preset_name": active_preset_name,
                "zapret_mode": "preset" if active_preset_id != "auto" else "auto",
                "preset_compile_error": preset_error,
                "tun_stack": tun_stack,
                "winws2_iface": effective_iface,
                "vpn_processes": effective_vpn_procs,
                "base_dns": base_dns,
                "telegram_mode": telegram_mode,
                "network_profile": network_profile,
                "bundles_count": len(bundles),
                "rules_dir": str(rules_dir),
            }
        return apply_res

    def get_tg_ws_secret(self, storage: Storage | None = None) -> str:
        """Return (and lazily persist) a persistent 32-hex secret for the local Telegram MTProto proxy."""
        own_st = False
        st = storage
        if st is None:
            st = self._get_storage()
            own_st = True
        try:
            raw = st.get_setting("tg_ws_secret", "").strip().lower()
            if len(raw) == 32:
                try:
                    bytes.fromhex(raw)
                    return raw
                except ValueError:
                    pass
            generated = secrets.token_hex(16)
            st.set_setting("tg_ws_secret", generated)
            return generated
        finally:
            if own_st:
                pass

    def get_tg_ws_port(self, storage: Storage | None = None) -> int:
        """Return persisted local port for tg-ws-proxy (fixed at 10808 unless reassigned due to external conflict)."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            raw = st.get_setting("tg_ws_port", "10808").strip()
            val = int(raw)
            if 1024 <= val <= 65535:
                return val
        except (ValueError, TypeError):
            pass
        finally:
            if own_st:
                pass
        return 10808

    def _xray_port_allocator(self, exclude: set[int] | None = None):
        xray_running = bool((self._collect_processes_state().get("xray") or {}).get("running"))
        used = set(exclude or ())
        running_map = dict(self._running_xray_bridge_ports)
        running_ports = set(running_map.values())
        if xray_running and running_ports:
            def _reuse_or_pick(tag_or_pref, pref_or_used, extra_used: set[int] | None = None) -> int:
                if extra_used is None:
                    # Legacy 2-arg call: (pref, extra_used)
                    pref = int(tag_or_pref)
                    eff_used = set(pref_or_used)
                    if pref in running_ports and pref not in eff_used:
                        return pref
                    return pick_free_local_port(pref, exclude=used | eff_used)
                tag = str(tag_or_pref)
                pref = int(pref_or_used)
                eff_used = set(extra_used)
                owned = running_map.get(tag)
                if owned is not None and owned not in eff_used:
                    return owned
                if pref in running_ports and running_map.get(tag) != pref:
                    pref_owners = [k for k, v in running_map.items() if v == pref]
                    if pref not in eff_used and pref_owners and all(k.startswith("in-") for k in pref_owners):
                        return pref
                    # Never steal a running port owned by another node.
                    return pick_free_local_port(pref, exclude=used | eff_used | running_ports)
                return pick_free_local_port(pref, exclude=used | eff_used | (running_ports - {pref}))
            _reuse_or_pick._accepts_tag = True  # type: ignore[attr-defined]
            return _reuse_or_pick
        def _pick(pref: int, extra_used: set[int]) -> int:
            return pick_free_local_port(pref, exclude=used | extra_used)
        return _pick

    def _allocate_internal_ports(self, *, stack_mode: str) -> None:
        """Assign free local TCP ports for internal services; keep tg-ws-proxy port fixed unless externally busy."""
        allocated: set[int] = set()
        self._mixed_port = pick_free_local_port(2080, exclude=allocated)
        allocated.add(self._mixed_port)
        self._vpn_probe_port = pick_free_local_port(2081, exclude=allocated)
        allocated.add(self._vpn_probe_port)

        raw_addr = (self.clash_api.controller_addr or "127.0.0.1:19090").strip()
        clash_host, clash_port = "127.0.0.1", 19090
        if ":" in raw_addr:
            h_part, p_part = raw_addr.rsplit(":", 1)
            if h_part:
                clash_host = h_part.replace("http://", "").replace("https://", "")
            try:
                clash_port = int(p_part)
            except ValueError:
                clash_port = 19090
        free_clash = pick_free_local_port(clash_port, host=clash_host, exclude=allocated)
        allocated.add(free_clash)
        new_clash_addr = f"{clash_host}:{free_clash}"
        if new_clash_addr != self.clash_api.controller_addr:
            old_secret = self.clash_api.secret
            self.clash_api.close()
            self.clash_api = ClashApiClient(controller_addr=new_clash_addr, secret=old_secret)

        self._xray_base_port = 18100

        telegram_mode = self.get_telegram_mode()
        saved_tg_port = self.get_tg_ws_port()
        if telegram_mode == "mtproto" and is_local_port_busy(saved_tg_port):
            new_tg_port = pick_free_local_port(saved_tg_port + 1, exclude=allocated)
            st = self._get_storage()
            try:
                st.set_setting("tg_ws_port", str(new_tg_port))
            finally:
                pass
            self._tg_port_warning = (
                f"Порт Telegram-прокси {saved_tg_port} был занят другим приложением — выбран порт {new_tg_port}. "
                "Обновите порт прокси в Telegram Desktop."
            )
        else:
            self._tg_port_warning = ""

    def _runtime_meta_snapshot(self) -> dict[str, Any]:
        clash_port = 19090
        if ":" in (self.clash_api.controller_addr or ""):
            try:
                clash_port = int(self.clash_api.controller_addr.rsplit(":", 1)[1])
            except ValueError:
                clash_port = 19090
        return {
            "clash_api_addr": self.clash_api.controller_addr,
            "clash_port": clash_port,
            "clash_api_secret": self.clash_api.secret,
            "mixed_port": self._mixed_port,
            "vpn_probe_port": self._vpn_probe_port,
            "tg_ws_port": self.get_tg_ws_port(),
            "xray_ports": sorted(set(self._running_xray_bridge_ports.values() or self._xray_bridge_ports.values())),
            "xray_bridge_ports": dict(self._running_xray_bridge_ports or self._xray_bridge_ports),
        }

    def get_telegram_proxy_info(
        self,
        processes: dict[str, Any] | None = None,
        secret: str | None = None,
    ) -> dict[str, Any]:
        """Build 1-click Telegram MTProto deep-link metadata (`tg://proxy?...`)."""
        clean_secret = (secret or "").strip().lower() or self.get_tg_ws_secret()
        dd_secret = f"dd{clean_secret}"
        procs = processes if processes is not None else self._collect_processes_state()
        running = bool((procs.get("tg-ws-proxy") or {}).get("running"))
        mode = self.get_telegram_mode()
        tg_port = self.get_tg_ws_port()
        tg_link = f"tg://proxy?server=127.0.0.1&port={tg_port}&secret={dd_secret}"
        https_link = f"https://t.me/proxy?server=127.0.0.1&port={tg_port}&secret={dd_secret}"
        return {
            "host": "127.0.0.1",
            "port": tg_port,
            "secret": clean_secret,
            "dd_secret": dd_secret,
            "url": tg_link,
            "tg_link": tg_link,
            "https_link": https_link,
            "enabled": (mode == "mtproto"),
            "running": running,
            "mode": mode,
            "port_changed_warning": self._tg_port_warning,
        }

    def get_stack_mode(self) -> str:
        storage = self._get_storage()
        try:
            mode = storage.get_setting("stack_mode", "hybrid").strip().lower()
            return mode if mode in ("hybrid", "dpi_only") else "hybrid"
        finally:
            pass

    def set_stack_mode(self, mode: str) -> dict[str, Any]:
        raw = (mode or "").strip().lower()
        alias_map = {"vpn_first": "hybrid", "no_vpn": "dpi_only"}
        clean = alias_map.get(raw, raw)
        if clean not in ("hybrid", "dpi_only"):
            raise ValueError(f"Unsupported stack_mode: {mode!r}")
        self._mode_switching = True
        self._invalidate_preflight_cache()
        try:
            with self._lock:
                storage = self._get_storage()
                try:
                    storage.set_setting("stack_mode", clean)
                finally:
                    pass
                applied = self.trigger_apply_configs()
                procs = self._collect_processes_state()
                winws_running = _is_winws_running(procs)
                sb_running = bool((procs.get("sing-box") or {}).get("running"))
                logger.info("Stack mode switched to %s", clean)
                reload_winws_res: dict[str, Any] | None = None
                reload_sb_res: dict[str, Any] | None = None
                if clean == "dpi_only":
                    restore_windows_smhnr_guard(self.logs_dir)
                    self._stop_demotion_loop()
                    if self._supervisor is None:
                        self._supervisor = ProcessSupervisor(
                            bin_dir=self.bin_dir.resolve(),
                            logs_dir=self.logs_dir.resolve(),
                        )
                        self._supervisor.adopt_persisted_state()
                    self._supervisor.stop_process("xray")
                    self._running_xray_bridge_ports.clear()
                    self._last_xray_hash = ""
                    if _is_admin() and winws_running:
                        reload_winws_res = self.reload_winws2(applied=applied)
                    if _is_admin() and (winws_running or sb_running or self._desired_running):
                        reload_sb_res = self.reload_singbox(pre_applied=applied)
                else:
                    # Reload winws2 with physical --wf-iface BEFORE starting/reloading sing-box TUN
                    if _is_admin() and winws_running:
                        reload_winws_res = self.reload_winws2(applied=applied)
                    if _is_admin() and (winws_running or sb_running or self._desired_running):
                        reload_sb_res = self.reload_singbox(pre_applied=applied)
                    if winws_running or sb_running or self._desired_running:
                        enable_windows_smhnr_guard(self.logs_dir)
                        self._start_demotion_loop()
                self.flush_windows_dns_cache()
                errors: list[str] = []
                if isinstance(reload_winws_res, dict) and reload_winws_res.get("ok") is False:
                    errors.append(f"winws2: {reload_winws_res.get('error') or 'reload failed'}")
                if isinstance(reload_sb_res, dict) and reload_sb_res.get("ok") is False:
                    errors.append(f"sing-box: {reload_sb_res.get('error') or 'reload failed'}")
                result: dict[str, Any] = {
                    "ok": not errors,
                    "stack_mode": clean,
                    "applied": applied,
                }
                if reload_winws_res is not None:
                    result["reload_winws2"] = reload_winws_res
                if reload_sb_res is not None:
                    result["reload_singbox"] = reload_sb_res
                if errors:
                    result["error"] = "; ".join(errors)
                return result
        finally:
            self._mode_switching = False
            self._last_stack_transition_ts = time.monotonic()
            self._invalidate_preflight_cache()

    def set_tun_stack(self, stack: str) -> dict[str, Any]:
        clean = (stack or "").strip().lower()
        if clean not in ("gvisor", "mixed", "system"):
            raise ValueError(f"Unsupported tun_stack: {stack!r}")
        storage = self._get_storage()
        try:
            storage.set_setting("tun_stack", clean)
        finally:
            pass
        applied = self.trigger_apply_configs()
        reload_res = self._reload_running_services(singbox=True)
        out: dict[str, Any] = {"tun_stack": clean, "applied": applied, "reload": reload_res}
        if reload_res.get("requires_admin"):
            out["requires_admin"] = True
            out["reload_warning"] = reload_res.get("error", "")
        return out

    @staticmethod
    def _detect_local_gateway_ip() -> str:
        """Fast (<1ms) physical uplink interface + gateway detection, falling back to UDP egress IP."""
        phys_idx, phys_gw = detect_physical_egress_route()
        if phys_idx is not None:
            return f"{phys_idx}:{phys_gw}"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.2)
            sock.connect(("1.1.1.1", 53))
            return str(sock.getsockname()[0] or "")
        except OSError:
            return ""
        finally:
            sock.close()

    def _build_winws2_cmd(self, winws_args: list[str], *, role: str | None = None) -> list[str]:
        bin_path = self.bin_dir.resolve()
        lists_path = self.lists_dir.resolve()
        configs_path = self.configs_dir.resolve()
        winws2_exe = bin_path / "winws2.exe"
        debug_log = self._is_winws2_debug_log_enabled()
        live_args = _resolve_winws2_live_args(
            winws_args,
            lists_path,
            debug_log=debug_log,
            bin_path=bin_path,
        )
        return build_winws2_launch_cmd(
            winws2_exe,
            live_args,
            configs_dir=configs_path,
            bin_path=bin_path,
            role=role,
        )

    def _build_stack_specs(
        self,
        winws_args: list[str],
        singbox_file: Path,
        *,
        xray_file: Path | None = None,
        xray_bridge_count: int = 0,
        winws2_tcp_args: list[str] | None = None,
        winws2_udp_args: list[str] | None = None,
    ) -> list[tuple[str, list[str], Path | None]]:
        bin_path = self.bin_dir.resolve()
        specs: list[tuple[str, list[str], Path | None]] = []

        stack_mode = "hybrid"
        telegram_mode = "mtproto"
        tg_secret = "0123456789abcdef0123456789abcdef"
        tg_port = 10808
        try:
            st = self._get_storage()
            try:
                stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
                telegram_mode = self.get_telegram_mode(st)
                tg_secret = self.get_tg_ws_secret(st)
                tg_port = self.get_tg_ws_port(st)
                run_tg_ws = self._should_run_tg_ws_proxy(st)
            finally:
                pass
        except Exception:  # noqa: BLE001
            run_tg_ws = telegram_mode == "mtproto"

        if run_tg_ws:
            tg_script = bin_path / "tg-ws-proxy" / "proxy" / "tg_ws_proxy.py"
            tg_exe = bin_path / "tg-ws-proxy" / "TgWsProxy_windows.exe"
            if tg_script.is_file():
                specs.append(
                    (
                        "tg-ws-proxy",
                        [
                            sys.executable,
                            "-u",
                            str(tg_script),
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(tg_port),
                            "--secret",
                            tg_secret,
                        ],
                        tg_script.parent.parent,
                    )
                )
            elif tg_exe.is_file():
                specs.append(("tg-ws-proxy", [str(tg_exe)], tg_exe.parent))

        if winws2_tcp_args is not None or winws2_udp_args is not None:
            if winws2_tcp_args:
                specs.append(("winws2-tcp", self._build_winws2_cmd(winws2_tcp_args, role="tcp"), bin_path))
            if winws2_udp_args:
                specs.append(("winws2-udp", self._build_winws2_cmd(winws2_udp_args, role="udp"), bin_path))
        elif winws_args:
            specs.append(("winws2", self._build_winws2_cmd(winws_args), bin_path))
        if stack_mode != "dpi_only":
            xray_exe = bin_path / "xray.exe"
            if xray_bridge_count > 0 and xray_exe.is_file() and xray_file is not None and xray_file.is_file():
                specs.append(("xray", [str(xray_exe), "run", "-c", str(xray_file.resolve())], bin_path))
        singbox_exe = bin_path / "sing-box.exe"
        specs.append(("sing-box", [str(singbox_exe), "run", "-c", str(singbox_file.resolve())], bin_path))
        return specs

    @staticmethod
    def _has_xray_inbounds(xray_file: Path) -> bool:
        if not xray_file.is_file():
            return False
        try:
            data = json.loads(xray_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return False
        inbounds = data.get("inbounds") if isinstance(data, dict) else None
        return bool(isinstance(inbounds, list) and len(inbounds) > 0)

    def ensure_xray_binary(self, *, force: bool = False) -> Path | None:
        """Download official XTLS/Xray-core xray.exe into bin_dir if missing or forced."""
        with self._deps_lock:
            try:
                return _run_coro_sync(fetch_xray_binary(self.bin_dir, force=force))
            except Exception:  # noqa: BLE001
                return None

    def _active_proxy_url_for_sub_fetch(self) -> str | None:
        procs = self._collect_processes_state()
        if bool((procs.get("sing-box") or {}).get("running")) and _is_tcp_port_open(self._mixed_port):
            return f"http://127.0.0.1:{self._mixed_port}"
        return None

    def _maybe_trigger_sub_refresh_from_probes(
        self,
        nodes: list[dict[str, Any]],
        probed: list[dict[str, Any]],
    ) -> None:
        if not probed or not nodes:
            return
        real_by_sub: dict[str, list[str]] = {}
        for n in nodes:
            if not n.get("enabled", True) or is_placeholder_node(n):
                continue
            t = str(n.get("tag") or "").strip()
            if not t:
                continue
            sid = str(n.get("subscription_id") or "default")
            real_by_sub.setdefault(sid, []).append(t)

        probed_by_tag = {str(p.get("tag") or "").strip(): p for p in probed if str(p.get("tag") or "").strip()}
        trigger_subs: set[str] = set()
        for sid, tags in real_by_sub.items():
            items = [probed_by_tag[t] for t in tags if t in probed_by_tag]
            if not items:
                continue
            if any(_is_tls_cert_error(str(p.get("probe_result") or p.get("last_error") or "")) for p in items):
                trigger_subs.add(sid)
                continue
            non_transient = [p for p in items if str(p.get("probe_result") or "") != "transient_timeout"]
            if len(non_transient) >= 2:
                fails = sum(1 for p in non_transient if not p.get("alive"))
                if (fails / len(non_transient)) > 0.5:
                    trigger_subs.add(sid)
        if trigger_subs:
            self.schedule_event_subscription_refresh(trigger_subs, reason="x509_or_degraded")

    def refresh_subscriptions_auto(
        self,
        force_sub_ids: set[str] | None = None,
        *,
        reason: str = "scheduled",
        event_cooldown_sec: float = 1800.0,
        timeout: float = 8.0,
    ) -> dict[str, Any]:
        """Auto-refresh HTTP(S) VPN subscriptions on schedule or cooldown-gated events with Zero-Restart."""
        try:
            storage = self._get_storage()
        except Exception:  # noqa: BLE001
            return {"ok": False, "refreshed": False, "changed": False, "reason": "db_error"}
        try:
            settings = storage.get_vpn_sub_auto_update_settings()
            if reason == "scheduled" and not settings["enabled"]:
                return {"ok": True, "refreshed": False, "changed": False, "skipped": "disabled"}

            subs = storage.get_subscriptions()
            if not subs:
                return {"ok": True, "refreshed": False, "changed": False, "skipped": "no_subs"}

            now_utc = datetime.now(timezone.utc)
            now_mono = time.monotonic()
            default_hours = float(settings["interval_hours"] or 6.0)
            target_sub_ids: set[str] = set()

            for sub in subs:
                sub_id = str(sub["id"])
                url = str(sub.get("url_or_uri") or "").strip().lower()
                if not url.startswith(("http://", "https://")):
                    continue
                if force_sub_ids is not None:
                    if sub_id not in force_sub_ids:
                        continue
                    with self._lock:
                        last_ev_ts = self._sub_event_cooldowns.get(sub_id, 0.0)
                    if last_ev_ts > 0 and (now_mono - last_ev_ts) < event_cooldown_sec:
                        continue
                    raw_att = str(sub.get("last_attempt_at") or "").strip()
                    if raw_att:
                        try:
                            att_dt = datetime.fromisoformat(raw_att.replace("Z", "+00:00"))
                            if att_dt.tzinfo is None:
                                att_dt = att_dt.replace(tzinfo=timezone.utc)
                            if (now_utc - att_dt.astimezone(timezone.utc)).total_seconds() < event_cooldown_sec:
                                continue
                        except ValueError:
                            pass
                    target_sub_ids.add(sub_id)
                else:
                    eff_hours = float(sub.get("update_interval_hours") or default_hours)
                    max_age_sec = max(1.0, eff_hours) * 3600.0
                    raw_ts = str(sub.get("updated_at") or "").strip()
                    if not raw_ts:
                        target_sub_ids.add(sub_id)
                        continue
                    try:
                        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        age_sec = (now_utc - dt.astimezone(timezone.utc)).total_seconds()
                    except ValueError:
                        age_sec = max_age_sec
                    if age_sec >= max_age_sec:
                        target_sub_ids.add(sub_id)

            if not target_sub_ids:
                return {"ok": True, "refreshed": False, "changed": False, "skipped": "fresh_or_cooldown"}

            if force_sub_ids is not None:
                with self._lock:
                    for sid in target_sub_ids:
                        self._sub_event_cooldowns[sid] = now_mono

            proxy_url = self._active_proxy_url_for_sub_fetch()
            res = _run_coro_sync(
                refresh_all_subscriptions(
                    storage,
                    timeout=timeout,
                    proxy_url=proxy_url,
                    sub_ids=target_sub_ids,
                    return_details=True,
                )
            )
            counts = dict(res.get("counts") or {})
            changed = bool(res.get("changed"))
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "refreshed": False, "changed": False, "error": str(exc)}
        finally:
            pass

        deferred_reload = False
        if changed and self._desired_running and not self._stopping:
            clear_vpn_dns_cache()
            sb_running = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
            if not sb_running:
                self.trigger_apply_configs()
            elif self._active_working_connections(service="sing-box"):
                with self._lock:
                    self._pending_singbox_reload = True
                    self._note_pending_reason("singbox", "Обновлены серверы")
                deferred_reload = True
            else:
                r_res = self._reload_running_services(singbox=True, defer_if_active=True, reason="Обновлены серверы")
                if isinstance(r_res, dict) and (r_res.get("results") or {}).get("sing-box", {}).get("deferred"):
                    deferred_reload = True
        return {
            "ok": True,
            "refreshed": any(c > 0 for c in counts.values()),
            "changed": changed,
            "counts": counts,
            "deferred": deferred_reload,
            "pending_core_reload": bool(self._pending_singbox_reload),
        }

    def _refresh_stale_subscriptions_if_needed(self, max_age_sec: float = 21600.0) -> bool:
        """Backward-compatible wrapper around `refresh_subscriptions_auto`."""
        res = self.refresh_subscriptions_auto(reason="scheduled")
        return bool(res.get("changed"))

    def schedule_event_subscription_refresh(
        self,
        sub_ids: set[str] | list[str] | tuple[str, ...],
        *,
        reason: str = "x509_or_degraded",
    ) -> None:
        """Trigger cooldown-gated background subscription refresh on x509 or >50% sub degradation."""
        clean_ids = {str(s).strip() for s in sub_ids if str(s).strip()}
        if not clean_ids:
            return
        with self._lock:
            if self._sub_refresh_in_progress:
                return
            self._sub_refresh_in_progress = True

        def _worker() -> None:
            try:
                self.refresh_subscriptions_auto(force_sub_ids=clean_ids, reason=reason, event_cooldown_sec=1800.0)
            except Exception:  # noqa: BLE001
                pass
            finally:
                with self._lock:
                    self._sub_refresh_in_progress = False

        threading.Thread(
            target=_worker,
            name="netdoctor-sub-event-refresh",
            daemon=True,
        ).start()

    def _schedule_stale_subscription_refresh(self) -> None:
        """Refresh stale HTTP(S) subscriptions asynchronously after bypass startup."""
        with self._lock:
            if self._sub_refresh_in_progress:
                return
            self._sub_refresh_in_progress = True

        def _worker() -> None:
            try:
                self._refresh_stale_subscriptions_if_needed()
            except Exception:  # noqa: BLE001
                pass
            finally:
                with self._lock:
                    self._sub_refresh_in_progress = False

        threading.Thread(
            target=_worker,
            name="netdoctor-sub-refresh",
            daemon=True,
        ).start()

    def _schedule_smartdns_failover_check(self) -> None:
        """Probe SmartDNS pool asynchronously so watchdog ticks never block for seconds."""
        now = time.monotonic()
        with self._lock:
            if (
                self._stopping
                or self._smartdns_check_in_progress
                or (self._smartdns_healthy is not None and (now - self._last_smartdns_check_ts) < 120.0)
            ):
                return
            self._smartdns_check_in_progress = True

        def _worker() -> None:
            try:
                if not self._stopping:
                    self.check_and_failover_smartdns_sync(min_interval_sec=120.0)
            except Exception:  # noqa: BLE001
                pass
            finally:
                with self._lock:
                    self._smartdns_check_in_progress = False

        threading.Thread(
            target=_worker,
            name="netdoctor-smartdns-check",
            daemon=True,
        ).start()

    def _check_xray_bridge_tcp_healthy(self, xray_cfg: Path, timeout: float = 0.6) -> bool:
        """Verify managed Xray process is listening on expected local SOCKS5 port(s) without raw EOF probes."""
        del timeout
        expected_ports: set[int] = set()
        try:
            data = json.loads(xray_cfg.read_text(encoding="utf-8-sig"))
            for ib in data.get("inbounds") or []:
                if isinstance(ib, dict) and str(ib.get("protocol") or "").lower() == "socks" and ib.get("port"):
                    expected_ports.add(int(ib["port"]))
        except Exception:  # noqa: BLE001
            return False
        if not expected_ports:
            return True
        xray_state = (self._collect_processes_state().get("xray") or {})
        if not bool(xray_state.get("running")):
            return False
        pid = xray_state.get("pid")
        if not pid:
            return True
        try:
            proc = psutil.Process(int(pid))
            listen_ports = {
                int(c.laddr.port)
                for c in proc.net_connections(kind="tcp")
                if c.status == psutil.CONN_LISTEN and c.laddr
            }
            return expected_ports.issubset(listen_ports)
        except (psutil.Error, OSError, ValueError, TypeError):
            return True

    def _restart_xray(self) -> dict[str, Any]:
        """Start or reload managed xray.exe SOCKS5 Reality bridge via ProcessSupervisor."""
        with self._lock:
            bin_path = self.bin_dir.resolve()
            xray_exe = bin_path / "xray.exe"
            xray_file = (self.configs_dir / "xray.json").resolve()
            if not xray_exe.is_file() or not self._has_xray_inbounds(xray_file):
                return {"ok": False, "reloaded": False, "error": "xray.exe or active xray.json not available"}
            if self._supervisor is None:
                self._supervisor = ProcessSupervisor(bin_dir=bin_path, logs_dir=self.logs_dir.resolve())
                self._supervisor.adopt_persisted_state()
            try:
                proc = self._supervisor.reload_process(
                    "xray",
                    [str(xray_exe), "run", "-c", str(xray_file)],
                    cwd=bin_path,
                )
                time.sleep(0.25)
                rc = proc.poll()
                if rc is not None:
                    self._supervisor.stop_process("xray")
                    log_tail = _read_tail_lines(self.logs_dir / "xray.log", max_lines=6).strip()
                    reason = f"xray exited prematurely on restart with code {rc}"
                    if log_tail:
                        reason = f"{reason}: {log_tail.splitlines()[-1].strip()[:180]}"
                    return {"ok": False, "reloaded": False, "error": reason}
                try:
                    self._last_xray_hash = hashlib.sha256(xray_file.read_bytes()).hexdigest()
                except OSError:
                    self._last_xray_hash = ""
                xray_ports_on_disk: set[int] = set()
                try:
                    xr_data = json.loads(xray_file.read_text(encoding="utf-8-sig"))
                    xray_ports_on_disk = {
                        int(ib["port"])
                        for ib in (xr_data.get("inbounds") or [])
                        if isinstance(ib, dict)
                        and str(ib.get("protocol") or "").lower() == "socks"
                        and isinstance(ib.get("port"), int)
                    }
                except (OSError, ValueError, TypeError):
                    xray_ports_on_disk = set()
                if self._xray_bridge_ports and set(self._xray_bridge_ports.values()) == xray_ports_on_disk:
                    self._running_xray_bridge_ports = dict(self._xray_bridge_ports)
                else:
                    recovered = _recover_xray_bridge_ports_from_disk(self.configs_dir)
                    if recovered:
                        self._running_xray_bridge_ports = dict(recovered)
                if self._supervisor is not None and hasattr(self._supervisor, "set_runtime_meta"):
                    self._supervisor.set_runtime_meta(self._runtime_meta_snapshot())
                return {"ok": True, "reloaded": True, "pid": proc.pid}
            except RuntimeError as exc:
                return {"ok": False, "reloaded": False, "rate_limited": True, "error": str(exc)}
            except OSError as exc:
                return {"ok": False, "reloaded": False, "error": str(exc)}

    def _restart_tg_ws_proxy(self) -> dict[str, Any]:
        """Restart tg-ws-proxy via ProcessSupervisor if crashed (skipped only when telegram_mode != mtproto)."""
        if not self._should_run_tg_ws_proxy():
            return {"ok": True, "reloaded": False, "skipped": "telegram_mode"}
        with self._lock:
            bin_path = self.bin_dir.resolve()
            tg_script = bin_path / "tg-ws-proxy" / "proxy" / "tg_ws_proxy.py"
            tg_exe = bin_path / "tg-ws-proxy" / "TgWsProxy_windows.exe"
            if tg_script.is_file():
                cmd = [
                    sys.executable,
                    "-u",
                    str(tg_script),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.get_tg_ws_port()),
                    "--secret",
                    self.get_tg_ws_secret(),
                ]
                cwd = tg_script.parent.parent
            elif tg_exe.is_file():
                cmd = [str(tg_exe)]
                cwd = tg_exe.parent
            else:
                return {"ok": False, "error": "tg-ws-proxy binary not found"}

            if self._supervisor is None:
                self._supervisor = ProcessSupervisor(bin_dir=bin_path, logs_dir=self.logs_dir.resolve())
                self._supervisor.adopt_persisted_state()
            try:
                proc = self._supervisor.reload_process("tg-ws-proxy", cmd, cwd=cwd)
                time.sleep(0.25)
                rc = proc.poll()
                if rc is not None:
                    self._supervisor.stop_process("tg-ws-proxy")
                    log_tail = _read_tail_lines(self.logs_dir / "tg-ws-proxy.log", max_lines=6).strip()
                    reason = f"tg-ws-proxy exited prematurely on restart with code {rc}"
                    if log_tail:
                        reason = f"{reason}: {log_tail.splitlines()[-1].strip()[:180]}"
                    return {"ok": False, "reloaded": False, "error": reason}
                return {"ok": True, "reloaded": True, "pid": proc.pid}
            except RuntimeError as exc:
                return {"ok": False, "reloaded": False, "rate_limited": True, "error": str(exc)}
            except OSError as exc:
                return {"ok": False, "reloaded": False, "error": str(exc)}

    def elevate_gui(self) -> dict[str, Any]:
        """Relaunch the GUI with Administrator privileges via UAC prompt and replace this process."""
        return elevate_gui(
            db_path=self.db_path,
            configs_dir=self.configs_dir,
            lists_dir=self.lists_dir,
            logs_dir=self.logs_dir,
            working_dir=resolve_workspace_root(self.db_path),
            bin_dir=self.bin_dir,
            replace_pid=os.getpid(),
            auto_start=False,
        )

    _TUN_INTERFACE_CANDIDATES: tuple[str, ...] = ("tako-tun", "tako-tun2", "tako-tun3")

    @staticmethod
    def _tun_interface_exists(iface_name: str) -> bool:
        target = (iface_name or "tako-tun").strip().lower()
        try:
            return target in {k.lower() for k in psutil.net_if_addrs()}
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _wait_wintun_gone(iface_name: str, timeout: float = 1.5) -> None:
        target = (iface_name or "tako-tun").strip().lower()
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            try:
                ifaces = {k.lower() for k in psutil.net_if_addrs()}
            except Exception:  # noqa: BLE001
                break
            if target not in ifaces:
                break
            time.sleep(0.15)
        time.sleep(0.25)

    def _rotate_tun_interface_name(self) -> str:
        cands = self._TUN_INTERFACE_CANDIDATES
        cur = self._tun_interface_name
        idx = (cands.index(cur) + 1) % len(cands) if cur in cands else 0
        self._tun_interface_name = cands[idx]
        return self._tun_interface_name

    def _is_wintun_exists_error(self) -> bool:
        if self._tun_interface_exists(self._tun_interface_name):
            return True
        tail = _read_tail_lines(self.logs_dir / "sing-box.log", max_lines=15).lower()
        if any(
            marker in tail
            for marker in (
                "cannot create a file when that file already exists",
                "file already exists",
                "невозможно создать файл, так как он уже существует",
            )
        ):
            return True
        has_tun_ctx = any(k in tail for k in ("wintun", "configure tun interface", "create tun", "set ipv4 address"))
        has_183 = any(k in tail for k in ("already exists", "уже существует", "error 183", "errno 183", "(183)", "0xb7"))
        has_not_found = any(k in tail for k in ("element not found", "элемент не найден", "error 1168", "(1168)", "0x490"))
        return bool(has_tun_ctx and (has_183 or has_not_found))

    def _retry_singbox_after_wintun_collision(self, sup: ProcessSupervisor, iface: int | None) -> tuple[Any, dict[str, Any]]:
        time.sleep(0.6)
        self._rotate_tun_interface_name()
        applied = self.trigger_apply_configs(iface=iface)
        singbox_file = Path(applied["singbox_config"]).resolve()
        bin_path = self.bin_dir.resolve()
        cmd = [str(bin_path / "sing-box.exe"), "run", "-c", str(singbox_file)]
        proc = sup.reload_process("sing-box", cmd, cwd=bin_path)
        time.sleep(0.35)
        return proc, applied

    def start_services(self, iface: int | None = None, force: bool = False) -> dict[str, Any]:
        """Verify elevation and conflicts, regenerate configs, and start the supervised process stack."""
        epoch = self._stop_epoch
        if not _is_admin():
            err_msg = (
                "Administrator privileges required (UAC elevation / WinError 740) "
                "to start winws2 and sing-box TUN."
            )
            logger.error("start_services failed: %s", err_msg)
            return {
                "ok": False,
                "started": False,
                "requires_admin": True,
                "error": err_msg,
                "processes": self._collect_processes_state(),
            }

        if iface is not None and (iface <= 0 or iface > 65535):
            err_msg = f"Invalid network interface index (iface={iface})"
            logger.warning("start_services failed: %s", err_msg)
            return {
                "ok": False,
                "started": False,
                "requires_admin": False,
                "error": err_msg,
                "processes": self._collect_processes_state(),
            }

        stack_mode = self.get_stack_mode()
        procs_pre = self._collect_processes_state()
        own_stack_running = any(bool(p.get("running")) for p in procs_pre.values()) or (
            self._supervisor is not None or (self.logs_dir / "supervisor_state.json").is_file()
        )
        clear_bypass_active_cache()
        if not force and not own_stack_running and detect_bypass_active():
            err_msg = "Conflicting host bypass or VPN adapter is already active. Stop it first or pass force=True."
            logger.warning("start_services blocked by conflict: %s", err_msg)
            return {
                "ok": False,
                "started": False,
                "requires_admin": False,
                "conflict": True,
                "error": err_msg,
                "processes": procs_pre,
            }

        deps_report: dict[str, Any] | None = None
        if not self.has_core_binaries(stack_mode):
            deps_report = self.ensure_deps(force=False)

        if (
            stack_mode != "dpi_only"
            and (self.bin_dir.resolve() / "sing-box.exe").is_file()
            and not (self.bin_dir.resolve() / "xray.exe").is_file()
        ):
            try:
                st_xray = self._get_storage()
                try:
                    needs_xray = any(needs_xray_bridge(n) for n in st_xray.get_all_subscription_nodes())
                finally:
                    pass
            except Exception:  # noqa: BLE001
                needs_xray = False
            if needs_xray:
                self.ensure_xray_binary()

        if self._stopping or self._stop_epoch != epoch:
            return {
                "ok": False,
                "started": False,
                "requires_admin": False,
                "error": "stopping",
                "processes": self._collect_processes_state(),
            }

        self._starting = True
        self._invalidate_preflight_cache()
        did_start_attempt = False
        try:
            with self._lock:
                if self._stopping or self._stop_epoch != epoch:
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "error": "stopping",
                        "processes": self._collect_processes_state(),
                    }
                procs_now_start = self._collect_processes_state()
                any_running_start = any(bool(p.get("running")) for p in procs_now_start.values())
                state_file_exists = (self.logs_dir / "supervisor_state.json").is_file()
                if any_running_start or self._supervisor is not None or state_file_exists:
                    did_start_attempt = True
                    self.stop_services()
                    self._wait_own_winws2_release(timeout=2.0)
                self._stopping = False
                self._shutting_down = False

                clear_bypass_active_cache()
                if not force and detect_bypass_active():
                    err_msg = "Conflicting host bypass or VPN adapter is already active. Stop it first or pass force=True."
                    logger.warning("start_services blocked by external conflict after stop: %s", err_msg)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "conflict": True,
                        "error": err_msg,
                        "processes": self._collect_processes_state(),
                    }

                did_start_attempt = True
                def _cleanup_failed_start(sup_obj: Any | None = None) -> None:
                    if sup_obj is not None:
                        try:
                            sup_obj.stop_all()
                        except Exception:  # noqa: BLE001
                            pass
                    self._supervisor = None

                def _build_specs_from(app_res: dict[str, Any]) -> list[Any]:
                    x_cfg = str(app_res.get("xray_config") or "").strip()
                    return self._build_stack_specs(
                        winws_args=list(app_res.get("winws2_args") or []),
                        singbox_file=Path(app_res["singbox_config"]),
                        xray_file=Path(x_cfg) if x_cfg else None,
                        xray_bridge_count=int(app_res.get("xray_bridge_count") or 0),
                        winws2_tcp_args=app_res.get("winws2_tcp_args"),
                        winws2_udp_args=app_res.get("winws2_udp_args"),
                    )

                cleanup_stale_wf_probe_files(self.configs_dir)
                clear_vpn_dns_cache()
                clear_network_fingerprint_cache()
                # Auto-recover from total-quarantine protocol_block deadlocks on stack start (VPN modes only).
                try:
                    st_heal = self._get_storage()
                    try:
                        if stack_mode != "dpi_only":
                            real_tags = [
                                str(n.get("tag") or "").strip()
                                for n in st_heal.get_all_subscription_nodes()
                                if n.get("enabled", True)
                                and not is_placeholder_node(n)
                                and str(n.get("tag") or "").strip()
                            ]
                            if real_tags:
                                hmap = st_heal.get_vpn_node_health_map()
                                active_states = [hmap.get(t) or {} for t in real_tags]
                                if active_states and all(
                                    str(r.get("cb_state") or "") == "open"
                                    and str(r.get("last_error") or "") == "protocol_block"
                                    and not _is_tls_cert_error(str(r.get("last_error") or ""))
                                    for r in active_states
                                ):
                                    st_heal.reset_protocol_block_health_to_half_open(real_tags)
                        try:
                            nk_boot, _, _, _ = self._resolve_network_info(st_heal)
                            if (
                                self.geo_region.get_local_country_setting(st_heal) == "auto"
                                and self.geo_region.get_effective_country(nk_boot, storage=st_heal) is None
                            ):
                                self.geo_region.schedule_detect_direct_country(nk_boot, storage=st_heal)
                        except Exception:  # noqa: BLE001
                            pass
                    finally:
                        pass
                except Exception:  # noqa: BLE001
                    pass
                self._allocate_internal_ports(stack_mode=stack_mode)
                if self._tun_interface_exists(self._tun_interface_name):
                    self._rotate_tun_interface_name()
                try:
                    applied = self.trigger_apply_configs(iface=iface, skip_network_probes=True)
                except Exception:
                    _cleanup_failed_start()
                    raise
                bin_path = self.bin_dir.resolve()
                winws2_exe = bin_path / "winws2.exe"
                singbox_exe = bin_path / "sing-box.exe"
                stack_mode = self.get_stack_mode()
                missing_core = not winws2_exe.is_file() or not singbox_exe.is_file()
                if missing_core:
                    _cleanup_failed_start()
                    fetch_err = deps_report.get("fetch_error") if isinstance(deps_report, dict) else None
                    detail = f": {fetch_err}" if fetch_err else ""
                    err_msg = f"Missing required binaries in {bin_path} (auto-download failed{detail})."
                    logger.error("start_services failed: %s", err_msg)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "error": err_msg,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }
                if not applied.get("singbox_valid", True):
                    _cleanup_failed_start()
                    err_msg = f"Invalid sing-box.json: {applied.get('singbox_check_error')}"
                    logger.error("start_services failed: %s", err_msg)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "error": err_msg,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }

                specs = _build_specs_from(applied)
                sup = ProcessSupervisor(bin_dir=bin_path, logs_dir=self.logs_dir.resolve())
                try:
                    try:
                        sup.start_stack(specs, startup_wait=0.35, skip_stop=True)
                    except RuntimeError:
                        if self._is_wintun_exists_error():
                            time.sleep(0.6)
                            self._rotate_tun_interface_name()
                            applied = self.trigger_apply_configs(iface=iface)
                            specs = _build_specs_from(applied)
                            sup.start_stack(specs, startup_wait=0.35, skip_stop=True)
                        else:
                            raise
                except OSError as exc:
                    _cleanup_failed_start(sup)
                    err_msg = _format_process_launch_error(exc, bin_path)
                    logger.error("start_services OSError: %s", err_msg)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": getattr(exc, "winerror", None) == 740,
                        "error": err_msg,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }
                except Exception as exc:
                    _cleanup_failed_start(sup)
                    err_msg = str(exc).strip() or type(exc).__name__
                    logger.error("start_services failed: %s", err_msg, exc_info=True)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "error": err_msg,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }

                sb_proc = getattr(sup, "processes", {}).get("sing-box")
                if sb_proc is not None and sb_proc.poll() is not None and self._is_wintun_exists_error():
                    try:
                        sb_proc, applied = self._retry_singbox_after_wintun_collision(sup, iface)
                    except OSError as exc:
                        _cleanup_failed_start(sup)
                        err_msg = _format_process_launch_error(exc, bin_path)
                        logger.error("start_services Wintun retry OSError: %s", err_msg)
                        return {
                            "ok": False,
                            "started": False,
                            "requires_admin": getattr(exc, "winerror", None) == 740,
                            "error": err_msg,
                            "applied": applied,
                            "processes": self._collect_processes_state(),
                        }
                if sb_proc is not None and sb_proc.poll() is not None:
                    rc = sb_proc.poll()
                    log_tail = _read_tail_lines(self.logs_dir / "sing-box.log", max_lines=8).strip()
                    reason = f"sing-box exited prematurely on start with code {rc}"
                    if log_tail:
                        reason = f"{reason}: {log_tail.splitlines()[-1].strip()[:180]}"
                    logger.error("start_services failed: %s", reason)
                    _cleanup_failed_start(sup)
                    return {
                        "ok": False,
                        "started": False,
                        "requires_admin": False,
                        "error": reason,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }

                xray_cfg_str = str(applied.get("xray_config") or "").strip()
                self._running_xray_bridge_ports = dict(self._xray_bridge_ports)
                if hasattr(sup, "set_runtime_meta"):
                    sup.set_runtime_meta(self._runtime_meta_snapshot())
                self._supervisor = sup
                clear_bypass_active_cache()
                self._desired_running = True
                self._record_winws2_hashes(applied)
                self._last_winws2_reload_ts = time.monotonic()
                self._pending_winws2_reload = False
                self._pending_singbox_reload = False
                self._pending_reasons["winws2"].clear()
                self._pending_reasons["singbox"].clear()
                self._clash_conn_traffic.clear()
                self._last_stateful_session_ts = 0.0
                try:
                    sb_cfg_path = Path(applied["singbox_config"])
                    self._last_singbox_hash = (
                        hashlib.sha256(sb_cfg_path.read_bytes()).hexdigest() if sb_cfg_path.is_file() else ""
                    )
                except OSError:
                    self._last_singbox_hash = ""
                try:
                    xray_cfg_path = Path(xray_cfg_str) if xray_cfg_str else None
                    self._last_xray_hash = (
                        hashlib.sha256(xray_cfg_path.read_bytes()).hexdigest()
                        if xray_cfg_path is not None and xray_cfg_path.is_file()
                        else ""
                    )
                except OSError:
                    self._last_xray_hash = ""
                self._last_singbox_reload_ts = time.monotonic()
                self._last_gateway_ip = self._detect_local_gateway_ip()
                self._gw_change_pending = ""
                self._watchdog_timestamps.clear()
                self._watchdog_next_retry_ts = 0.0
                self._service_retry_ts.clear()
                self._service_fail_counts.clear()
                try:
                    st = self._get_storage()
                    try:
                        st.set_setting("stack_desired_running", "1")
                    finally:
                        pass
                except Exception:  # noqa: BLE001
                    pass
                if stack_mode != "dpi_only":
                    enable_windows_smhnr_guard(self.logs_dir)
                    has_nodes = int(applied.get("vpn_nodes_count") or 0) > 0

                    def _post_start_clash_sync() -> None:
                        if has_nodes:
                            self._sync_singbox_vpn_selector(retries=4)

                    threading.Thread(
                        target=_post_start_clash_sync,
                        name="netdoctor-vpn-sync",
                        daemon=True,
                    ).start()
                    self._schedule_stale_subscription_refresh()
                    self._start_demotion_loop()
                else:
                    restore_windows_smhnr_guard(self.logs_dir)
                    self._stop_demotion_loop()
                    self._schedule_dpi_only_calibration_if_needed()
                self._start_auto_heal_loop()
                self._start_health_watchdog_loop()
                self.schedule_first_run_dns_pick()
                self._schedule_clock_drift_check()
                logger.info("Services started (mode=%s): %s", stack_mode, [s[0] for s in specs])
                start_res: dict[str, Any] = {
                    "ok": True,
                    "started": True,
                    "requires_admin": False,
                    "services": [s[0] for s in specs],
                    "processes": self._collect_processes_state(),
                    "applied": applied,
                }
                if self._tg_port_warning:
                    start_res["warnings"] = [self._tg_port_warning]
                    start_res["tg_port_warning"] = self._tg_port_warning
                return start_res
        finally:
            self._starting = False
            if did_start_attempt:
                self._last_stack_transition_ts = time.monotonic()
            self._invalidate_preflight_cache()

    def _start_demotion_loop(self) -> None:
        """Start background AdaptiveDemotion polling loop (works even when UI v2 is minimized to tray)."""
        if self.get_stack_mode() == "dpi_only":
            return
        if self._demotion_thread is not None and self._demotion_thread.is_alive():
            return
        stop_evt = threading.Event()
        self._demotion_stop_event = stop_evt

        def _loop() -> None:
            while not stop_evt.wait(15.0):
                if self._shutting_down or self._stopping or not self._desired_running:
                    continue
                if self.get_stack_mode() == "dpi_only":
                    break
                try:
                    clash_api = getattr(self, "clash_api", None)
                    if clash_api is not None:
                        payload = clash_api.get_connections_sync(timeout=1.5)
                        conns = (payload.get("connections") or []) if isinstance(payload, dict) else []
                        if conns:
                            self.demotion.record_clash_connections(conns)
                            self.demotion.flush_to_storage(force=False)
                    self.schedule_demotion_tick_if_due()
                except Exception:  # noqa: BLE001
                    logger.debug("Background AdaptiveDemotion loop tick failed", exc_info=True)

        self._demotion_thread = threading.Thread(
            target=_loop,
            name="netdoctor-demotion-loop",
            daemon=True,
        )
        self._demotion_thread.start()

    def _stop_demotion_loop(self) -> None:
        self._demotion_stop_event.set()
        self._demotion_thread = None

    def _start_auto_heal_loop(self) -> None:
        """Start background real-time auto_heal polling loop in both hybrid and dpi_only modes."""
        if self._auto_heal_thread is not None and self._auto_heal_thread.is_alive():
            return
        stop_evt = threading.Event()
        self._auto_heal_stop_event = stop_evt

        def _loop() -> None:
            while not stop_evt.wait(self._auto_heal_poll_interval_sec):
                if self._shutting_down or self._stopping or not self._desired_running:
                    continue
                if not self.get_auto_heal_enabled():
                    continue
                try:
                    self.run_realtime_auto_heal_tick(max_domains_per_tick=2, require_running=True)
                except Exception:  # noqa: BLE001
                    logger.debug("Background auto_heal loop tick failed", exc_info=True)

        self._auto_heal_thread = threading.Thread(
            target=_loop,
            name="netdoctor-auto-heal-loop",
            daemon=True,
        )
        self._auto_heal_thread.start()

    def _stop_auto_heal_loop(self) -> None:
        self._auto_heal_stop_event.set()
        self._auto_heal_thread = None

    def _start_health_watchdog_loop(self) -> None:
        """Start the daemon thread that periodically calls ensure_services_healthy()."""
        if self._health_watchdog_thread is not None and self._health_watchdog_thread.is_alive():
            return
        stop_evt = threading.Event()
        self._health_watchdog_stop_event = stop_evt

        # Weak ref: an abandoned engine (e.g. in unit tests) must not be kept alive by its own watchdog.
        engine_ref = weakref.ref(self)
        interval = self._health_watchdog_interval_sec

        def _loop() -> None:
            while not stop_evt.wait(interval):
                eng = engine_ref()
                if eng is None:
                    return
                if eng._shutting_down or eng._stopping or not eng._desired_running:
                    continue
                try:
                    eng.ensure_services_healthy()
                except Exception:  # noqa: BLE001
                    logger.warning("Health watchdog tick failed", exc_info=True)
                finally:
                    del eng

        self._health_watchdog_thread = threading.Thread(
            target=_loop, name="netdoctor-health-watchdog", daemon=True
        )
        self._health_watchdog_thread.start()

    def _stop_health_watchdog_loop(self) -> None:
        self._health_watchdog_stop_event.set()
        self._health_watchdog_thread = None

    def schedule_demotion_tick_if_due(self) -> bool:
        """Schedule a non-blocking AdaptiveDemotion tick with live DPI/VPN differential probes and reload."""
        if self._shutting_down or self._stopping:
            return False
        if self._last_singbox_reload_ts > 0.0 and (time.monotonic() - self._last_singbox_reload_ts) < 15.0:
            return False
        try:
            procs = self._collect_processes_state()
            if not bool((procs.get("sing-box") or {}).get("running")):
                return False
            st = self._get_storage()
            try:
                from netdoctor.orchestrators import VpnToDpiOffloadManager

                stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
                if stack_mode != "hybrid":
                    return False
                offload_enabled = VpnToDpiOffloadManager.is_enabled(st)
                if not offload_enabled:
                    return False
                net_key = self._resolve_network_info(st)[0]
            finally:
                pass
        except Exception:  # noqa: BLE001
            return False

        from netdoctor.core.demotion import _default_direct_http_probe, _default_vpn_http_probe

        def _direct_probe(host: str) -> dict[str, Any]:
            snap = self.stage_dpi_routes_temporary([host], "direct", slot_override=0)
            if not snap.get("ok"):
                return {
                    "ok": False,
                    "isolated_direct": False,
                    "error": str(snap.get("error") or "direct_isolation_failed"),
                }
            try:
                # Exceed netdoctor_router.lua's 1s dpi_routes.ver check throttle so winws2 truly passes slot=0.
                time.sleep(1.15)
                res = asyncio.run(_default_direct_http_probe(host, timeout=3.5))
                if isinstance(res, dict):
                    res = {**res, "isolated_direct": True}
                return res
            finally:
                try:
                    self.restore_dpi_routes_snapshot(snap)
                except Exception:  # noqa: BLE001
                    pass

        def _dpi_probe(host: str, strat_id: str) -> dict[str, Any]:
            snap = self.stage_dpi_routes_temporary([host], strat_id)
            if not snap.get("ok"):
                return {"ok": False, "error": str(snap.get("error") or "stage_failed")}
            try:
                # Exceed netdoctor_router.lua's 1s dpi_routes.ver check throttle.
                time.sleep(1.15)
                return asyncio.run(_default_direct_http_probe(host, timeout=3.5))
            finally:
                try:
                    self.restore_dpi_routes_snapshot(snap)
                except Exception:  # noqa: BLE001
                    pass

        def _vpn_probe(host: str) -> dict[str, Any]:
            if not _is_tcp_port_open(self._mixed_port):
                return {"ok": False, "status_code": None, "error": "vpn_proxy_closed"}
            return asyncio.run(
                _default_vpn_http_probe(
                    host,
                    proxy_url=f"http://127.0.0.1:{self._mixed_port}",
                    timeout=3.5,
                )
            )

        def _update_dpi_routes(host: str, strat_id: str) -> None:
            try:
                self.stage_dpi_routes_temporary([host], strat_id)
            except Exception:  # noqa: BLE001
                logger.debug("update_dpi_routes failed for %s", host, exc_info=True)

        def _post_demote(host: str, _layer: str, _strat_id: str) -> None:
            try:
                clash = getattr(self, "clash_api", None)
                if clash is not None:
                    clash.close_vpn_connections_for_domains_sync([host])
            except Exception:  # noqa: BLE001
                pass

        def _apply_and_reload() -> None:
            if self._shutting_down:
                return
            try:
                self.reload_singbox_if_changed(
                    min_interval_sec=15.0,
                    defer_if_active=True,
                    reason="auto_demotion",
                )
            except Exception:  # noqa: BLE001
                logger.debug("AdaptiveDemotion reload_singbox_if_changed failed", exc_info=True)

        return self.demotion.schedule_tick_if_due(
            network_key=net_key,
            stack_mode="hybrid",
            offload_enabled=True,
            running=True,
            direct_probe_fn=_direct_probe,
            dpi_probe_fn=_dpi_probe,
            vpn_probe_fn=_vpn_probe,
            update_dpi_routes_cb=_update_dpi_routes,
            post_demote_cb=_post_demote,
            apply_configs_cb=_apply_and_reload,
        )

    def _schedule_dpi_only_calibration_if_needed(self) -> bool:
        """Start background winws2 strategy calibration on first run in dpi_only for a new network_key."""
        if self._shutting_down or self._stopping:
            return False
        with self._lock:
            if self._dpi_calib_in_progress:
                return False
        try:
            st = self._get_storage()
            try:
                net_key = self._resolve_network_info(st)[0]
                if st.get_setting(f"dpi_only_calibrated:{net_key}", "").strip():
                    return False
            finally:
                pass
        except Exception:  # noqa: BLE001
            return False

        def _worker() -> None:
            try:
                self.calibrate_dpi_only(force=False)
            except Exception:  # noqa: BLE001
                logger.debug("Background dpi_only calibration failed", exc_info=True)

        threading.Thread(target=_worker, name="netdoctor-dpi-calibrate", daemon=True).start()
        return True

    def _verify_existing_video_strategy_alive(
        self,
        strategy_id: str,
        *,
        shard_host: str = "",
        probe_path: str = "",
        timeout: float = 3.0,
        storage: Storage | None = None,
        net_key: str = "",
        candidate_strategy_id: str = "",
    ) -> bool:
        """Check whether the currently saved video DPI strategy actually passes live YouTube/GGC probes."""
        sid = (strategy_id or "").strip()
        if not sid:
            return False
        try:
            if shard_host:
                sh_res = _run_coro_sync(
                    probe_stream_shard(
                        shard_host,
                        stream_domain="googlevideo.com",
                        probe_path=(probe_path or "/generate_204"),
                        timeout=min(timeout, 3.0),
                        require_pq_handshake=True,
                        require_sustained=bool(probe_path),
                    )
                )
                return bool(sh_res.get("ok"))
            if storage is not None and net_key and hasattr(storage, "list_strategy_stats_for_family"):
                stats_map = {
                    str(r.get("strategy_id") or ""): r
                    for r in (storage.list_strategy_stats_for_family(net_key, "video") or ())
                }
                cur_stat = stats_map.get(sid) or {}
                cur_wins = float(cur_stat.get("ewma_wins") or 0.0)
                cur_fails = float(cur_stat.get("ewma_fails") or 0.0)
                if cur_fails > 0.0:
                    return False
                cand_sid = (candidate_strategy_id or "").strip()
                if cand_sid and cand_sid != sid:
                    cand_stat = stats_map.get(cand_sid) or {}
                    cand_wins = float(cand_stat.get("ewma_wins") or 0.0)
                    cand_fails = float(cand_stat.get("ewma_fails") or 0.0)
                    cur_wr = cur_wins / (cur_wins + cur_fails) if (cur_wins + cur_fails) > 0 else 0.0
                    cand_wr = cand_wins / (cand_wins + cand_fails) if (cand_wins + cand_fails) > 0 else 0.0
                    if (cand_wr, cand_wins, -cand_fails) > (cur_wr, cur_wins, -cur_fails):
                        return False
            yt_res = _run_coro_sync(probe_pq_tls_handshake("www.youtube.com", timeout=min(timeout, 2.5)))
            if not yt_res.get("ok"):
                return False
            gv_res = _run_coro_sync(probe_pq_tls_handshake("googlevideo.com", timeout=min(timeout, 2.5)))
            return bool(gv_res.get("ok"))
        except Exception:  # noqa: BLE001
            return False

    def calibrate_dpi_only(
        self,
        *,
        force: bool = False,
        probe_fn: Any | None = None,
        timeout_sec: float = 25.0,
    ) -> dict[str, Any]:
        """Fast auto-calibration of base winws2 TLS strategy across YouTube, Discord, and Cloudflare."""
        import httpx
        from netdoctor.core.strategy_ranker import StrategyRanker

        t_start = time.monotonic()
        deadline = t_start + min(max(2.0, float(timeout_sec)), 35.0)
        calib_clusters = get_dpi_calibration_clusters()
        calib_targets: list[tuple[str, str, str, str]] = [
            (str(c["id"]), str(c["label"]), str(c["host"]), str(c["strategy_family"]))
            for c in calib_clusters
        ] or [(tid, lbl, h, get_strategy_family(h)) for tid, lbl, h in DPI_CALIBRATION_TARGETS]

        with self._lock:
            if self._dpi_calib_in_progress:
                return {
                    "ok": False,
                    "network_key": "",
                    "strategy_id": "",
                    "strategy_name": "",
                    "best_tls_by_family": {},
                    "passed": 0,
                    "total": len(calib_targets),
                    "elapsed_ms": 0.0,
                    "cached": False,
                    "targets": [],
                    "message": "Калибровка уже выполняется",
                }
            self._dpi_calib_in_progress = True

        try:
            st = self._get_storage()
            try:
                self._seed_default_strategies(st)
                net_key = self._resolve_network_info(st)[0]
                calib_flag_key = f"dpi_only_calibrated:{net_key}"
                saved_id = st.get_setting(calib_flag_key, "").strip()
                all_tls = [
                    s
                    for s in _ordered_pool(st.get_strategies(protocol=Protocol.TLS), Protocol.TLS)
                    if getattr(s, "id", None)
                    and str(s.id) not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
                    and getattr(s, "args_template", None)
                ]
                strat_names = {str(s.id): str(getattr(s, "name", "") or s.id) for s in all_tls}
                if not force and saved_id:
                    existing_prof_c = st.get_network_profile(net_key) or {}
                    return {
                        "ok": True,
                        "network_key": net_key,
                        "strategy_id": saved_id,
                        "strategy_name": strat_names.get(saved_id, saved_id),
                        "best_tls_by_family": dict(existing_prof_c.get("best_tls_by_family") or {}),
                        "passed": len(calib_targets),
                        "total": len(calib_targets),
                        "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 1),
                        "cached": True,
                        "targets": [],
                        "message": f"Используется сохранённая стратегия: {saved_id}",
                    }
                ranker = StrategyRanker(st)
                ordered_ids = [str(s.id) for s in all_tls]
                if not ordered_ids:
                    ordered_ids = [DEFAULT_STRATEGIES[0].id]
                ranked_by_family: dict[str, list[str]] = {}
                for _, _, _, fam in calib_targets:
                    if fam not in ranked_by_family:
                        ranked_by_family[fam] = ranker.rank_candidates(net_key, fam, ordered_ids)
                candidates_general = list((ranked_by_family.get("general") or ordered_ids)[:5])
            finally:
                pass

            def _resolve_target_ip(host: str) -> str:
                try:
                    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                    for fam_s, _, _, _, sockaddr in infos:
                        if fam_s == socket.AF_INET and sockaddr:
                            return str(sockaddr[0])
                except OSError:
                    pass
                return "1.1.1.1"

            def _default_target_probe(host: str, _strat_id: str, fam: str, req_timeout: float) -> dict[str, Any]:
                t0 = time.perf_counter()
                try:
                    pq_res = _run_coro_sync(probe_pq_tls_handshake(host, timeout=min(req_timeout, 2.5)))
                    if not pq_res.get("ok"):
                        return {
                            "ok": False,
                            "pq_ok": False,
                            "status_code": None,
                            "latency_ms": pq_res.get("latency_ms"),
                            "throughput_kbps": 0.0,
                            "error": str(pq_res.get("error") or "pq_tls_failed"),
                        }
                    if fam == "video":
                        spec = get_stream_probe_spec("googlevideo.com") or {}
                        disc_url = str(spec.get("discovery_url") or "")
                        shard_rx = str(spec.get("shard_regex") or "")
                        if disc_url and shard_rx:
                            shard_host, pb_path = _run_coro_sync(
                                discover_stream_media_target(disc_url, shard_rx, timeout=min(req_timeout + 1.0, 3.5))
                            )
                            if shard_host:
                                sh_res = _run_coro_sync(
                                    probe_stream_shard(
                                        shard_host,
                                        stream_domain="googlevideo.com",
                                        probe_path=(pb_path or "/generate_204"),
                                        timeout=min(req_timeout + 1.5, 4.0),
                                        require_pq_handshake=True,
                                        require_sustained=bool(pb_path),
                                    )
                                )
                                return {
                                    "ok": bool(sh_res.get("ok")),
                                    "pq_ok": bool(sh_res.get("pq_ok", True)),
                                    "status_code": sh_res.get("status_code"),
                                    "latency_ms": sh_res.get("latency_ms"),
                                    "bytes": int(sh_res.get("bytes_read") or 0),
                                    "throughput_kbps": float(sh_res.get("sustained_kbps") or 0.0),
                                    "ggc_verified": bool(pb_path) and int(sh_res.get("bytes_read") or 0) >= 65536,
                                    "error": str(sh_res.get("error") or ""),
                                }
                    with httpx.Client(
                        timeout=httpx.Timeout(req_timeout, read=req_timeout),
                        follow_redirects=False,
                        trust_env=False,
                    ) as client:
                        with client.stream(
                            "GET",
                            f"https://{host}/",
                            headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"},
                        ) as resp:
                            sc = int(resp.status_code)
                            body_bytes = 0
                            if 200 <= sc < 500:
                                for chunk in resp.iter_bytes():
                                    body_bytes += len(chunk)
                                    if body_bytes >= 65536:
                                        break
                            dt_s = max(0.001, time.perf_counter() - t0)
                            lat_ms = round(dt_s * 1000.0, 1)
                            ok = 200 <= sc < 500 and (body_bytes > 0 or sc in (204, 301, 302, 303, 307, 308))
                            return {
                                "ok": ok,
                                "pq_ok": True,
                                "status_code": sc,
                                "latency_ms": lat_ms,
                                "bytes": body_bytes,
                                "throughput_kbps": round((body_bytes / dt_s) / 1024.0, 1) if body_bytes > 0 else 0.0,
                                "error": "" if ok else (f"HTTP {sc}" if not (200 <= sc < 500) else "empty_body"),
                            }
                except Exception as exc:  # noqa: BLE001
                    return {
                        "ok": False,
                        "pq_ok": False,
                        "status_code": None,
                        "latency_ms": None,
                        "throughput_kbps": 0.0,
                        "error": str(exc)[:100],
                    }

            best_tls_by_family: dict[str, str] = {}
            best_strat_id = candidates_general[0]
            best_targets: list[dict[str, Any]] = []
            used_parallel_waves = False
            video_ggc_verified = False
            discovered_video_shard = ""
            discovered_video_path = ""
            can_use_layer2 = (
                probe_fn is None
                and _is_admin()
                and (self.bin_dir.resolve() / "winws2.exe").is_file()
            )
            if can_use_layer2:
                try:
                    from netdoctor.selector import evaluate_domain_parallel_waves

                    used_parallel_waves = True
                    wave_results: list[dict[str, Any]] = []
                    for tid, label, host, fam in calib_targets:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0.6:
                            break
                        is_video = fam == "video"
                        probe_host_eff = host
                        probe_path_eff: str | None = None
                        probe_require_min = False
                        wave_to = min(2.2, max(1.0, remaining / 2.0))
                        if is_video:
                            spec = get_stream_probe_spec("googlevideo.com") or {}
                            disc_url = str(spec.get("discovery_url") or "")
                            shard_rx = str(spec.get("shard_regex") or "")
                            if disc_url and shard_rx:
                                try:
                                    shard_host, pb_path = _run_coro_sync(
                                        discover_stream_media_target(
                                            disc_url,
                                            shard_rx,
                                            timeout=min(3.5, max(1.2, remaining / 3.0)),
                                        )
                                    )
                                except Exception:  # noqa: BLE001
                                    shard_host, pb_path = "", ""
                                if shard_host:
                                    discovered_video_shard = str(shard_host)
                                    discovered_video_path = str(pb_path or "")
                                    probe_host_eff = shard_host
                                    probe_path_eff = pb_path or "/generate_204"
                                    probe_require_min = bool(pb_path)
                                    wave_to = min(3.5, max(1.8, (deadline - time.monotonic()) / 2.0))
                        target_ip = _resolve_target_ip(probe_host_eff)
                        tls_by_id = {str(s.id): s for s in all_tls}
                        fam_order = ranked_by_family.get(fam) or []
                        ordered_cands = [tls_by_id[s_id] for s_id in fam_order if s_id in tls_by_id]
                        seen_cands = {str(s.id) for s in ordered_cands}
                        ordered_cands.extend(s for s in all_tls if str(s.id) not in seen_cands)
                        dec = _run_coro_sync(
                            evaluate_domain_parallel_waves(
                                probe_host_eff,
                                target_ip,
                                net_key,
                                candidates=ordered_cands,
                                storage=st,
                                bin_dir=self.bin_dir,
                                configs_dir=self.configs_dir,
                                wave_timeout=wave_to,
                                wave_size=8,
                                deep_search=True,
                                require_throughput=is_video,
                                require_min_bytes=probe_require_min,
                                probe_path=probe_path_eff,
                                verdicts=[VerdictClass.THROTTLE] if is_video else None,
                            )
                        )
                        if dec is not None and dec.layer == "dpi" and dec.strategy_id:
                            sid = str(dec.strategy_id)
                            lat_val = float(dec.ttfb_ms) if isinstance(dec.ttfb_ms, (int, float)) else None
                            best_tls_by_family[fam] = sid
                            if is_video and discovered_video_shard and probe_host_eff == discovered_video_shard:
                                video_ggc_verified = True
                            ranker.record_outcome(net_key, fam, sid, True, ttfb_ms=lat_val)
                            wave_results.append(
                                {
                                    "id": tid,
                                    "label": label,
                                    "host": host,
                                    "strategy_family": fam,
                                    "ok": True,
                                    "latency_ms": lat_val,
                                    "status_code": 200,
                                    "error": "",
                                    "strategy_id": sid,
                                }
                            )
                        else:
                            for fb_sid in (ranked_by_family.get(fam) or ordered_ids)[:2]:
                                ranker.record_outcome(
                                    net_key,
                                    fam,
                                    fb_sid,
                                    False,
                                    stage="tls",
                                    error="dpi_wave_timeout",
                                )
                            wave_results.append(
                                {
                                    "id": tid,
                                    "label": label,
                                    "host": host,
                                    "strategy_family": fam,
                                    "ok": False,
                                    "latency_ms": None,
                                    "status_code": None,
                                    "error": "wave_no_winner",
                                }
                            )
                    if best_tls_by_family:
                        best_strat_id = best_tls_by_family.get("general") or next(iter(best_tls_by_family.values()))
                    best_targets = wave_results
                except Exception:  # noqa: BLE001
                    logger.debug("Layer-2 wave calibration failed; falling back to direct probe loop", exc_info=True)
                    used_parallel_waves = False

            if not used_parallel_waves:
                # Score candidates independently per strategy_family without strategy-name hardcodes.
                all_cands: list[str] = list(
                    dict.fromkeys(
                        sid
                        for _, _, _, fam in calib_targets
                        for sid in (ranked_by_family.get(fam) or candidates_general)[:5]
                    )
                )
                fam_best_score: dict[str, tuple[int, float, int, float]] = {}
                target_best_by_id: dict[str, dict[str, Any]] = {}
                if probe_fn is None and all_cands:
                    # The default probe never applies strat_id, so every candidate would get identical fake scores.
                    logger.warning("DPI-only calibration fallback skipped: no probe_fn can apply candidate strategies")
                    all_cands = []
                for strat_id in all_cands:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.4:
                        break
                    per_req_timeout = min(2.0, max(0.5, remaining - 0.1))
                    target_results: list[dict[str, Any]] = []
                    try:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(calib_targets))) as pool:
                            futs = {
                                pool.submit(
                                    (lambda h=host, sid=strat_id: probe_fn(h, sid))
                                    if probe_fn is not None
                                    else (lambda h=host, sid=strat_id, fm=fam, rt=per_req_timeout: _default_target_probe(h, sid, fm, rt))
                                ): (tid, label, host, fam)
                                for tid, label, host, fam in calib_targets
                            }
                            for fut in concurrent.futures.as_completed(futs, timeout=max(0.6, per_req_timeout + 0.5)):
                                tid, label, host, fam = futs[fut]
                                try:
                                    r = fut.result() or {}
                                except Exception as exc:  # noqa: BLE001
                                    r = {"ok": False, "error": str(exc)[:100]}
                                lat = r.get("latency_ms")
                                lat_f = float(lat) if isinstance(lat, (int, float)) else None
                                tp_f = float(r.get("throughput_kbps") or 0.0)
                                pq_ok = bool(r.get("pq_ok", True)) if probe_fn is None else bool(r.get("pq_ok", r.get("ok")))
                                ok_r = bool(r.get("ok")) and (pq_ok if probe_fn is None else True)
                                if fam == "video" and ok_r and (
                                    probe_fn is not None
                                    or bool(r.get("ggc_verified"))
                                    or int(r.get("bytes") or 0) >= 65536
                                ):
                                    video_ggc_verified = True
                                item_r = {
                                    "id": tid,
                                    "label": label,
                                    "host": host,
                                    "strategy_family": fam,
                                    "ok": ok_r,
                                    "pq_ok": pq_ok,
                                    "latency_ms": lat_f,
                                    "throughput_kbps": tp_f,
                                    "status_code": int(r["status_code"]) if isinstance(r.get("status_code"), int) else None,
                                    "error": str(r.get("error") or ""),
                                    "strategy_id": strat_id if ok_r else "",
                                }
                                target_results.append(item_r)
                                ranker.record_outcome(
                                    net_key,
                                    fam,
                                    strat_id,
                                    ok_r,
                                    ttfb_ms=(lat_f if ok_r else None),
                                    stage=("tls" if not ok_r else None),
                                    error=("calibration_failed" if not ok_r else None),
                                )
                                stats_map = (
                                    {str(r.get("strategy_id") or ""): r for r in (st.list_strategy_stats_for_family(net_key, fam) or ())}
                                    if hasattr(st, "list_strategy_stats_for_family")
                                    else {}
                                )
                                s_stat = stats_map.get(strat_id) or {}
                                w = float(s_stat.get("ewma_wins") or 0.0)
                                f = float(s_stat.get("ewma_fails") or 0.0)
                                win_rate = w / (w + f) if (w + f) > 0 else (1.0 if ok_r else 0.0)
                                score_f = (
                                    1 if ok_r else 0,
                                    round(win_rate, 3),
                                    int(tp_f // 100.0),
                                    -(lat_f if lat_f is not None else 9999.0),
                                )
                                if fam not in fam_best_score or score_f > fam_best_score[fam]:
                                    fam_best_score[fam] = score_f
                                    if ok_r or fam not in best_tls_by_family:
                                        best_tls_by_family[fam] = strat_id
                                    if ok_r or tid not in target_best_by_id:
                                        target_best_by_id[tid] = item_r
                    except concurrent.futures.TimeoutError:
                        target_results = []
                order_idx = {tid: idx for idx, (tid, _, _, _) in enumerate(calib_targets)}
                best_targets = sorted(target_best_by_id.values(), key=lambda x: order_idx.get(str(x.get("id")), 99))
                if best_tls_by_family:
                    best_strat_id = best_tls_by_family.get("general") or next(iter(best_tls_by_family.values()))

            passed_best = sum(1 for x in best_targets if x.get("ok"))
            now_iso = _now_iso()
            st_save = self._get_storage()
            try:
                existing_prof = st_save.get_network_profile(net_key) or {}
                existing_tls_dec = {
                    (d.domain or "").strip().lower(): d
                    for d in st_save.get_decisions(net_key, active_only=False)
                    if d.protocol == Protocol.TLS and d.domain
                }
                existing_gv_dec = existing_tls_dec.get("googlevideo.com")
                existing_video_sid = ""
                if (
                    existing_gv_dec is not None
                    and getattr(existing_gv_dec, "status", "") == "active"
                    and getattr(existing_gv_dec, "layer", "") == "dpi"
                    and getattr(existing_gv_dec, "strategy_id", "")
                    and int(getattr(existing_gv_dec, "consecutive_fails", 0) or 0) == 0
                ):
                    existing_video_sid = str(existing_gv_dec.strategy_id).strip()
                if not existing_video_sid:
                    existing_video_sid = str(
                        (existing_prof.get("best_tls_by_family") or {}).get("video") or ""
                    ).strip()
                cand_video_sid = str(best_tls_by_family.get("video") or "").strip()
                preserve_existing_video = (
                    (not video_ggc_verified)
                    and bool(existing_video_sid)
                    and self._verify_existing_video_strategy_alive(
                        existing_video_sid,
                        shard_host=discovered_video_shard,
                        probe_path=discovered_video_path,
                        storage=st_save,
                        net_key=net_key,
                        candidate_strategy_id=cand_video_sid,
                    )
                )
                if preserve_existing_video:
                    best_tls_by_family["video"] = existing_video_sid
                elif not cand_video_sid and hasattr(st_save, "list_strategy_stats_for_family"):
                    v_stats = {
                        str(r.get("strategy_id") or ""): r
                        for r in (st_save.list_strategy_stats_for_family(net_key, "video") or ())
                    }
                    top_v_id = next(iter(ranked_by_family.get("video") or ()), "")
                    top_v_stat = v_stats.get(top_v_id) or {}
                    if (
                        top_v_id
                        and float(top_v_stat.get("ewma_wins") or 0.0) > 0.0
                        and float(top_v_stat.get("ewma_fails") or 0.0) == 0.0
                    ):
                        best_tls_by_family["video"] = top_v_id
                meta = dict(existing_prof.get("meta") or {})
                meta["dpi_only_calibrated_at"] = now_iso
                meta["dpi_only_passed"] = passed_best
                meta["dpi_only_total"] = len(calib_targets)
                st_save.save_network_profile(
                    net_key,
                    base_dns_id=str(existing_prof.get("base_dns_id") or ""),
                    best_tls_strategy=best_strat_id,
                    best_tls_by_family=best_tls_by_family,
                    quic_blocked=bool(existing_prof.get("quic_blocked", True)),
                    calibrated_at=str(existing_prof.get("calibrated_at") or now_iso),
                    meta=meta,
                )
                st_save.set_setting(calib_flag_key, best_strat_id)
                for fam in dict.fromkeys(f for _, _, _, f in calib_targets):
                    sid_to_save = best_tls_by_family.get(fam, best_strat_id)
                    if not sid_to_save:
                        continue
                    for dom_to_save in get_domains_for_strategy_family(fam):
                        prev_dec = existing_tls_dec.get(dom_to_save)
                        if prev_dec is not None and getattr(prev_dec, "pinned", False):
                            continue
                        if (
                            fam == "video"
                            and preserve_existing_video
                            and prev_dec is not None
                            and getattr(prev_dec, "status", "") == "active"
                            and getattr(prev_dec, "layer", "") == "dpi"
                            and bool(getattr(prev_dec, "strategy_id", ""))
                        ):
                            continue
                        st_save.save_decision(
                            Decision(
                                network_key=net_key,
                                domain=dom_to_save,
                                protocol=Protocol.TLS,
                                layer="dpi",
                                strategy_id=sid_to_save,
                                status="active",
                                consecutive_fails=0,
                                pinned=False,
                                source="calibration",
                            ),
                            preserve_subdomain=True,
                            source="calibration",
                        )
            finally:
                pass

            # Hot-reload dpi_routes.tsv + dpi_routes.ver WITHOUT restarting live winws2-tcp.
            try:
                self.trigger_apply_configs()
                bump_dpi_routes_ver_atomic(self.configs_dir)
            except Exception:  # noqa: BLE001
                logger.debug("Failed to hot-apply calibrated DPI strategy", exc_info=True)

            elapsed_ms = round((time.monotonic() - t_start) * 1000.0, 1)
            msg = (
                f"Выбрана стратегия {best_strat_id} ({passed_best}/{len(calib_targets)} целей)"
                if passed_best > 0
                else f"Установлена стратегия по умолчанию: {best_strat_id}"
            )
            logger.info("dpi_only calibration complete for %s: %s (by_family=%s)", net_key, msg, best_tls_by_family)
            return {
                "ok": passed_best > 0 or bool(best_strat_id),
                "network_key": net_key,
                "strategy_id": best_strat_id,
                "strategy_name": strat_names.get(best_strat_id, best_strat_id),
                "best_tls_by_family": best_tls_by_family,
                "passed": passed_best,
                "total": len(calib_targets),
                "elapsed_ms": elapsed_ms,
                "cached": False,
                "targets": best_targets,
                "message": msg,
            }
        finally:
            with self._lock:
                self._dpi_calib_in_progress = False

    def run_dpi_health_check(
        self,
        *,
        timeout_sec: float = 3.0,
        probe_fn: Any | None = None,
    ) -> dict[str, Any]:
        """Parallel 4-point health check for dpi_only (<= 3s): YouTube, Discord, Telegram WS, SmartDNS."""
        import httpx

        t_start = time.monotonic()
        eff_timeout = min(max(0.5, float(timeout_sec)), 3.0)

        st = self._get_storage()
        try:
            tg_mode = self.get_telegram_mode(st)
            tg_port = self.get_tg_ws_port(st)
            smartdns_enabled = st.get_setting("smartdns_enabled", "1") == "1"
            pref_smartdns = st.get_setting("preferred_smartdns_id", "").strip()
            all_dns = self.orchestrator.dns.get_all_dns_servers(st)
        finally:
            pass

        smartdns_servers = [s for s in all_dns if is_smartdns_server(s)]
        active_sd = next((s for s in smartdns_servers if s.get("id") == pref_smartdns), None) or (
            smartdns_servers[0] if smartdns_servers else None
        )

        def _http_check(url: str, *, method: str = "GET") -> dict[str, Any]:
            t0 = time.perf_counter()
            try:
                with httpx.Client(
                    timeout=httpx.Timeout(eff_timeout - 0.15, read=eff_timeout - 0.15),
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    with client.stream(
                        method,
                        url,
                        headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"},
                    ) as resp:
                        sc = int(resp.status_code)
                        if method == "HEAD" and sc == 405:
                            return _http_check(url, method="GET")
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                        if 200 <= sc < 400:
                            return {"status": "ok", "latency_ms": lat_ms, "detail": f"HTTP {sc}"}
                        if sc in (403, 429, 451):
                            return {"status": "warn", "latency_ms": lat_ms, "detail": f"HTTP {sc}"}
                        return {"status": "fail", "latency_ms": lat_ms, "detail": f"HTTP {sc}"}
            except Exception as exc:  # noqa: BLE001
                return {"status": "fail", "latency_ms": None, "detail": str(exc)[:80]}

        def _check_youtube() -> dict[str, Any]:
            if probe_fn is not None:
                return dict(probe_fn("youtube"))
            return _http_check("https://www.youtube.com/generate_204", method="GET")

        def _check_discord() -> dict[str, Any]:
            if probe_fn is not None:
                return dict(probe_fn("discord"))
            return _http_check("https://discord.com/robots.txt", method="HEAD")

        def _check_telegram() -> dict[str, Any]:
            if probe_fn is not None:
                return dict(probe_fn("telegram"))
            if tg_mode != "mtproto":
                return {"status": "warn", "latency_ms": None, "detail": "WS-прокси отключён"}
            t0 = time.perf_counter()
            try:
                with socket.create_connection(("127.0.0.1", int(tg_port)), timeout=min(1.0, eff_timeout)):
                    lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    return {"status": "ok", "latency_ms": lat_ms, "detail": f"127.0.0.1:{tg_port}"}
            except OSError:
                return {"status": "fail", "latency_ms": None, "detail": f"Порт {tg_port} недоступен"}

        def _check_smartdns() -> dict[str, Any]:
            if probe_fn is not None:
                return dict(probe_fn("smartdns"))
            if not smartdns_enabled or not active_sd:
                return {"status": "warn", "latency_ms": None, "detail": "SmartDNS отключён"}
            ip = str(active_sd.get("ip") or "").strip()
            doh_url = str(active_sd.get("doh_url") or "").strip()
            t0 = time.perf_counter()
            if ip:
                try:
                    with socket.create_connection((ip, 443), timeout=min(1.5, eff_timeout)):
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                        return {"status": "ok", "latency_ms": lat_ms, "detail": str(active_sd.get("name") or ip)}
                except OSError:
                    pass
                try:
                    with socket.create_connection((ip, 53), timeout=min(1.0, eff_timeout)):
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                        return {"status": "ok", "latency_ms": lat_ms, "detail": str(active_sd.get("name") or ip)}
                except OSError:
                    pass
            if doh_url.startswith("https://"):
                res = _http_check(doh_url)
                if res["status"] in ("ok", "warn"):
                    return {"status": "ok", "latency_ms": res["latency_ms"], "detail": str(active_sd.get("name") or "SmartDNS")}
            return {"status": "fail", "latency_ms": None, "detail": f"{active_sd.get('name', 'SmartDNS')} недоступен"}

        checks = {
            "youtube": _check_youtube,
            "discord": _check_discord,
            "telegram": _check_telegram,
            "smartdns": _check_smartdns,
        }
        results: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = {pool.submit(fn): key for key, fn in checks.items()}
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=eff_timeout):
                    key = futs[fut]
                    try:
                        raw = fut.result() or {}
                        st_val = str(raw.get("status") or "fail")
                        if st_val not in ("ok", "warn", "fail"):
                            st_val = "fail"
                        lat = raw.get("latency_ms")
                        results[key] = {
                            "status": st_val,
                            "latency_ms": float(lat) if isinstance(lat, (int, float)) else None,
                            "detail": str(raw.get("detail") or ""),
                        }
                    except Exception as exc:  # noqa: BLE001
                        results[key] = {"status": "fail", "latency_ms": None, "detail": str(exc)[:80]}
            except concurrent.futures.TimeoutError:
                pass
        for key in checks:
            results.setdefault(key, {"status": "fail", "latency_ms": None, "detail": "Таймаут"})

        elapsed_ms = round((time.monotonic() - t_start) * 1000.0, 1)
        overall_ok = all(results[k]["status"] != "fail" for k in ("youtube", "discord"))
        return {
            "ok": overall_ok,
            "elapsed_ms": elapsed_ms,
            "youtube": results["youtube"],
            "discord": results["discord"],
            "telegram": results["telegram"],
            "smartdns": results["smartdns"],
        }

    def stop_services(self) -> list[str]:
        """Stop all active processes held by ProcessSupervisor and any persisted PIDs."""
        self._stop_epoch += 1
        self._stopping = True
        self._shutting_down = True
        self._desired_running = False
        self._invalidate_preflight_cache()
        self._stop_demotion_loop()
        self._stop_auto_heal_loop()
        self._stop_health_watchdog_loop()
        logger.info("Stopping services")
        try:
            with self._lock:
                self._desired_running = False
                self._watchdog_next_retry_ts = 0.0
                self._pending_winws2_reload = False
                self._pending_singbox_reload = False
                self._pending_reasons["winws2"].clear()
                self._pending_reasons["singbox"].clear()
                self._clash_conn_traffic.clear()
                self._last_stateful_session_ts = 0.0
                self._gw_change_pending = ""
                self._last_xray_hash = ""
                self._running_xray_bridge_ports.clear()
                self._service_retry_ts.clear()
                self._service_fail_counts.clear()
                try:
                    st = self._get_storage()
                    try:
                        st.set_setting("stack_desired_running", "0")
                    finally:
                        pass
                except Exception:  # noqa: BLE001
                    pass
                stopped: list[str] = []
                if self._supervisor is not None:
                    self._supervisor.adopt_persisted_state()
                    all_names = list(
                        reversed(list(dict.fromkeys([*self._supervisor._adopted.keys(), *self._supervisor.processes.keys()])))
                    )
                    for name in all_names:
                        proc = self._supervisor.processes.get(name)
                        adopted = self._supervisor._adopted.get(name)
                        was_running = (proc is not None and proc.poll() is None) or bool(
                            adopted and adopted.get("running")
                        )
                        self._supervisor.stop_process(name)
                        if was_running:
                            stopped.append(name)
                    self._supervisor = None

                for name in stop_persisted_supervisor(logs_dir=self.logs_dir, bin_dir=self.bin_dir.resolve()):
                    if name not in stopped:
                        stopped.append(name)
                restore_windows_smhnr_guard(self.logs_dir)
                if hasattr(self.clash_api, "close"):
                    self.clash_api.close()
                if "sing-box" in stopped:
                    self._wait_wintun_gone(self._tun_interface_name)
                    if self._tun_interface_exists("netdoctor-tun"):
                        self._wait_wintun_gone("netdoctor-tun")
                if any(name in stopped for name in ("winws2", "winws2-tcp", "winws2-udp")):
                    self._wait_own_winws2_release(timeout=2.5)
                return stopped
        finally:
            clear_network_fingerprint_cache()
            clear_bypass_active_cache()
            self._stopping = False
            self._shutting_down = False
            self._last_stack_transition_ts = time.monotonic()
            self._invalidate_preflight_cache()

    def reload_winws2(
        self,
        iface: int | None = None,
        *,
        applied: dict[str, Any] | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Regenerate configs and hot-reload winws2 via ProcessSupervisor (or start if elevated)."""
        if iface is not None and (iface <= 0 or iface > 65535):
            return {
                "ok": False,
                "reloaded": False,
                "requires_admin": False,
                "error": f"Invalid network interface index (iface={iface})",
            }

        if _is_admin() and not (self.bin_dir.resolve() / "winws2.exe").is_file():
            self.ensure_deps(force=False)

        with self._lock:
            applied = (
                applied
                if applied is not None
                else self.trigger_apply_configs(iface=iface, allow_live_xray_port_change=False)
            )
            if not _is_admin():
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": True,
                    "error": "Administrator privileges required (UAC) to start or reload winws2.",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            bin_path = self.bin_dir.resolve()
            winws2_exe = bin_path / "winws2.exe"
            if not winws2_exe.is_file():
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": f"winws2.exe not found in {bin_path}",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            targets: list[tuple[str, list[str]]] = []
            tcp_args = applied.get("winws2_tcp_args")
            udp_args = applied.get("winws2_udp_args")
            if tcp_args is not None or udp_args is not None:
                if tcp_args:
                    targets.append(("winws2-tcp", list(tcp_args)))
                if udp_args:
                    targets.append(("winws2-udp", list(udp_args)))
            elif applied.get("winws2_args"):
                targets.append(("winws2", list(applied["winws2_args"])))
            if not targets:
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": "No winws2 arguments generated for reload",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            if self._supervisor is None:
                self._supervisor = ProcessSupervisor(bin_dir=bin_path, logs_dir=self.logs_dir.resolve())
                self._supervisor.adopt_persisted_state()

            target_names = {t[0] for t in targets}
            for ob_name in ("winws2", "winws2-tcp", "winws2-udp"):
                if ob_name not in target_names:
                    self._supervisor.stop_process(ob_name)

            pid_map: dict[str, int | None] = {}
            restarted_services: list[str] = []
            procs_cur = self._collect_processes_state()
            dbg = (
                bool(applied.get("winws2_debug_log"))
                if "winws2_debug_log" in applied
                else self._is_winws2_debug_log_enabled()
            )
            dbg_marker = ["--DEBUG-LOG=1"] if dbg else []
            try:
                for svc_name, svc_args in targets:
                    svc_running = bool((procs_cur.get(svc_name) or {}).get("running"))
                    svc_hash = self._winws2_args_hash([*svc_args, *dbg_marker])
                    if not force and svc_running and self._last_winws2_svc_hashes.get(svc_name) == svc_hash:
                        pid_map[svc_name] = (procs_cur.get(svc_name) or {}).get("pid")
                        continue
                    role = "tcp" if svc_name == "winws2-tcp" else "udp" if svc_name == "winws2-udp" else None
                    cmd = self._build_winws2_cmd(svc_args, role=role)
                    winws_log_path = self.logs_dir / f"{svc_name}.log"
                    try:
                        pre_log_size = winws_log_path.stat().st_size if winws_log_path.is_file() else 0
                    except OSError:
                        pre_log_size = 0
                    proc = self._supervisor.reload_process(
                        svc_name,
                        cmd,
                        cwd=bin_path,
                        bypass_storm_guard=not self._enforce_winws2_storm_guard,
                    )
                    rc = None
                    deadline = time.monotonic() + 2.0
                    min_wait = time.monotonic() + 0.35
                    while time.monotonic() < deadline:
                        rc = proc.poll()
                        if rc is not None:
                            break
                        if winws_log_path.is_file():
                            try:
                                cur_size = winws_log_path.stat().st_size
                                if cur_size > pre_log_size:
                                    with winws_log_path.open("rb") as lf:
                                        lf.seek(pre_log_size)
                                        chunk = lf.read(cur_size - pre_log_size).decode("utf-8", errors="replace").lower()
                                    if "windivert initialized" in chunk or "capture is started" in chunk:
                                        break
                            except OSError:
                                pass
                        elif time.monotonic() >= min_wait:
                            break
                        time.sleep(0.1)
                    rc = proc.poll() if rc is None else rc
                    if rc is not None:
                        self._supervisor.stop_process(svc_name)
                        log_tail = _read_tail_lines(winws_log_path, max_lines=8).strip()
                        reason = f"{svc_name} exited prematurely on reload with code {rc}"
                        if log_tail:
                            last_line = log_tail.splitlines()[-1].strip()
                            reason = f"{reason}: {last_line[:180]}"
                        self._last_crash_at = _now_iso()
                        self._last_crash_reason = reason
                        return {
                            "ok": False,
                            "reloaded": False,
                            "requires_admin": False,
                            "error": reason,
                            "applied": applied,
                            "processes": self._collect_processes_state(),
                        }
                    pid_map[svc_name] = proc.pid
                    restarted_services.append(svc_name)
            except RestartStormError as exc:
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": str(exc),
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": getattr(exc, "winerror", None) == 740,
                    "error": _format_process_launch_error(exc, bin_path),
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            self._record_winws2_hashes(applied)
            if restarted_services:
                self._last_winws2_reload_ts = time.monotonic()
                self._last_stack_transition_ts = time.monotonic()
                self._invalidate_preflight_cache()
            self._pending_winws2_reload = False
            self._pending_reasons["winws2"].clear()
            last_pid = next(reversed(pid_map.values()), None)
            return {
                "ok": True,
                "reloaded": bool(restarted_services),
                "requires_admin": False,
                "pid": last_pid,
                "pids": pid_map,
                "services": restarted_services or [t[0] for t in targets],
                "applied": applied,
                "processes": self._collect_processes_state(),
            }

    def _scan_psutil_stateful_connections(self) -> list[dict[str, Any]]:
        """Inspect host TCP ESTABLISHED & UDP sockets via psutil for active game/voice/non-web traffic."""
        found: list[dict[str, Any]] = []
        vpn_procs = self.get_vpn_processes()
        for c in RealtimeConnectionMonitor._read_inet_connections():
            sock_type = getattr(c, "type", socket.SOCK_STREAM)
            is_tcp = sock_type == socket.SOCK_STREAM
            is_udp = sock_type == socket.SOCK_DGRAM
            if is_tcp:
                if str(getattr(c, "status", "") or "") != "ESTABLISHED":
                    continue
            elif not is_udp:
                continue

            laddr = getattr(c, "laddr", None)
            lport_chk = int(getattr(laddr, "port", 0) if laddr else 0)
            if is_probe_port(lport_chk):
                continue
            pid = getattr(c, "pid", None)
            proc_name = self.orchestrator.monitor._resolve_pid_name(pid).lower()
            if is_self_excluded_process(proc_name, pid=pid) or proc_name in _INTERNAL_PROXY_PROCESSES:
                continue

            is_game_proc = is_game_process(proc_name, extra_processes=vpn_procs)
            raddr = getattr(c, "raddr", None)
            if not raddr:
                # Windows games (Rainbow Six, Apex, etc.) typically use unconnected UDP sockets (raddr is empty)
                if is_udp and is_game_proc:
                    laddr = getattr(c, "laddr", None)
                    lport = int(getattr(laddr, "port", 0) if laddr else 0)
                    lip = str(getattr(laddr, "ip", "") or (laddr[0] if laddr and len(laddr) >= 1 else ""))
                    if lport > 0 and lport not in _LOCAL_UDP_NOISE_PORTS and lip not in ("127.0.0.1", "::1"):
                        found.append(
                            {
                                "process": proc_name,
                                "remote": f"*:{lport}",
                                "port": lport,
                                "stateful": True,
                                "flowing": True,
                            }
                        )
                continue
            rip = str(getattr(raddr, "ip", None) or (raddr[0] if len(raddr) >= 1 else ""))
            rport = int(getattr(raddr, "port", None) or (raddr[1] if len(raddr) >= 2 else 0))
            if not rip or not _is_external_ip(rip) or rport <= 0:
                continue

            if rport in _WEB_KEEPALIVE_PORTS and not is_game_proc:
                continue

            found.append(
                {
                    "process": proc_name,
                    "remote": f"{rip}:{rport}",
                    "port": rport,
                    "stateful": True,
                    "flowing": True,
                }
            )
        return found

    def _running_game_processes(self) -> list[str]:
        """Return sorted lowercase names of currently running game executables (excluding background launchers/anti-cheat)."""
        from netdoctor.config_gen import _GAME_PROCESS_EXACT_LOW, _get_bundle_game_processes_low

        non_game_bg = {
            "javaw.exe",
            "java.exe",
            "steam.exe",
            "steamwebhelper.exe",
            "steamservice.exe",
            "epicgameslauncher.exe",
            "epicwebhelper.exe",
            "vgc.exe",
            "beservice.exe",
            "beservice_x64.exe",
            "easyanticheat.exe",
            "easyanticheat_eos.exe",
            "eaanticheat.gameservice.exe",
            "eaanticheat.gameservicelauncher.exe",
            "minecraftlauncher.exe",
        }
        game_set = (_GAME_PROCESS_EXACT_LOW | _get_bundle_game_processes_low()) - non_game_bg
        found: set[str] = set()
        try:
            for p in psutil.process_iter(["name"]):
                try:
                    name = str((p.info or {}).get("name") or "").strip().lower()
                    if name and name in game_set:
                        found.add(name)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:  # noqa: BLE001
            return []
        return sorted(found)

    def _active_working_connections(self, *, service: str) -> list[dict[str, Any]]:
        """Return currently active working connections (stateful non-web/game sessions or actively flowing transfers)."""
        procs = self._collect_processes_state()
        sb_running = bool((procs.get("sing-box") or {}).get("running"))
        winws_running = _is_winws_running(procs)
        vpn_procs = self.get_vpn_processes()
        protected: list[dict[str, Any]] = []
        now = time.monotonic()

        if sb_running or (service == "winws2" and winws_running):
            running_games = self._running_game_processes()
            if running_games:
                with self._lock:
                    self._last_stateful_session_ts = now
                for g in running_games:
                    protected.append(
                        {
                            "process": g,
                            "remote": "process",
                            "port": 0,
                            "stateful": True,
                            "flowing": True,
                        }
                    )

        def _grace_entry() -> list[dict[str, Any]]:
            with self._lock:
                last_ts = self._last_stateful_session_ts
            if last_ts > 0 and (now - last_ts) < _ACTIVE_SESSION_GRACE_SEC:
                return [
                    {
                        "process": "active_session_grace",
                        "remote": "grace",
                        "port": 0,
                        "stateful": True,
                        "flowing": False,
                    }
                ]
            return []

        if sb_running:
            try:
                conn_data = self.clash_api.get_connections_sync()
            except Exception:  # noqa: BLE001
                conn_data = {}
            raw_conns = conn_data.get("connections") if isinstance(conn_data, dict) else None
            if not isinstance(raw_conns, list):
                fallback = self._scan_psutil_stateful_connections()
                if fallback:
                    with self._lock:
                        self._last_stateful_session_ts = now
                    return protected + fallback
                if protected:
                    return protected
                return _grace_entry()

            seen_ids: set[str] = set()
            with self._lock:
                for c in raw_conns:
                    if not isinstance(c, dict):
                        continue
                    meta = c.get("metadata") or {}
                    rip = str(meta.get("destinationIP") or "").strip()
                    try:
                        rport = int(meta.get("destinationPort") or 0)
                    except (TypeError, ValueError):
                        rport = 0
                    if not rip or not _is_external_ip(rip) or rport <= 0:
                        continue

                    raw_proc = str(meta.get("processPath") or "").strip()
                    proc_name = Path(raw_proc.replace("\\", "/")).name.lower() if raw_proc else ""
                    if raw_proc and (
                        is_self_excluded_process(raw_proc) or proc_name in _INTERNAL_PROXY_PROCESSES
                    ):
                        continue

                    try:
                        up = int(c.get("upload") or 0)
                        dn = int(c.get("download") or 0)
                    except (TypeError, ValueError):
                        continue
                    is_game_proc = is_game_process(proc_name, extra_processes=vpn_procs)
                    if is_game_proc:
                        if up <= 0 and dn <= 0:
                            continue
                    elif up <= 0 or dn <= 0:
                        continue

                    total = up + dn
                    conn_id = str(c.get("id") or f"{proc_name}:{rip}:{rport}")
                    seen_ids.add(conn_id)
                    prev = self._clash_conn_traffic.get(conn_id)
                    if prev is not None:
                        prev_total, last_change_ts = prev
                        if total > prev_total:
                            self._clash_conn_traffic[conn_id] = (total, now)
                            actively_flowing = True
                        else:
                            actively_flowing = (now - last_change_ts) < _ACTIVE_FLOW_IDLE_SEC
                    else:
                        age_sec = _parse_clash_conn_age_sec(c.get("start"))
                        if age_sec is not None and age_sec >= _ACTIVE_FLOW_IDLE_SEC:
                            self._clash_conn_traffic[conn_id] = (total, now - _ACTIVE_FLOW_IDLE_SEC)
                            actively_flowing = False
                        else:
                            self._clash_conn_traffic[conn_id] = (total, now)
                            actively_flowing = True

                    is_stateful = (rport not in _WEB_KEEPALIVE_PORTS) or is_game_proc
                    if is_stateful:
                        self._last_stateful_session_ts = now
                    if is_stateful or actively_flowing:
                        protected.append(
                            {
                                "process": proc_name or "sing-box",
                                "remote": f"{rip}:{rport}",
                                "port": rport,
                                "stateful": is_stateful,
                                "flowing": actively_flowing,
                            }
                        )

                for stale_id in [k for k in self._clash_conn_traffic if k not in seen_ids]:
                    self._clash_conn_traffic.pop(stale_id, None)
            if protected:
                return protected
            return _grace_entry()

        if service == "winws2" and winws_running:
            found = self._scan_psutil_stateful_connections()
            if found:
                with self._lock:
                    self._last_stateful_session_ts = now
                return protected + found
            if protected:
                return protected
            return _grace_entry()

        return []

    def _note_pending_reason(self, service: str, reason: str) -> None:
        clean = (reason or "").strip()
        if not clean:
            return
        bucket = self._pending_reasons.setdefault(service, [])
        if clean not in bucket:
            bucket.append(clean)
            if len(bucket) > 8:
                del bucket[:-8]

    def reload_winws2_if_changed(
        self,
        iface: int | None = None,
        min_interval_sec: float = 20.0,
        *,
        defer_if_active: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Hot-reload winws2 ONLY if its generated args changed AND cooldown interval elapsed."""
        with self._lock:
            epoch = self._stop_epoch
            if self._stopping or self._shutting_down:
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "stopped",
                    "processes": self._collect_processes_state(),
                }
            applied = self.trigger_apply_configs(iface=iface, allow_live_xray_port_change=False)
            new_hash = self._winws2_split_hash(applied)
            procs = self._collect_processes_state()
            winws_running = _is_winws_running(procs)
            if winws_running and self._last_winws2_hash and new_hash == self._last_winws2_hash:
                self._pending_winws2_reload = False
                self._pending_reasons["winws2"].clear()
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "unchanged",
                    "applied": applied,
                    "processes": procs,
                }
            elapsed = time.monotonic() - self._last_winws2_reload_ts
            if winws_running and self._last_winws2_reload_ts > 0 and elapsed < min_interval_sec:
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "throttled",
                    "retry_after_sec": round(min_interval_sec - elapsed, 1),
                    "applied": applied,
                    "processes": procs,
                }
            if winws_running and defer_if_active:
                active_conns = self._active_working_connections(service="winws2")
                if active_conns:
                    self._pending_winws2_reload = True
                    eff_reason = reason
                    if not eff_reason:
                        with self.orchestrator.monitor._lock:
                            evs = list(self.orchestrator.monitor.recent_events)
                        eff_reason = ", ".join(
                            dict.fromkeys(
                                str(e["domain"])
                                for e in evs[:6]
                                if e.get("domain") and e.get("layer") in ("dpi", "direct")
                            )
                        )
                    self._note_pending_reason("winws2", eff_reason)
                    return {
                        "ok": True,
                        "reloaded": False,
                        "deferred": True,
                        "skipped": "active_connections",
                        "active_connections": len(active_conns),
                        "applied": applied,
                        "processes": procs,
                    }
            if (
                self._stopping
                or self._shutting_down
                or self._stop_epoch != epoch
                or (not self._desired_running and not winws_running)
            ):
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "stopped",
                    "applied": applied,
                    "processes": procs,
                }
            if getattr(self.reload_winws2, "__func__", None) is NetdoctorEngine.reload_winws2:
                return self.reload_winws2(iface=iface, applied=applied)
            return self.reload_winws2(iface=iface)

    def ensure_services_healthy(
        self,
        *,
        max_restarts_window: int = 5,
        window_sec: float = 300.0,
    ) -> dict[str, Any]:
        """Watchdog: monitor winws2/sing-box/tg-ws-proxy, rollback bad presets on repeated crashes, and react to gateway changes."""
        if not _is_admin():
            return {"checked": True, "healthy": True, "restarted": [], "skipped": "not_admin"}
        if self._stopping:
            return {"checked": True, "healthy": True, "restarted": [], "skipped": "stopping"}

        procs = self._collect_processes_state()
        winws_tcp_running = bool((procs.get("winws2-tcp") or {}).get("running"))
        winws_udp_running = bool((procs.get("winws2-udp") or {}).get("running"))
        winws_legacy_running = bool((procs.get("winws2") or {}).get("running"))
        sb_running = bool((procs.get("sing-box") or {}).get("running"))
        tg_running = bool((procs.get("tg-ws-proxy") or {}).get("running"))

        raw_desired = ""
        stack_mode = "hybrid"
        telegram_mode = "mtproto"
        active_preset_id = "auto"
        try:
            st = self._get_storage()
            try:
                raw_desired = st.get_setting("stack_desired_running", "").strip()
                stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
                telegram_mode = self.get_telegram_mode(st)
                active_preset_id = st.get_setting("active_zapret_preset_id", "auto").strip() or "auto"
            finally:
                pass
        except Exception:  # noqa: BLE001
            raw_desired = ""

        if raw_desired == "0" and not self._desired_running:
            return {"checked": True, "healthy": True, "restarted": [], "skipped": "idle"}

        should_be_running = bool(
            self._desired_running or raw_desired == "1" or (raw_desired == "" and (sb_running or tg_running))
        )
        if not should_be_running:
            return {"checked": True, "healthy": True, "restarted": [], "skipped": "idle"}

        def _aborted_by_stop() -> bool:
            if self._stopping:
                return True
            if self._desired_running:
                return False
            try:
                st_chk = self._get_storage()
                try:
                    return st_chk.get_setting("stack_desired_running", "").strip() == "0"
                finally:
                    pass
            except Exception:  # noqa: BLE001
                return False

        restarted: list[str] = []
        network_changed = False

        # Recover dead sing-box (when hybrid mode is desired) and tg-ws-proxy with failure backoff
        desired_stack_active = bool(self._desired_running or raw_desired == "1")
        now_svc = time.monotonic()

        def _try_recover_aux(svc_name: str, recover_fn: Any) -> bool:
            with self._lock:
                if _aborted_by_stop():
                    return False
                if now_svc < self._service_retry_ts.get(svc_name, 0.0):
                    return False
                res = recover_fn()
                if res.get("ok"):
                    self._service_fail_counts.pop(svc_name, None)
                    self._service_retry_ts.pop(svc_name, None)
                    return True
                fails = self._service_fail_counts.get(svc_name, 0) + 1
                self._service_fail_counts[svc_name] = fails
                self._service_retry_ts[svc_name] = now_svc + min(60.0, float(15 * (2 ** min(fails - 1, 2))))
                return False

        xray_running = bool((procs.get("xray") or {}).get("running"))
        xray_exe = self.bin_dir.resolve() / "xray.exe"
        xray_cfg = self.configs_dir / "xray.json"
        xray_needed = (
            desired_stack_active
            and stack_mode != "dpi_only"
            and xray_exe.is_file()
            and self._has_xray_inbounds(xray_cfg)
        )
        bridge_errs = 0
        if xray_needed and sb_running:
            xray_ports_to_scan = (
                list(self._running_xray_bridge_ports.values())
                or list(self._xray_bridge_ports.values())
                or int(getattr(self, "_xray_base_port", 18100) or 18100)
            )
            bridge_errs, self._singbox_bridge_log_offset = scan_singbox_log_for_bridge_timeouts(
                self.logs_dir / "sing-box.log",
                self._singbox_bridge_log_offset,
                xray_ports_to_scan,
            )
        xray_bridge_ok = xray_running and (not xray_needed or self._check_xray_bridge_tcp_healthy(xray_cfg))
        if xray_bridge_ok:
            with self._lock:
                self._service_fail_counts.pop("xray", None)
                self._service_retry_ts.pop("xray", None)
            if bridge_errs >= 2 and sb_running:
                try:
                    self.notify_active_vpn_stalls(tunnel_down=True)
                except Exception:
                    pass
        elif xray_needed:
            prev_running_set = set(self._running_xray_bridge_ports.values())
            if _try_recover_aux("xray", self._restart_xray):
                restarted.append("xray")
                xray_running = True
                if sb_running:
                    disk_xray_ports = _recover_xray_bridge_ports_from_disk(self.configs_dir)
                    xray_only_ports: set[int] = set()
                    try:
                        xr_data = json.loads(xray_cfg.read_text(encoding="utf-8-sig"))
                        xray_only_ports = {
                            int(ib["port"])
                            for ib in (xr_data.get("inbounds") or [])
                            if isinstance(ib, dict)
                            and str(ib.get("protocol") or "").lower() == "socks"
                            and isinstance(ib.get("port"), int)
                        }
                    except (OSError, ValueError, TypeError):
                        pass
                    sb_socks_ports: set[int] = set()
                    sb_cfg_path = self.configs_dir / "sing-box.json"
                    try:
                        if sb_cfg_path.is_file():
                            sb_data = json.loads(sb_cfg_path.read_text(encoding="utf-8-sig"))
                            sb_socks_ports = {
                                int(ob["server_port"])
                                for ob in (sb_data.get("outbounds") or [])
                                if isinstance(ob, dict)
                                and str(ob.get("type") or "").lower() == "socks"
                                and str(ob.get("server") or "").strip() == "127.0.0.1"
                                and isinstance(ob.get("server_port"), int)
                            }
                    except (OSError, ValueError, TypeError):
                        sb_socks_ports = set()
                    ports_changed = bool(
                        xray_only_ports
                        and (
                            xray_only_ports != sb_socks_ports
                            or (prev_running_set and xray_only_ports != prev_running_set)
                            or not disk_xray_ports
                        )
                    )
                    if ports_changed or self._pending_singbox_reload:
                        if self._pending_singbox_reload or xray_only_ports != sb_socks_ports:
                            self._last_singbox_hash = ""
                        if self._xray_bridge_ports or disk_xray_ports:
                            self._running_xray_bridge_ports = dict(self._xray_bridge_ports or disk_xray_ports)
                        try:
                            sb_sync = self.reload_singbox_if_changed(
                                min_interval_sec=0.0,
                                defer_if_active=False,
                                reason="Синхронизация портов Xray",
                            )
                            if sb_sync.get("reloaded") and "sing-box" not in restarted:
                                restarted.append("sing-box")
                        except Exception:  # noqa: BLE001
                            pass
                        if self._supervisor is not None and hasattr(self._supervisor, "set_runtime_meta"):
                            self._supervisor.set_runtime_meta(self._runtime_meta_snapshot())
            if sb_running:
                try:
                    self.notify_active_vpn_stalls(tunnel_down=True)
                except Exception:
                    pass

        if sb_running:
            with self._lock:
                self._service_fail_counts.pop("sing-box", None)
                self._service_retry_ts.pop("sing-box", None)
        elif desired_stack_active:
            if _try_recover_aux("sing-box", self.reload_singbox):
                restarted.append("sing-box")
                sb_running = True

        tg_script = self.bin_dir.resolve() / "tg-ws-proxy" / "proxy" / "tg_ws_proxy.py"
        tg_exe = self.bin_dir.resolve() / "tg-ws-proxy" / "TgWsProxy_windows.exe"
        should_run_tg_ws = self._should_run_tg_ws_proxy()
        if tg_running and not should_run_tg_ws:
            if self._supervisor is not None:
                self._supervisor.stop_process("tg-ws-proxy")
            tg_running = False
        elif tg_running:
            with self._lock:
                self._service_fail_counts.pop("tg-ws-proxy", None)
                self._service_retry_ts.pop("tg-ws-proxy", None)
        elif desired_stack_active and should_run_tg_ws and (tg_script.is_file() or tg_exe.is_file()):
            if _try_recover_aux("tg-ws-proxy", self._restart_tg_ws_proxy):
                restarted.append("tg-ws-proxy")
                tg_running = True

        split_running = winws_tcp_running or winws_udp_running
        if active_preset_id == "auto":
            winws_running = (winws_tcp_running and winws_udp_running) if split_running else winws_legacy_running
        else:
            winws_running = winws_legacy_running

        if winws_running:
            cur_gw = self._detect_local_gateway_ip()
            with self._lock:
                prev_gw = self._last_gateway_ip
                if cur_gw:
                    if not prev_gw:
                        self._last_gateway_ip = cur_gw
                        self._gw_change_pending = ""
                    elif cur_gw == prev_gw:
                        self._gw_change_pending = ""
                    elif self._gw_change_pending != cur_gw:
                        # Require 2 consecutive ticks seeing the new gateway to ignore transient adapter/VPN blips
                        self._gw_change_pending = cur_gw
                    else:
                        if _aborted_by_stop():
                            return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
                        self._gw_change_pending = ""
                        self._last_gateway_ip = cur_gw
                        network_changed = True
                        clear_vpn_dns_cache()
                        clear_network_fingerprint_cache()
                        self.flush_windows_dns_cache()
                        if sb_running:
                            if _aborted_by_stop():
                                return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
                            sb_net_res = self.reload_singbox_if_changed(
                                min_interval_sec=0.0,
                                defer_if_active=True,
                                reason="Смена шлюза",
                            )
                            if sb_net_res.get("reloaded") and "sing-box" not in restarted:
                                restarted.append("sing-box")
                        if _aborted_by_stop():
                            return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
                        w_net_res = self.reload_winws2(force=True)
                        if w_net_res.get("ok"):
                            for svc_name in (w_net_res.get("services") or ["winws2"]):
                                if svc_name not in restarted:
                                    restarted.append(svc_name)
            # Cap oversized runtime winws2 logs when idle (start_process rotates >2MB to .prev.log)
            try:
                oversized_winws = any(
                    (self.logs_dir / log_n).is_file() and (self.logs_dir / log_n).stat().st_size > 30 * 1024 * 1024
                    for log_n in ("winws2-tcp.log", "winws2-udp.log", "winws2.log")
                )
                if (
                    not network_changed
                    and oversized_winws
                    and not self._active_working_connections(service="winws2")
                    and not _aborted_by_stop()
                ):
                    w_rot = self.reload_winws2(force=True)
                    if w_rot.get("ok"):
                        for svc_name in (w_rot.get("services") or ["winws2"]):
                            if svc_name not in restarted:
                                restarted.append(svc_name)
            except OSError:
                pass
            if not network_changed:
                if self._pending_singbox_reload and sb_running:
                    if not self._active_working_connections(service="sing-box"):
                        sb_pend = self.reload_singbox_if_changed(min_interval_sec=15.0, defer_if_active=False)
                        if sb_pend.get("reloaded") and "sing-box" not in restarted:
                            restarted.append("sing-box")
                if self._pending_winws2_reload:
                    w_pend = self.reload_winws2_if_changed(min_interval_sec=20.0, defer_if_active=True)
                    if w_pend.get("reloaded"):
                        for svc_name in (w_pend.get("services") or ["winws2"]):
                            if svc_name not in restarted:
                                restarted.append(svc_name)
                if sb_running and stack_mode != "dpi_only" and getattr(self.orchestrator.vpn, "_pending_optimal_node", None):
                    if not self._active_working_connections(service="sing-box"):
                        self.reconcile_vpn_health(min_interval_sec=0.0)
                if sb_running:
                    has_vpn_now = False
                    try:
                        st_sm = self._get_storage()
                        try:
                            has_vpn_now = st_sm.has_usable_vpn()
                        finally:
                            pass
                    except Exception:  # noqa: BLE001
                        has_vpn_now = False
                    if not has_vpn_now or stack_mode == "dpi_only":
                        self._schedule_smartdns_failover_check()
                if sb_running and stack_mode == "hybrid":
                    self.schedule_demotion_tick_if_due()
                now_sub_chk = time.monotonic()
                if (now_sub_chk - self._last_sub_auto_check_ts) >= 300.0:
                    self._last_sub_auto_check_ts = now_sub_chk
                    self._schedule_stale_subscription_refresh()
            self._schedule_clock_drift_check()
            return {
                "checked": True,
                "healthy": True,
                "restarted": restarted,
                "network_changed": network_changed,
            }

        now = time.monotonic()
        with self._lock:
            if _aborted_by_stop():
                return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
            while self._watchdog_timestamps and (now - self._watchdog_timestamps[0]) > window_sec:
                self._watchdog_timestamps.popleft()
            recent_crashes = len(self._watchdog_timestamps)
            if recent_crashes >= max_restarts_window:
                return {
                    "checked": True,
                    "healthy": False,
                    "restarted": restarted,
                    "capped": True,
                    "restarts_count": self._watchdog_restarts,
                    "last_crash_reason": self._last_crash_reason,
                }
            if now < self._watchdog_next_retry_ts:
                return {
                    "checked": True,
                    "healthy": False,
                    "restarted": restarted,
                    "backoff": True,
                    "retry_after_sec": round(self._watchdog_next_retry_ts - now, 1),
                    "restarts_count": self._watchdog_restarts,
                }

        if _aborted_by_stop():
            return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}

        snippet = ""
        for log_n in ("winws2-tcp.log", "winws2-udp.log", "winws2.log", "winws2-tcp.prev.log", "winws2-udp.prev.log", "winws2.prev.log"):
            snippet = _read_tail_lines(self.logs_dir / log_n, max_lines=6).strip()
            if snippet:
                break
        crash_reason = snippet.splitlines()[-1].strip()[:180] if snippet else "Процесс winws2.exe неожиданно завершился"

        fallback_switched_to: str | None = None
        with self._lock:
            if _aborted_by_stop():
                return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
            self._enforce_winws2_storm_guard = True
            try:
                res = self.reload_winws2()
            finally:
                self._enforce_winws2_storm_guard = False
        # Roll back incompatible custom/Zapret2 preset automatically after >=2 rapid crashes or immediate failure
        if active_preset_id != "auto" and (recent_crashes >= 2 or not res.get("ok")):
            fallback_id = "auto"
            try:
                st_fb = self._get_storage()
                try:
                    all_presets = list_all_zapret_presets(
                        st_fb,
                        presets_dir=self.presets_dir,
                    )
                    safe_cand = next(
                        (
                            str(p["id"])
                            for p in all_presets
                            if p["id"] == "z2_general_alt1_1_9_9_game_filter" and p["id"] != active_preset_id
                        ),
                        None,
                    )
                    fallback_id = safe_cand or "auto"
                    st_fb.set_setting("active_zapret_preset_id", fallback_id)
                finally:
                    pass
                if _aborted_by_stop():
                    return {"checked": True, "healthy": True, "restarted": restarted, "skipped": "stopping"}
                self.trigger_apply_configs()
                self._enforce_winws2_storm_guard = True
                try:
                    res = self.reload_winws2()
                finally:
                    self._enforce_winws2_storm_guard = False
                fallback_switched_to = fallback_id
            except Exception:  # noqa: BLE001
                fallback_switched_to = None

        now_after_reload = time.monotonic()
        with self._lock:
            self._watchdog_restarts += 1
            self._watchdog_timestamps.append(now_after_reload)
            self._last_crash_at = _now_iso()
            self._last_crash_reason = crash_reason if res.get("ok") else str(res.get("error") or crash_reason)
            backoff_sec = min(60.0, float(2 ** min(len(self._watchdog_timestamps), 6)))
            self._watchdog_next_retry_ts = now_after_reload + (5.0 if res.get("ok") else backoff_sec)
            restarts_total = self._watchdog_restarts

        if res.get("ok"):
            for svc_name in (res.get("services") or (["winws2-tcp", "winws2-udp"] if active_preset_id == "auto" else ["winws2"])):
                if svc_name not in restarted:
                    restarted.append(svc_name)
        out: dict[str, Any] = {
            "checked": True,
            "healthy": bool(res.get("ok")),
            "restarted": restarted,
            "crash_reason": crash_reason,
            "restarts_count": restarts_total,
            "reload_result": res,
        }
        if fallback_switched_to:
            out["fallback_switched_to"] = fallback_switched_to
        return out

    def reload_singbox(self, iface: int | None = None, *, pre_applied: dict[str, Any] | None = None) -> dict[str, Any]:
        """Validate sing-box.json and reload sing-box.exe while preserving winws2 and tg-ws-proxy."""
        if _is_admin() and not (self.bin_dir.resolve() / "sing-box.exe").is_file():
            self.ensure_deps(force=False)

        with self._lock:
            procs_before = self._collect_processes_state()
            sb_was_running = bool((procs_before.get("sing-box") or {}).get("running"))
            xray_was_running = bool((procs_before.get("xray") or {}).get("running"))
            xray_started_now = False

            def _rollback_new_aux() -> None:
                if not sb_was_running:
                    if xray_started_now and self._supervisor is not None:
                        try:
                            self._supervisor.stop_process("xray")
                        except Exception:  # noqa: BLE001
                            pass
                        self._last_xray_hash = ""
            try:
                applied = pre_applied if pre_applied is not None else self.trigger_apply_configs(iface=iface)
            except Exception:
                _rollback_new_aux()
                raise
            if not _is_admin():
                _rollback_new_aux()
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": True,
                    "error": "Administrator privileges required (UAC) to reload sing-box TUN.",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            singbox_file = Path(applied["singbox_config"]).resolve()
            if not applied.get("singbox_valid", True):
                _rollback_new_aux()
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": f"Invalid sing-box.json: {applied.get('singbox_check_error')}",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            bin_path = self.bin_dir.resolve()
            singbox_exe = bin_path / "sing-box.exe"
            if not singbox_exe.is_file():
                _rollback_new_aux()
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": f"sing-box.exe not found in {bin_path}",
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            if self._supervisor is None:
                self._supervisor = ProcessSupervisor(bin_dir=bin_path, logs_dir=self.logs_dir.resolve())
                self._supervisor.adopt_persisted_state()

            xray_exe = bin_path / "xray.exe"
            xray_cfg_raw = str(applied.get("xray_config") or "").strip()
            xray_bridge_count = int(applied.get("xray_bridge_count") or 0)
            cmd = [str(singbox_exe), "run", "-c", str(singbox_file)]
            try:
                if xray_bridge_count > 0 and xray_exe.is_file() and xray_cfg_raw:
                    xray_path = Path(xray_cfg_raw).resolve()
                    try:
                        new_xray_hash = (
                            hashlib.sha256(xray_path.read_bytes()).hexdigest() if xray_path.is_file() else ""
                        )
                    except OSError:
                        new_xray_hash = ""
                    xray_running = bool((self._collect_processes_state().get("xray") or {}).get("running"))
                    if not xray_running or new_xray_hash != self._last_xray_hash:
                        self._supervisor.reload_process(
                            "xray",
                            [str(xray_exe), "run", "-c", str(xray_path)],
                            cwd=bin_path,
                        )
                        if not xray_was_running:
                            xray_started_now = True
                        time.sleep(0.2)
                        self._last_xray_hash = new_xray_hash
                else:
                    procs_now = self._collect_processes_state()
                    if bool((procs_now.get("xray") or {}).get("running")) or "xray" in getattr(self._supervisor, "processes", {}):
                        self._supervisor.stop_process("xray")
                    self._last_xray_hash = ""

                if sb_was_running or "sing-box" in getattr(self._supervisor, "processes", {}):
                    self._supervisor.stop_process("sing-box")
                    self._wait_wintun_gone(self._tun_interface_name, timeout=2.0)

                proc = self._supervisor.reload_process("sing-box", cmd, cwd=bin_path)
                time.sleep(0.35)
                rc = proc.poll()
                if rc is not None and self._is_wintun_exists_error():
                    proc, applied = self._retry_singbox_after_wintun_collision(self._supervisor, iface)
                    singbox_file = Path(applied["singbox_config"]).resolve()
                    rc = proc.poll()
                if rc is not None:
                    self._supervisor.stop_process("sing-box")
                    _rollback_new_aux()
                    log_tail = _read_tail_lines(self.logs_dir / "sing-box.log", max_lines=8).strip()
                    reason = f"sing-box exited prematurely on reload with code {rc}"
                    if log_tail:
                        last_line = log_tail.splitlines()[-1].strip()
                        reason = f"{reason}: {last_line[:180]}"
                    return {
                        "ok": False,
                        "reloaded": False,
                        "requires_admin": False,
                        "error": reason,
                        "applied": applied,
                        "processes": self._collect_processes_state(),
                    }
            except RestartStormError as exc:
                _rollback_new_aux()
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": False,
                    "error": str(exc),
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }
            except OSError as exc:
                _rollback_new_aux()
                return {
                    "ok": False,
                    "reloaded": False,
                    "requires_admin": getattr(exc, "winerror", None) == 740,
                    "error": _format_process_launch_error(exc, bin_path),
                    "applied": applied,
                    "processes": self._collect_processes_state(),
                }

            try:
                self._last_singbox_hash = (
                    hashlib.sha256(singbox_file.read_bytes()).hexdigest() if singbox_file.is_file() else ""
                )
            except OSError:
                self._last_singbox_hash = ""
            self._running_xray_bridge_ports = dict(self._xray_bridge_ports)
            self._last_singbox_reload_ts = time.monotonic()
            self._last_stack_transition_ts = time.monotonic()
            self._invalidate_preflight_cache()
            self._pending_singbox_reload = False
            self._pending_reasons["singbox"].clear()
            if self._supervisor is not None and hasattr(self._supervisor, "set_runtime_meta"):
                self._supervisor.set_runtime_meta(self._runtime_meta_snapshot())

        # Run Clash HTTP selector retries outside self._lock so UI snapshots and stop_services never stall.
        self._sync_singbox_vpn_selector()
        return {
            "ok": True,
            "reloaded": True,
            "requires_admin": False,
            "pid": proc.pid,
            "applied": applied,
            "processes": self._collect_processes_state(),
        }

    def reload_singbox_if_changed(
        self,
        iface: int | None = None,
        min_interval_sec: float = 15.0,
        *,
        defer_if_active: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Hot-reload sing-box (and xray bridge) ONLY if config changed AND cooldown interval elapsed."""
        with self._lock:
            epoch = self._stop_epoch
            if self._stopping or self._shutting_down:
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "stopped",
                    "processes": self._collect_processes_state(),
                }
            applied = self.trigger_apply_configs(
                iface=iface,
                allow_live_xray_port_change=not defer_if_active,
            )
            sb_path = Path(applied["singbox_config"]).resolve()
            try:
                new_hash = hashlib.sha256(sb_path.read_bytes()).hexdigest() if sb_path.is_file() else ""
            except OSError:
                new_hash = ""
            xray_cfg_raw = str(applied.get("xray_config") or "").strip()
            xray_path = Path(xray_cfg_raw).resolve() if xray_cfg_raw else None
            try:
                new_xray_hash = (
                    hashlib.sha256(xray_path.read_bytes()).hexdigest()
                    if xray_path is not None and xray_path.is_file()
                    else ""
                )
            except OSError:
                new_xray_hash = ""
            procs = self._collect_processes_state()
            sb_running = bool((procs.get("sing-box") or {}).get("running"))
            if (
                sb_running
                and self._last_singbox_hash
                and new_hash == self._last_singbox_hash
                and new_xray_hash == self._last_xray_hash
            ):
                if self._pending_singbox_reload and defer_if_active:
                    return {
                        "ok": True,
                        "reloaded": False,
                        "skipped": "deferred_xray_ports",
                        "applied": applied,
                        "processes": procs,
                    }
                self._pending_singbox_reload = False
                self._pending_reasons["singbox"].clear()
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "unchanged",
                    "applied": applied,
                    "processes": procs,
                }
            elapsed = time.monotonic() - self._last_singbox_reload_ts
            if sb_running and self._last_singbox_reload_ts > 0 and elapsed < min_interval_sec:
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "throttled",
                    "retry_after_sec": round(min_interval_sec - elapsed, 1),
                    "applied": applied,
                    "processes": procs,
                }
            if sb_running and defer_if_active:
                active_conns = self._active_working_connections(service="sing-box")
                if active_conns:
                    self._pending_singbox_reload = True
                    eff_reason = reason
                    if not eff_reason:
                        with self.orchestrator.monitor._lock:
                            evs = list(self.orchestrator.monitor.recent_events)
                        eff_reason = ", ".join(
                            dict.fromkeys(
                                str(e["domain"])
                                for e in evs[:6]
                                if e.get("domain") and e.get("layer") in ("vpn", "dns")
                            )
                        )
                    self._note_pending_reason("singbox", eff_reason)
                    return {
                        "ok": True,
                        "reloaded": False,
                        "deferred": True,
                        "skipped": "active_connections",
                        "active_connections": len(active_conns),
                        "applied": applied,
                        "processes": procs,
                    }
            if (
                self._stopping
                or self._shutting_down
                or self._stop_epoch != epoch
                or (not self._desired_running and not sb_running)
            ):
                return {
                    "ok": True,
                    "reloaded": False,
                    "skipped": "stopped",
                    "applied": applied,
                    "processes": procs,
                }
            return self.reload_singbox(iface=iface, pre_applied=applied)

    def _reload_running_services(
        self,
        *,
        winws2: bool = False,
        singbox: bool = False,
        domain_only: bool = False,
        defer_if_active: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Hot-reload already-running elevated services when config/rules change, surfacing missing admin rights."""
        procs = self._collect_processes_state()
        need_winws2 = bool(winws2 and not domain_only and _is_winws_running(procs))
        need_singbox = bool(singbox and (procs.get("sing-box") or {}).get("running"))
        if not (need_winws2 or need_singbox):
            return {"ok": True, "reloaded": False, "requires_admin": False}
        if not _is_admin():
            return {
                "ok": False,
                "reloaded": False,
                "requires_admin": True,
                "error": "Настройки сохранены, но для перезапуска служб требуются права администратора.",
            }
        results: dict[str, Any] = {}
        all_ok = True
        any_req_admin = False
        reloaded_any = False
        if need_winws2:
            r_w = self.reload_winws2_if_changed(min_interval_sec=0.0, defer_if_active=defer_if_active, reason=reason)
            results["winws2"] = r_w
            if isinstance(r_w, dict):
                all_ok = all_ok and bool(r_w.get("ok", True))
                any_req_admin = any_req_admin or bool(r_w.get("requires_admin"))
                reloaded_any = reloaded_any or bool(r_w.get("reloaded"))
        if need_singbox:
            self.sync_rulesets_live()
            if domain_only:
                results["sing-box"] = {"ok": True, "reloaded": False, "skipped": "ruleset_live"}
            else:
                r_s = self.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=defer_if_active, reason=reason)
                results["sing-box"] = r_s
                if isinstance(r_s, dict):
                    all_ok = all_ok and bool(r_s.get("ok", True))
                    any_req_admin = any_req_admin or bool(r_s.get("requires_admin"))
                    reloaded_any = reloaded_any or bool(r_s.get("reloaded"))
        out: dict[str, Any] = {
            "ok": all_ok,
            "reloaded": reloaded_any,
            "requires_admin": any_req_admin,
            "results": results,
        }
        if any_req_admin:
            out["error"] = "Настройки сохранены, но для перезапуска служб требуются права администратора."
        return out

    def _evacuate_ru_tainted_selectors(
        self,
        nodes: list[dict[str, Any]],
        health_map: dict[str, dict[str, Any]],
        vpn_policy: dict[str, Any],
        proxies: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        """Unconditionally evacuate `vpn-select` off RU-egress/tainted leaves unless manually pinned."""
        switched: dict[str, str] = {}
        try:
            px = proxies if isinstance(proxies, dict) and proxies else self.clash_api.get_proxies_sync()
            if not isinstance(px, dict) or not px:
                return switched
            node_by_tag = {str(n.get("tag") or "").strip(): n for n in nodes if str(n.get("tag") or "").strip()}
            egress_tainted_tags = {
                tag for tag, rec in (health_map or {}).items()
                if is_egress_ru_tainted(rec) or bool(rec.get("ru_egress"))
            }
            for tag, n_obj in node_by_tag.items():
                if self.orchestrator.vpn._node_region(n_obj) == "ru" or is_egress_ru_tainted(n_obj):
                    egress_tainted_tags.add(tag)

            if not egress_tainted_tags:
                return switched

            pinned_main = (
                str(vpn_policy.get("priority_node") or "").strip()
                if str(vpn_policy.get("mode") or "auto").strip().lower() == "priority"
                else ""
            )

            _main_sel, main_leaf, _ = ClashApiClient.resolve_active_proxy(px, "vpn-select")
            if main_leaf and main_leaf in egress_tainted_tags and main_leaf != pinned_main:
                safe_main, _ = select_best_ai_node(nodes, health_map)
                if not safe_main or safe_main in egress_tainted_tags or safe_main not in px:
                    safe_main = next(
                        (
                            t
                            for t, n_obj in node_by_tag.items()
                            if n_obj.get("enabled", True)
                            and not is_placeholder_node(n_obj)
                            and t != main_leaf
                            and t not in egress_tainted_tags
                            and str((health_map.get(t) or {}).get("cb_state") or "closed") != "open"
                            and t in px
                        ),
                        None,
                    )
                if safe_main and safe_main != main_leaf and safe_main not in egress_tainted_tags and safe_main in px:
                    if self.clash_api.select_outbound_sync("vpn-select", safe_main):
                        switched["vpn-select"] = safe_main
                        self.clash_api.close_connections_by_node_sync(main_leaf)
                        self.clash_api.close_connections_for_ai_sync(
                            get_ai_cluster_domains(), chain_tags=("vpn-select",)
                        )
        except Exception:  # noqa: BLE001
            pass
        return switched

    def set_toast_callback(self, callback: Callable[[str, str], None] | None) -> None:
        """Register an optional callback `(level, message)` for UI toast notifications."""
        self._toast_callback = callback

    def _emit_toast(self, level: str, message: str) -> None:
        cb = self._toast_callback
        if callable(cb) and message:
            try:
                cb(level, message)
            except Exception:  # noqa: BLE001
                pass

    def _wait_own_winws2_release(self, timeout: float = 2.5) -> None:
        """Wait until any winws2.exe process launched from our bin_dir exits and releases WinDivert."""
        try:
            own_bin = str((self.bin_dir.resolve() / "winws2.exe")).lower()
        except OSError:
            return
        deadline = time.monotonic() + max(0.2, float(timeout))
        while time.monotonic() < deadline:
            still_alive = False
            try:
                for proc in psutil.process_iter(["name", "exe"]):
                    try:
                        pname = (proc.info.get("name") or "").lower()
                        if pname != "winws2.exe":
                            continue
                        pexe = (proc.info.get("exe") or "").lower()
                        if pexe and os.path.normpath(pexe) == os.path.normpath(own_bin):
                            still_alive = True
                            break
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        continue
            except Exception:  # noqa: BLE001
                return
            if not still_alive:
                return
            time.sleep(0.1)

    def _sync_singbox_vpn_selector(
        self,
        *,
        retries: int = 2,
        sync_main: bool = True,
        sync_ai: bool = False,
    ) -> None:
        """Align live `vpn-select` outbound with stored VPN selection policy (overcoming singbox-cache.db)."""
        try:
            storage = self._get_storage()
            try:
                nodes = storage.get_all_subscription_nodes()
                if not nodes:
                    return
                vpn_policy = storage.get_vpn_selection_policy()
                health_map = storage.get_vpn_node_health_map()
            finally:
                pass

            sticky_ip = bool(vpn_policy.get("sticky_ip", True))
            pref = str(vpn_policy.get("priority_node") or "").strip()
            has_manual_pin = (vpn_policy["mode"] == "priority") and bool(pref)
            desired_target = "vpn-auto"
            if has_manual_pin:
                eligible = self.orchestrator.vpn.rank_candidates(
                    nodes,
                    health_map,
                    mode="priority",
                    preferred_tag=pref,
                    allow_quarantined=False,
                )
                eligible_tags = {str(n.get("tag") or "").strip() for n in eligible}
                if pref in eligible_tags:
                    desired_target = pref
                elif eligible and sticky_ip:
                    desired_target = str(eligible[0].get("tag") or "").strip() or "vpn-auto"
            elif sticky_ip:
                eligible = self.orchestrator.vpn.rank_candidates(
                    nodes,
                    health_map,
                    mode="auto",
                    allow_quarantined=False,
                )
                if eligible:
                    desired_target = str(eligible[0].get("tag") or "").strip() or "vpn-auto"

            proxies: dict[str, Any] = {}
            for attempt in range(max(1, retries)):
                proxies = self.clash_api.get_proxies_sync()
                if proxies:
                    break
                if attempt + 1 < retries:
                    time.sleep(0.25)

            if sync_main:
                sel_info = proxies.get("vpn-select") if isinstance(proxies, dict) else None
                cur_now = str(sel_info.get("now") or "") if isinstance(sel_info, dict) else ""
                sel_all = [str(x) for x in (sel_info.get("all") or [])] if isinstance(sel_info, dict) else []
                if isinstance(sel_info, dict) and cur_now != desired_target:
                    if sticky_ip and not has_manual_pin and cur_now and cur_now not in ("vpn-auto", "direct") and cur_now in proxies:
                        # Keep current healthy non-RU sticky node without jumping
                        cur_h = health_map.get(cur_now) or {}
                        if str(cur_h.get("cb_state") or "closed") != "open" and not is_egress_ru_tainted(cur_h):
                            desired_target = cur_now
                    if desired_target == "vpn-auto" and "vpn-auto" not in proxies and "vpn-auto" not in sel_all:
                        fallback_non_direct = next((t for t in sel_all if t and t != "direct"), "")
                        if fallback_non_direct:
                            desired_target = fallback_non_direct
                    if desired_target != cur_now and (desired_target in proxies or desired_target in sel_all):
                        if self.clash_api.select_outbound_sync("vpn-select", desired_target):
                            if desired_target == "vpn-auto":
                                self.orchestrator.vpn._active_node_tag = None
                            else:
                                self.orchestrator.vpn._active_node_tag = desired_target
            self._evacuate_ru_tainted_selectors(nodes, health_map, vpn_policy, proxies)
        except Exception:  # noqa: BLE001
            pass

    def set_vpn_sticky_ip(self, enabled: bool) -> dict[str, Any]:
        """Toggle `vpn_sticky_ip` setting, regenerate sing-box config, and align live `vpn-select`."""
        flag = bool(enabled)
        storage = self._get_storage()
        policy = storage.set_vpn_selection_policy(sticky_ip=flag)
        applied = self.trigger_apply_configs(allow_live_xray_port_change=False)
        sb_running = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
        if sb_running:
            if not flag:
                try:
                    proxies = self.clash_api.get_proxies_sync()
                except Exception:  # noqa: BLE001
                    proxies = {}
                if not isinstance(proxies, dict) or "vpn-auto" not in proxies:
                    self.reload_singbox_if_changed(
                        min_interval_sec=0.0,
                        defer_if_active=False,
                        reason="vpn_sticky_ip_toggle",
                    )
            self._sync_singbox_vpn_selector(retries=2, sync_main=True, sync_ai=False)
            has_manual_pin = (policy.get("mode") == "priority") and bool(str(policy.get("priority_node") or "").strip())
            if not flag and not has_manual_pin:
                self.orchestrator.vpn._active_node_tag = None
        return {"ok": True, "sticky_ip": flag, "policy": policy, "applied": applied}

    def get_vpn_selection_policy(self) -> dict[str, Any]:
        """Return persisted VPN selection mode (`auto` | `priority`), preferred node tag, and priorities."""
        storage = self._get_storage()
        try:
            return storage.get_vpn_selection_policy()
        finally:
            pass

    def set_vpn_selection_mode(self, mode: str) -> dict[str, Any]:
        """Switch VPN selection mode (`auto` vs `priority`), rebuild configs, and reconcile live Clash selector."""
        clean_mode = "priority" if str(mode or "auto").strip().lower() == "priority" else "auto"
        storage = self._get_storage()
        try:
            policy = storage.set_vpn_selection_policy(mode=clean_mode)
        finally:
            pass

        applied = self.trigger_apply_configs(allow_live_xray_port_change=False)
        reconcile_res: dict[str, Any] | None = None
        sb_running = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
        if sb_running:
            if clean_mode == "auto":
                self.clash_api.select_outbound_sync("vpn-select", "vpn-auto")
                self.orchestrator.vpn._active_node_tag = None
            reconcile_res = self.reconcile_vpn_health(force=True)
        return {
            "ok": True,
            "policy": policy,
            "applied": applied,
            "reconcile": reconcile_res,
        }

    def set_vpn_priority_node(self, tag: str | None) -> dict[str, Any]:
        """Pin a real VPN node as Priority #1 (and switch to priority mode), or revert to auto mode."""
        clean_tag = str(tag or "").strip()
        if not clean_tag or clean_tag == "vpn-auto":
            return self.set_vpn_selection_mode("auto")

        storage = self._get_storage()
        try:
            nodes = storage.get_all_subscription_nodes()
            match = next((n for n in nodes if str(n.get("tag") or "").strip() == clean_tag), None)
            if match is None:
                raise ValueError(f"VPN-узел не найден: {clean_tag}")
            if is_placeholder_node(match):
                raise ValueError(f"Узел «{clean_tag}» — служебная запись подписки, её нельзя выбрать приоритетной")
            policy = storage.get_vpn_selection_policy()
            priorities = dict(policy["priorities"])
            for n in nodes:
                n_tag = str(n.get("tag") or "").strip()
                if n_tag and n_tag != clean_tag and int(n.get("priority") if n.get("priority") is not None else 100) == 1:
                    priorities[n_tag] = 10
            for k, v in list(priorities.items()):
                if k != clean_tag and v == 1:
                    priorities[k] = 10
            priorities[clean_tag] = 1
            new_policy = storage.set_vpn_selection_policy(
                mode="priority",
                priority_node=clean_tag,
                priorities=priorities,
            )
        finally:
            pass

        applied = self.trigger_apply_configs(allow_live_xray_port_change=False)
        reconcile_res: dict[str, Any] | None = None
        if bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
            self.clash_api.select_outbound_sync("vpn-select", clean_tag)
            self.orchestrator.vpn._active_node_tag = clean_tag
            reconcile_res = self.reconcile_vpn_health(force=True)
        return {
            "ok": True,
            "policy": new_policy,
            "priority_node": clean_tag,
            "applied": applied,
            "reconcile": reconcile_res,
        }

    def _ensure_auto_ai_node(
        self,
        storage: Storage | None = None,
        *,
        sync_clash: bool = True,
    ) -> str | None:
        """Auto-pick best AI-compatible node in auto mode when vpn_ai_node is unset."""
        own_st = storage is None
        st = storage if storage is not None else self._get_storage()
        try:
            vpn_policy = st.get_vpn_selection_policy()
            if str(vpn_policy.get("ai_node") or "").strip():
                return str(vpn_policy["ai_node"]).strip()
            nodes = st.get_all_subscription_nodes()
            if not nodes:
                return None
            health_map = st.get_vpn_node_health_map()
        finally:
            if own_st:
                pass

        picked, _mode = select_best_ai_node(nodes, health_map)
        if not picked:
            return None
        with self._lock:
            cached = dict(self._cached_vpn_health or {})
            cached["ai_node"] = picked
            self._cached_vpn_health = cached
        if sync_clash and bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
            self._sync_singbox_vpn_selector(retries=1, sync_main=False, sync_ai=True)
        return picked

    def set_vpn_ai_node(self, tag: str | None) -> dict[str, Any]:
        """Backward-compatible shim: v0.7.10 unifies VPN and AI under `vpn-select`."""
        clean_tag = str(tag or "").strip()
        storage = self._get_storage()
        new_policy = storage.set_vpn_selection_policy(ai_node=clean_tag)
        if clean_tag:
            return self.set_vpn_priority_node(clean_tag)
        return {"ok": True, "policy": new_policy, "ai_node": "", "applied": {}, "closed_ai_connections": 0}

    def move_vpn_node_priority(self, tag: str, delta: int) -> dict[str, Any]:
        """Shift a real VPN node up (`delta < 0`) or down (`delta > 0`) in priority ranking."""
        clean_tag = str(tag or "").strip()
        if not clean_tag:
            raise ValueError("Не выбран VPN-узел")

        storage = self._get_storage()
        try:
            nodes = storage.get_all_subscription_nodes()
            real_nodes = [
                (idx, n)
                for idx, n in enumerate(nodes)
                if n.get("enabled", True) and not is_placeholder_node(n) and str(n.get("tag") or "").strip()
            ]
            real_nodes.sort(
                key=lambda item: (
                    int(item[1].get("priority") if item[1].get("priority") is not None else 100),
                    item[0],
                )
            )
            ordered_tags = [str(n.get("tag") or "").strip() for _idx, n in real_nodes]
            if clean_tag not in ordered_tags:
                raise ValueError(f"Реальный VPN-узел «{clean_tag}» не найден")
            idx = ordered_tags.index(clean_tag)
            step = -1 if delta < 0 else (1 if delta > 0 else 0)
            new_idx = max(0, min(len(ordered_tags) - 1, idx + step))
            if new_idx != idx:
                ordered_tags.pop(idx)
                ordered_tags.insert(new_idx, clean_tag)
            new_priorities = {t: (1 if i == 0 else i * 10) for i, t in enumerate(ordered_tags)}
            top_tag = ordered_tags[0]
            new_policy = storage.set_vpn_selection_policy(
                mode="priority",
                priority_node=top_tag,
                priorities=new_priorities,
            )
        finally:
            pass

        applied = self.trigger_apply_configs(allow_live_xray_port_change=False)
        reconcile_res: dict[str, Any] | None = None
        if bool((self._collect_processes_state().get("sing-box") or {}).get("running")):
            self.clash_api.select_outbound_sync("vpn-select", top_tag)
            self.orchestrator.vpn._active_node_tag = top_tag
            reconcile_res = self.reconcile_vpn_health(force=True)
        return {
            "ok": True,
            "policy": new_policy,
            "priority_node": top_tag,
            "applied": applied,
            "reconcile": reconcile_res,
        }

    def notify_active_vpn_stalls(
        self,
        stalled_count: int = 1,
        *,
        hosts: Sequence[str] | None = None,
        tunnel_down: bool = False,
        debounce_sec: float = 2.5,
    ) -> dict[str, Any]:
        """Reactive VPN health trigger (cheap 204 probe on >=3 stalls even on 1 host, with alive/switch cooldowns)."""
        now = time.monotonic()
        eff_debounce = max(2.0, min(4.0, float(debounce_sec)))
        if not tunnel_down:
            if hosts is not None:
                norm_hosts = [str(h).strip().lower() for h in hosts if str(h).strip()]
                with self._lock:
                    while self._reactive_vpn_errors and (now - self._reactive_vpn_errors[0][0]) > 30.0:
                        self._reactive_vpn_errors.popleft()
                    for h in norm_hosts:
                        self._reactive_vpn_errors.append((now, h))
                    if norm_hosts and stalled_count > len(norm_hosts):
                        for _ in range(stalled_count - len(norm_hosts)):
                            self._reactive_vpn_errors.append((now, norm_hosts[0]))
                    err_count = len(self._reactive_vpn_errors)
                if err_count < 3:
                    return {"ok": True, "skipped": "below_threshold"}
            elif stalled_count < 2:
                return {"ok": True, "skipped": "below_threshold"}

        with self._lock:
            if self._last_vpn_failover_switch_ts > 0 and (now - self._last_vpn_failover_switch_ts) < 35.0:
                return {"ok": True, "skipped": "switch_cooldown"}
            if not tunnel_down and self._last_vpn_alive_probe_ts > 0 and (now - self._last_vpn_alive_probe_ts) < 60.0:
                return {"ok": True, "skipped": "alive_cooldown"}
            if not tunnel_down and self._last_reactive_vpn_trigger_ts > 0 and (now - self._last_reactive_vpn_trigger_ts) < eff_debounce:
                return {"ok": True, "skipped": "debounced"}
            self._last_reactive_vpn_trigger_ts = now
        return self.reconcile_vpn_health(min_interval_sec=0.0 if tunnel_down else eff_debounce, force=False)

    def reconcile_vpn_health(
        self,
        min_interval_sec: float = 30.0,
        force: bool = False,
    ) -> dict[str, Any]:
        """Run throttled, non-reentrant active VPN node health check and automatic failover/failback."""
        # Manual actions (force=True) wait briefly for an in-flight background reconcile instead of dropping silently.
        acquired = (
            self._vpn_reconcile_lock.acquire(timeout=5.0)
            if force
            else self._vpn_reconcile_lock.acquire(blocking=False)
        )
        if not acquired:
            return {"ok": True, "skipped": "busy"}
        try:
            now = time.monotonic()
            with self._lock:
                if self._vpn_reconciling:
                    return {"ok": True, "skipped": "busy"}
                if not force and self._last_vpn_reconcile_ts > 0 and (now - self._last_vpn_reconcile_ts) < min_interval_sec:
                    return {"ok": True, "skipped": "throttled"}
                procs = self._collect_processes_state()
                if not bool((procs.get("sing-box") or {}).get("running")):
                    return {"ok": True, "skipped": "singbox_stopped"}
                self._vpn_reconciling = True

            xray_exe = self.bin_dir.resolve() / "xray.exe"
            xray_cfg = self.configs_dir / "xray.json"
            if (
                xray_exe.is_file()
                and self._has_xray_inbounds(xray_cfg)
                and not self._check_xray_bridge_tcp_healthy(xray_cfg)
            ):
                now_xr = time.monotonic()
                if now_xr >= self._service_retry_ts.get("xray", 0.0):
                    xr_res = self._restart_xray()
                    if xr_res.get("ok"):
                        self._service_fail_counts.pop("xray", None)
                        self._service_retry_ts.pop("xray", None)
                    else:
                        fails = self._service_fail_counts.get("xray", 0) + 1
                        self._service_fail_counts["xray"] = fails
                        self._service_retry_ts["xray"] = now_xr + min(60.0, float(15 * (2 ** min(fails - 1, 2))))

            x509_rebuild_needed = False
            x509_log_subs: set[str] = set()
            nodes: list[dict[str, Any]] = []
            try:
                storage = self._get_storage()
                try:
                    nodes = storage.get_all_subscription_nodes()
                    if not nodes:
                        return {"ok": True, "action": "no_nodes", "selected": None, "probed": []}

                    # Catch any outbound failing x509 in real sing-box traffic and quarantine immediately.
                    bad_x509_tags, new_off = scan_singbox_log_for_x509(
                        self.logs_dir / "sing-box.log",
                        self._singbox_x509_log_offset,
                    )
                    self._singbox_x509_log_offset = new_off
                    if bad_x509_tags:
                        hmap_now = storage.get_vpn_node_health_map()
                        node_by_tag_all = {
                            str(n.get("tag") or "").strip(): n
                            for n in nodes
                            if str(n.get("tag") or "").strip()
                        }
                        for bad_tag in bad_x509_tags:
                            n_obj = node_by_tag_all.get(bad_tag)
                            if n_obj is None:
                                continue
                            prev_rec = hmap_now.get(bad_tag) or {}
                            if str(prev_rec.get("cb_state") or "") != "open" or not _is_tls_cert_error(str(prev_rec.get("last_error") or "")):
                                self.orchestrator.vpn.record_node_result(
                                    storage,
                                    n_obj,
                                    ok=False,
                                    protocol_ok=False,
                                    error="tls_x509: certificate verify failed in live traffic",
                                    live_peers_exist=True,
                                )
                                x509_rebuild_needed = True
                            x509_log_subs.add(str(n_obj.get("subscription_id") or "default"))

                    res = _run_coro_sync(
                        self.orchestrator.vpn.reconcile_active_node(
                            storage,
                            nodes,
                            clash_client=self.clash_api,
                            timeout=4.5,
                            force=force,
                            failover_cooldown_sec=0.0 if force else 35.0,
                        )
                    )
                    hmap_post = storage.get_vpn_node_health_map()
                    pol_post = storage.get_vpn_selection_policy()
                finally:
                    pass
                self._evacuate_ru_tainted_selectors(nodes, hmap_post, pol_post)

                probed_list = res.get("probed") or []
                if any(_is_tls_cert_error(str(p.get("probe_result") or p.get("last_error") or "")) for p in probed_list):
                    x509_rebuild_needed = True

                with self._lock:
                    now_done = time.monotonic()
                    self._last_vpn_reconcile_ts = now_done
                    act = str(res.get("action") or "")
                    if act in ("keep_auto", "keep_sticky", "keep_priority", "keep_active_session", "keep_fallback"):
                        self._last_vpn_alive_probe_ts = now_done
                    elif act in ("failover", "failover_priority") or (
                        act == "return_to_auto" and res.get("switched_live") and int(res.get("closed_connections") or 0) > 0
                    ):
                        self._last_vpn_failover_switch_ts = now_done
                        self._reactive_vpn_errors.clear()
                        prev_n = str(res.get("previous") or "").strip()
                        new_n = str(res.get("selected") or "").strip()
                        if prev_n and new_n and prev_n != new_n:
                            self._emit_toast("warn", f"Сервер {prev_n} недоступен — переключено на {new_n}")
                    for p in probed_list:
                        tag = str(p.get("tag") or "").strip()
                        if tag:
                            cached_item = dict(self._cached_vpn_nodes.get(tag) or {})
                            cached_item.update(
                                {
                                    "alive": p.get("alive"),
                                    "ping_ms": p.get("ping_ms"),
                                    "probe_result": p.get("probe_result"),
                                    "cb_state": p.get("cb_state"),
                                    "consecutive_fails": int(p.get("consecutive_fails") or 0),
                                    "protocol_ok": p.get("protocol_ok"),
                                    "tunnel_verified": p.get("tunnel_verified"),
                                    "last_error": str(p.get("last_error") or ""),
                                    "quarantined_until": str(p.get("quarantined_until") or ""),
                                }
                            )
                            if p.get("alive") is True:
                                cached_item["cb_state"] = "closed"
                                cached_item["consecutive_fails"] = 0
                                cached_item["last_error"] = ""
                                cached_item["quarantined_until"] = ""
                            if "effective_geo" in p:
                                cached_item["effective_geo"] = str(p.get("effective_geo") or "")
                            if "geo_ru_tainted" in p:
                                cached_item["geo_ru_tainted"] = bool(p["geo_ru_tainted"])
                            if "clean_egress" in p:
                                cached_item["clean_egress"] = p["clean_egress"]
                            if p.get("clean_egress_reason"):
                                cached_item["clean_egress_reason"] = str(p.get("clean_egress_reason") or "")
                            if isinstance(p.get("target_caps"), dict):
                                merged_tc = dict(cached_item.get("target_caps") or {})
                                merged_tc.update(p["target_caps"])
                                cached_item["target_caps"] = merged_tc
                            self._cached_vpn_nodes[tag] = cached_item
                    if res.get("selected"):
                        self._cached_vpn_health["best_node"] = res["selected"]
                        sel_p = next((p for p in probed_list if p.get("tag") == res["selected"]), None)
                        if sel_p is not None:
                            self._cached_vpn_health["best_ping_ms"] = sel_p.get("ping_ms")
                    if act == "all_unavailable":
                        self._cached_vpn_health["alive_count"] = 0
                    self._cached_vpn_health["pending_node"] = res.get("pending_node")
                now_degraded = self._is_all_vpn_dead(nodes, hmap_post)
                with self._lock:
                    prev_degraded = self._vpn_degraded_no_alive
                    self._vpn_degraded_no_alive = now_degraded
                degraded_changed = now_degraded != prev_degraded
                if degraded_changed:
                    if now_degraded:
                        logger.warning(
                            "All enabled VPN nodes are dead/quarantined (0 alive); degrading vpn_first."
                        )
                    else:
                        logger.info("At least one VPN node recovered; restoring full vpn_first.")
                    if self._desired_running and not self._stopping:
                        self.reload_singbox_if_changed(
                            min_interval_sec=3.0,
                            defer_if_active=False,
                            reason="vpn_zero_alive_fallback" if now_degraded else "vpn_recovered_from_zero_alive",
                        )
                    else:
                        self.trigger_apply_configs()
                if x509_rebuild_needed and not degraded_changed and self._desired_running and not self._stopping:
                    self.reload_singbox_if_changed(min_interval_sec=5.0, defer_if_active=True, reason="vpn_x509")
                if x509_log_subs:
                    self.schedule_event_subscription_refresh(x509_log_subs, reason="x509")
                self._maybe_trigger_sub_refresh_from_probes(nodes, probed_list)
                return res
            finally:
                with self._lock:
                    self._vpn_reconciling = False
        finally:
            self._vpn_reconcile_lock.release()

    def rotate_vpn_node(self, target_tag: str | None = None, selector_tag: str = "vpn-select") -> dict[str, Any]:
        """Switch active VPN server via Clash API without TUN restart and persist selection."""
        proc_state = self._collect_processes_state()
        sb_running = bool((proc_state.get("sing-box") or {}).get("running"))
        clash_client = self.clash_api if sb_running else None
        storage = self._get_storage()
        try:
            nodes = storage.get_all_subscription_nodes()
            res = self.orchestrator.vpn.rotate_vpn_node(
                storage,
                nodes,
                clash_client=clash_client,
                target_tag=target_tag,
                selector_tag=selector_tag,
            )
        finally:
            pass
        with self._lock:
            if res.get("ok") and res.get("selected"):
                self._cached_vpn_health["best_node"] = res["selected"]
        return res

    def force_apply_pending_changes(self, iface: int | None = None) -> dict[str, Any]:
        """Rebuild configs and immediately hot-reload running services + pending VPN switches, ignoring deferral."""
        with self._lock:
            applied_items: list[str] = []
            if self._pending_winws2_reload:
                w_r = list(self._pending_reasons.get("winws2") or ())
                applied_items.append(
                    "DPI (winws2): " + ", ".join(w_r[:3]) + ("…" if len(w_r) > 3 else "")
                    if w_r
                    else "Правила DPI (winws2)"
                )
            if self._pending_singbox_reload:
                s_r = list(self._pending_reasons.get("singbox") or ())
                applied_items.append(
                    "Маршруты/DNS (sing-box): " + ", ".join(s_r[:3]) + ("…" if len(s_r) > 3 else "")
                    if s_r
                    else "Маршруты и DNS (sing-box)"
                )
            pending_vpn = getattr(self.orchestrator.vpn, "_pending_optimal_node", None)
            if pending_vpn:
                applied_items.append(f"VPN → {pending_vpn}")
        applied = self.trigger_apply_configs(iface=iface)
        procs = self._collect_processes_state()
        is_adm = _is_admin()
        reloaded: list[str] = []
        vpn_switched: str | None = None
        winws_running = _is_winws_running(procs)
        sb_running = bool((procs.get("sing-box") or {}).get("running"))
        winws_ok = True
        sb_ok = True
        errors: list[str] = []

        if winws_running:
            if is_adm:
                w_res = self.reload_winws2_if_changed(iface=iface, min_interval_sec=0.0, defer_if_active=False)
                if isinstance(w_res, dict) and w_res.get("ok") is False:
                    winws_ok = False
                    errors.append(f"winws2: {w_res.get('error') or 'reload failed'}")
                elif isinstance(w_res, dict) and w_res.get("reloaded"):
                    for svc_name in (w_res.get("services") or ["winws2"]):
                        if svc_name not in reloaded:
                            reloaded.append(svc_name)
            else:
                winws_ok = False
        elif not is_adm and self._pending_winws2_reload:
            winws_ok = False

        if sb_running:
            if is_adm:
                sb_res = self.reload_singbox_if_changed(iface=iface, min_interval_sec=0.0, defer_if_active=False)
                if isinstance(sb_res, dict) and sb_res.get("ok") is False:
                    sb_ok = False
                    errors.append(f"sing-box: {sb_res.get('error') or 'reload failed'}")
                elif isinstance(sb_res, dict) and sb_res.get("reloaded"):
                    reloaded.append("sing-box")
                if getattr(self.orchestrator.vpn, "_pending_optimal_node", None):
                    vpn_res = self.reconcile_vpn_health(min_interval_sec=0.0, force=True)
                    if isinstance(vpn_res, dict) and vpn_res.get("selected"):
                        vpn_switched = str(vpn_res["selected"])
            else:
                sb_ok = False
        elif not is_adm and self._pending_singbox_reload:
            sb_ok = False

        with self._lock:
            if is_adm and winws_ok:
                self._pending_winws2_reload = False
                self._pending_reasons["winws2"].clear()
            if is_adm and sb_ok:
                self._pending_singbox_reload = False
                self._pending_reasons["singbox"].clear()
            requires_admin = (not is_adm) and (self._pending_winws2_reload or self._pending_singbox_reload)

        out: dict[str, Any] = {
            "ok": bool(winws_ok and sb_ok),
            "reloaded": reloaded,
            "vpn_switched": vpn_switched,
            "applied_items": applied_items,
            "applied": applied,
        }
        if requires_admin:
            out["requires_admin"] = True
        if errors:
            out["error"] = "; ".join(errors)
        return out

    def set_byedpi_fallback(self, enabled: bool) -> dict[str, Any]:
        """Deprecated no-op: ByeDPI (ciadpi.exe) has been removed in favor of winws2."""
        storage = self._get_storage()
        try:
            storage.set_setting("byedpi_fallback", "0")
        finally:
            pass
        return {"byedpi_fallback": False, "deprecated": True}

    def set_winws2_debug_log(self, enabled: bool) -> dict[str, Any]:
        """Enable or disable verbose `--debug=1` logging in winws2 and hot-reload if active."""
        storage = self._get_storage()
        try:
            storage.set_setting("winws2_debug_log", "1" if enabled else "0")
        finally:
            pass
        self._reload_running_services(winws2=True)
        return {"winws2_debug_log": bool(enabled)}

    def run_blockcheck2_sync(self, domain: str) -> dict[str, Any]:
        """Run blockcheck2 deep discovery for a domain and merge found strategies into DB."""
        clean = domain.strip().lower()
        if not clean:
            raise ValueError("Введите домен для глубокого поиска blockcheck2")
        discovered = _run_coro_sync(run_blockcheck2_for_domain(clean, bin_dir=self.bin_dir))
        if discovered:
            storage = self._get_storage()
            try:
                storage.upsert_strategies(discovered, source="custom")
            finally:
                pass
        return {
            "domain": clean,
            "discovered_count": len(discovered),
            "strategies": [s.model_dump(mode="json") for s in discovered],
        }

    def get_auto_start_protection(self) -> bool:
        """Return True when protection autopilot should start automatically right after GUI launch."""
        storage = self._get_storage()
        try:
            return storage.get_setting("auto_start_protection", "0") == "1"
        finally:
            pass

    def set_auto_start_protection(self, enabled: bool) -> dict[str, Any]:
        """Persist auto-start protection preference and refresh Task Scheduler entry if autostart is active."""
        storage = self._get_storage()
        try:
            storage.set_setting("auto_start_protection", "1" if enabled else "0")
        finally:
            pass

        cur_status = tray_get_autostart_status()
        autostart_updated = False
        task_res: dict[str, Any] | None = None
        if cur_status.get("enabled"):
            task_res = self.set_autostart(True, auto_start_protection=bool(enabled))
            autostart_updated = bool(task_res.get("ok"))
        return {
            "ok": True if task_res is None else bool(task_res.get("ok")),
            "auto_start_protection": bool(enabled),
            "autostart_updated": autostart_updated,
            "error": (task_res or {}).get("error", ""),
        }

    def get_autostart_status(self) -> dict[str, Any]:
        return {
            **tray_get_autostart_status(),
            "auto_start_protection": self.get_auto_start_protection(),
        }

    def set_autostart(self, enabled: bool, *, auto_start_protection: bool | None = None) -> dict[str, Any]:
        storage = self._get_storage()
        try:
            if auto_start_protection is not None:
                storage.set_setting("auto_start_protection", "1" if auto_start_protection else "0")
            elif enabled and storage.get_setting("auto_start_protection", "") == "":
                storage.set_setting("auto_start_protection", "1")
            prot = storage.get_setting("auto_start_protection", "0") == "1"
        finally:
            pass

        res = tray_set_autostart_enabled(
            enabled=enabled,
            working_dir=self.db_path.resolve().parent,
            db_path=self.db_path,
            configs_dir=self.configs_dir,
            lists_dir=self.lists_dir,
            logs_dir=self.logs_dir,
            bin_dir=self.bin_dir,
            auto_start_protection=prot,
        )
        res["auto_start_protection"] = prot
        return res

    def has_core_binaries(self, stack_mode: str | None = None) -> bool:
        """Return True when required core executables (`winws2.exe` and `sing-box.exe`) exist."""
        bin_path = self.bin_dir.resolve()
        return (bin_path / "winws2.exe").is_file() and (bin_path / "sing-box.exe").is_file()

    def ensure_deps(self, *, force: bool = False) -> dict[str, Any]:
        """Verify external binaries/lists/presets + Python packages and download missing or broken components."""
        with self._deps_lock:
            py_installed: list[str] = []
            py_error: str | None = None
            if force or find_missing_python_deps():
                py_ok, py_installed, py_err = ensure_python_deps(timeout=120.0)
                if not py_ok and py_err:
                    py_error = py_err

            if not force:
                pre = dict(verify_binaries(self.bin_dir, self.lists_dir))
                if pre.get("ok"):
                    pre["downloaded"] = bool(py_installed)
                    if py_installed:
                        pre["python_deps_installed"] = py_installed
                    if py_error is not None:
                        pre["fetch_error"] = py_error
                    return pre

            fetch_error: str | None = py_error
            try:
                _run_coro_sync(fetch_all_bins(self.bin_dir, self.lists_dir, force=force))
            except Exception as exc:  # noqa: BLE001
                fetch_error = str(exc)

            post = dict(verify_binaries(self.bin_dir, self.lists_dir))
            if fetch_error is None and not post.get("ok") and not force:
                try:
                    _run_coro_sync(fetch_all_bins(self.bin_dir, self.lists_dir, force=True))
                except Exception as exc:  # noqa: BLE001
                    fetch_error = str(exc)
                post = dict(verify_binaries(self.bin_dir, self.lists_dir))

            post["downloaded"] = (fetch_error is None) or bool(py_installed)
            if py_installed:
                post["python_deps_installed"] = py_installed
            if fetch_error is not None:
                post["fetch_error"] = fetch_error
            return post

    def get_install_mode(self) -> str:
        """Return `git` if running from a git clone or `portable` otherwise."""
        return detect_install_mode()

    def has_outdated_pinned_bins(self) -> bool:
        """Return True when bin/manifest.json records binary versions differing from pinned release tags."""
        return bool(get_outdated_pinned_artifacts(self.bin_dir))

    def check_updates(self, *, force: bool = False) -> dict[str, Any]:
        """Check GitHub Releases for a newer netdoctor version using SQLite cache when not forced."""
        storage = self._get_storage()
        try:
            return _run_coro_sync(check_for_updates(storage=storage, force=force))
        finally:
            pass

    def apply_update(
        self,
        *,
        download_url: str | None = None,
        expected_sha256: str | None = None,
        target_version: str | None = None,
    ) -> dict[str, Any]:
        """Stop running bypass services, apply the app update, and sync pinned binaries."""
        storage = self._get_storage()
        try:
            return _run_coro_sync(
                apply_app_update(
                    bin_dir=self.bin_dir,
                    lists_dir=self.lists_dir,
                    logs_dir=self.logs_dir,
                    storage=storage,
                    download_url=download_url,
                    expected_sha256=expected_sha256,
                    target_version=target_version,
                    pre_stop_fn=self.stop_services,
                )
            )
        finally:
            pass

    def restart_gui_process(self) -> dict[str, Any]:
        """Spawn a detached replacement GUI process to complete an in-app update."""
        ws_root = resolve_workspace_root(self.db_path)
        working_dir = ws_root if (ws_root / "src" / "netdoctor").is_dir() else resolve_repo_root()
        return launch_gui_detached(
            db_path=self.db_path,
            configs_dir=self.configs_dir,
            lists_dir=self.lists_dir,
            logs_dir=self.logs_dir,
            working_dir=working_dir,
            bin_dir=self.bin_dir,
            replace_pid=os.getpid(),
        )

    def add_vpn_subscription(
        self,
        url_or_uri: str,
        sub_id: str | None = None,
        *,
        name: str = "",
    ) -> int:
        """Fetch/parse a VPN subscription URL or URI, persist it alongside existing ones, and regenerate configs."""
        clean_input = url_or_uri.strip()
        if not clean_input:
            return 0
        storage = self._get_storage()
        try:
            existing_subs = storage.get_subscriptions()
            had_nodes_before = len(storage.get_all_subscription_nodes())
        finally:
            pass

        eff_sub_id = str(sub_id).strip() if sub_id else derive_subscription_id(clean_input, existing_subs)
        eff_name = derive_subscription_name(clean_input, name)
        proxy_url = self._active_proxy_url_for_sub_fetch()
        nodes = _run_coro_sync(
            fetch_subscription(clean_input, subscription_id=eff_sub_id, proxy_url=proxy_url)
        )
        if not nodes:
            return 0

        storage = self._get_storage()
        try:
            storage.save_subscription(
                sub_id=eff_sub_id,
                url_or_uri=clean_input,
                nodes=[n.model_dump(mode="json") for n in nodes],
                name=eff_name,
            )
        finally:
            pass

        with self._lock:
            self._cached_vpn_health.clear()
            self._cached_vpn_nodes.clear()
        if had_nodes_before == 0:
            self.orchestrator.vpn._active_node_tag = None
            sb_running = bool((self._collect_processes_state().get("sing-box") or {}).get("running"))
            if not sb_running:
                try:
                    (self.bin_dir.resolve() / "singbox-cache.db").unlink(missing_ok=True)
                except OSError:
                    pass

        if (
            any(needs_xray_bridge(n.model_dump(mode="json")) for n in nodes)
            and not (self.bin_dir.resolve() / "xray.exe").is_file()
            and _is_admin()
        ):
            try:
                self.ensure_xray_binary()
            except Exception:  # noqa: BLE001
                pass

        clear_vpn_dns_cache()
        self.trigger_apply_configs()
        self._reload_running_services(winws2=True, singbox=True)
        self._ensure_auto_ai_node(sync_clash=True)
        return len(nodes)

    def delete_vpn_subscription(self, sub_id: str) -> bool:
        """Delete one stored VPN subscription without affecting other subscriptions."""
        clean_id = str(sub_id or "").strip()
        if not clean_id:
            return False
        storage = self._get_storage()
        try:
            deleted = storage.delete_subscription(clean_id)
            remaining = len(storage.get_all_subscription_nodes()) if deleted else 1
        finally:
            pass
        if deleted:
            with self._lock:
                self._cached_vpn_health.clear()
                self._cached_vpn_nodes.clear()
            if remaining == 0:
                self.orchestrator.vpn._active_node_tag = None
            clear_vpn_dns_cache()
            self.trigger_apply_configs()
            self._reload_running_services(winws2=True, singbox=True)
        return deleted

    def get_vpn_sub_auto_update_settings(self) -> dict[str, Any]:
        """Return VPN subscription auto-update settings."""
        storage = self._get_storage()
        try:
            return storage.get_vpn_sub_auto_update_settings()
        finally:
            pass

    def set_vpn_sub_auto_update_settings(self, enabled: bool, interval_hours: float) -> dict[str, Any]:
        """Persist VPN subscription auto-update settings."""
        storage = self._get_storage()
        try:
            return storage.set_vpn_sub_auto_update_settings(enabled, interval_hours)
        finally:
            pass

    def refresh_vpn_subscriptions(self, sub_id: str | None = None) -> dict[str, int]:
        """Refresh selected or all stored VPN subscriptions and regenerate configs ONLY if params changed."""
        proxy_url = self._active_proxy_url_for_sub_fetch()
        sub_ids = {str(sub_id).strip()} if sub_id and str(sub_id).strip() else None
        storage = self._get_storage()
        try:
            res = _run_coro_sync(
                refresh_all_subscriptions(storage, proxy_url=proxy_url, sub_ids=sub_ids, return_details=True)
            )
        finally:
            pass
        results = dict(res.get("counts") or {})
        if res.get("changed"):
            clear_vpn_dns_cache()
            self.trigger_apply_configs()
            self._reload_running_services(winws2=True, singbox=True)
        self._ensure_auto_ai_node(sync_clash=bool(res.get("changed")))
        return results

    def read_config_preview(self) -> dict[str, str]:
        """Read generated config files and hostlists safely (truncating files > 128 KB)."""
        previews: dict[str, str] = {}
        for rel_name in ("winws2_tcp_preset.txt", "winws2_udp_preset.txt", "winws2_preset.txt", "sing-box.json"):
            fpath = self.configs_dir / rel_name
            if fpath.is_file():
                previews[f"configs/{rel_name}"] = _read_truncated_text(fpath)

        if self.lists_dir.is_dir():
            for lpath in sorted(self.lists_dir.glob("*.txt")):
                if lpath.is_file():
                    previews[f"lists/{lpath.name}"] = _read_truncated_text(lpath)
        return previews

    def read_logs_tail(self, max_lines: int = 80) -> dict[str, str]:
        """Return the last `max_lines` of winws2.log, sing-box.log, and tg-ws-proxy.log."""
        return {
            fname: _read_tail_lines(self.logs_dir / fname, max_lines=max_lines)
            for fname in LOG_FILENAMES
        }
