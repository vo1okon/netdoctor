"""Rotating engine logging, sanitized bug-report ZIP bundle, and Windows CF_HDROP clipboard copy."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import platform
import re
import sqlite3
import struct
import sys
import time
import zipfile
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Iterable

from netdoctor import __version__

_LOG_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"
_LOG_MAX_BYTES = 2 * 1024 * 1024
_LOG_BACKUP_COUNT = 2
_TAIL_MAX_BYTES = 200 * 1024

_SECRET_KEYS = (
    "uuid",
    "password",
    "private_key",
    "public_key",
    "short_id",
    "secret",
    "token",
    "pbk",
    "sid",
    "sub_url",
    "url_or_uri",
)

_SENSITIVE_KEY_RE = re.compile(
    r'("(?:%s)"\s*:\s*)"(?:\\.|[^"\\])*"' % "|".join(_SECRET_KEYS),
    re.IGNORECASE,
)
_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(uuid|password|private_key|public_key|short_id|secret|token|pbk|sid|sub_url|url_or_uri)\s*([=:])\s*([^\s&,;\"'\]}]+)"
)
_URI_RE = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|happ)://[^\s\"'<>\]]+"
)
_WIN_USERS_RE = re.compile(r"(?i)([A-Za-z]:[\\/]+Users[\\/]+)([^\\/\"'\s<>]+)")


def setup_netdoctor_logging(logs_dir: str | Path | None = None, *, level: int = logging.INFO) -> logging.Logger:
    """Attach an idempotent RotatingFileHandler (logs/netdoctor.log) to the root `netdoctor` logger."""
    root_log = logging.getLogger("netdoctor")
    root_log.setLevel(level)
    if logs_dir is None:
        from netdoctor.paths import resolve_app_paths

        target_dir = resolve_app_paths().logs_dir
    else:
        target_dir = Path(logs_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    log_path = (target_dir / "netdoctor.log").resolve()

    for h in root_log.handlers:
        if isinstance(h, RotatingFileHandler):
            try:
                if Path(h.baseFilename).resolve() == log_path:
                    return root_log
            except OSError:
                continue

    handler = RotatingFileHandler(
        log_path,
        maxBytes=_LOG_MAX_BYTES,
        backupCount=_LOG_BACKUP_COUNT,
        encoding="utf-8",
        delay=False,
    )
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    root_log.addHandler(handler)
    return root_log


def _collect_local_usernames(extra_usernames: Iterable[str] = ()) -> list[str]:
    names: set[str] = set()
    for cand in (*extra_usernames, os.environ.get("USERNAME", ""), os.environ.get("USER", ""), Path.home().name):
        s = str(cand or "").strip()
        if s and len(s) >= 2 and s.lower() not in ("user", "root", "public", "default", "all users"):
            names.add(s)
    try:
        login = os.getlogin()
        if login and len(login) >= 2 and login.lower() not in ("user", "root"):
            names.add(login)
    except OSError:
        pass
    return sorted(names, key=len, reverse=True)


def scrub_secrets(text: str, *, extra_usernames: Iterable[str] = ()) -> str:
    """Mask credentials, proxy/subscription URIs, and Windows user directory names."""
    if not text:
        return text
    out = _URI_RE.sub("***REDACTED***", text)
    out = _SENSITIVE_KEY_RE.sub(r'\1"***REDACTED***"', out)
    out = _SENSITIVE_KV_RE.sub(r"\1\2***REDACTED***", out)
    # Match plain Windows user paths (handles single and JSON-escaped backslashes).
    out = _WIN_USERS_RE.sub(r"\1<USER>", out)
    for name in _collect_local_usernames(extra_usernames):
        escaped_name = json.dumps(name, ensure_ascii=True)[1:-1]
        for variant in {name, escaped_name}:
            if not variant:
                continue
            out = re.sub(
                r"(?i)(Users[\\/]+)" + re.escape(variant) + r"(?=[\\/\"'\s<>]|$)",
                r"\1<USER>",
                out,
            )
    return out


def _read_tail_text(path: Path, max_bytes: int = _TAIL_MAX_BYTES) -> str:
    if not path.is_file():
        return ""
    size = path.stat().st_size
    with path.open("rb") as fh:
        if size > max_bytes:
            fh.seek(size - max_bytes)
            data = fh.read()
            # Drop first partial line if we seeked into the middle.
            nl = data.find(b"\n")
            if nl != -1:
                data = data[nl + 1 :]
        else:
            data = fh.read()
    return data.decode("utf-8", errors="replace")


def _tail_warn_error_lines(text: str, limit: int = 50) -> list[str]:
    if not text:
        return []
    hits = [
        line.strip()
        for line in text.splitlines()
        if any(lvl in line for lvl in ("WARNING", "WARN", "ERROR", "FATAL", "CRITICAL", "Traceback"))
    ]
    return hits[-limit:]


def _is_sensitive_setting_key(key: str) -> bool:
    low = key.lower()
    return any(tok in low for tok in ("secret", "token", "pass", "url", "uri", "key"))


def _read_db_snapshot(db_path: Path) -> tuple[dict[str, Any], dict[str, int]]:
    empty_stats = {"total": 0, "alive": 0, "transient_timeout": 0, "ru_exit": 0}
    if not db_path.is_file():
        return {"error": "database not found"}, empty_stats

    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

        settings: dict[str, str] = {}
        if "settings" in tables:
            for r in conn.execute("SELECT key, value FROM settings").fetchall():
                k = str(r["key"])
                v = str(r["value"])
                settings[k] = "***REDACTED***" if _is_sensitive_setting_key(k) else v

        decisions: list[dict[str, Any]] = []
        if "decisions" in tables:
            for r in conn.execute("SELECT * FROM decisions ORDER BY updated_at DESC").fetchall():
                decisions.append(dict(r))

        domain_tests: list[dict[str, Any]] = []
        if "domain_tests" in tables:
            for r in conn.execute("SELECT * FROM domain_tests ORDER BY id DESC LIMIT 80").fetchall():
                domain_tests.append(dict(r))

        node_health: list[dict[str, Any]] = []
        stats = dict(empty_stats)
        if "vpn_node_health" in tables:
            cols = [
                "node_tag",
                "cb_state",
                "consecutive_fails",
                "ewma_rtt_ms",
                "protocol_ok",
                "egress_country",
                "effective_geo",
                "geo_ru_tainted",
                "last_error",
                "last_checked_at",
            ]
            existing_cols = {c[1] for c in conn.execute("PRAGMA table_info(vpn_node_health)").fetchall()}
            use_cols = [c for c in cols if c in existing_cols]
            if use_cols:
                sql = f"SELECT {', '.join(use_cols)} FROM vpn_node_health ORDER BY node_tag"
                for r in conn.execute(sql).fetchall():
                    d = dict(r)
                    node_health.append(d)
                    stats["total"] += 1
                    err = str(d.get("last_error") or "")
                    if err == "transient_timeout":
                        stats["transient_timeout"] += 1
                    if str(d.get("cb_state") or "") == "closed" and not err:
                        stats["alive"] += 1
                    geo = str(d.get("effective_geo") or d.get("egress_country") or "").upper()
                    if geo == "RU" or d.get("geo_ru_tainted"):
                        stats["ru_exit"] += 1

        return (
            {
                "settings": settings,
                "decisions": decisions,
                "domain_tests": domain_tests,
                "vpn_node_health": node_health,
            },
            stats,
        )
    finally:
        conn.close()


def _is_admin_safe() -> bool:
    try:
        from netdoctor.supervisor import _is_admin

        return bool(_is_admin())
    except Exception:  # noqa: BLE001
        return False


def _extract_active_node_info(
    sb_cfg: dict[str, Any] | None,
    node_health_list: list[dict[str, Any]],
    selector_tag: str,
) -> dict[str, Any] | None:
    if not isinstance(sb_cfg, dict):
        return None
    outbounds = sb_cfg.get("outbounds") or []
    sel = next((o for o in outbounds if isinstance(o, dict) and o.get("tag") == selector_tag), None)
    if not sel:
        return None
    tag = str(sel.get("default") or "")
    ob = next((o for o in outbounds if isinstance(o, dict) and o.get("tag") == tag), None)
    transport = ""
    if isinstance(ob, dict):
        ob_type = str(ob.get("type") or "")
        if ob_type == "socks" and str(ob.get("server") or "") in ("127.0.0.1", "localhost"):
            transport = "xray-socks"
        else:
            tr = ob.get("transport")
            transport = str((tr or {}).get("type") or ob_type) if isinstance(tr, dict) else ob_type
    hmap = {str(r.get("node_tag") or ""): r for r in node_health_list}
    rec = hmap.get(tag) or {}
    return {
        "tag": tag or "—",
        "transport": transport or "—",
        "geo": str(rec.get("effective_geo") or rec.get("egress_country") or "—"),
        "clean_egress": (False if rec.get("geo_ru_tainted") else ("unknown" if not rec else "ok")),
        "ping_ms": rec.get("ewma_rtt_ms"),
    }


def _build_summary_md(
    *,
    user_comment: str,
    routing_mode: str,
    sup_state: dict[str, Any] | None,
    sb_cfg: dict[str, Any] | None,
    db_snapshot: dict[str, Any],
    db_stats: dict[str, int],
    netdoctor_log_text: str,
    singbox_log_text: str,
    engine_state: dict[str, Any] | None = None,
) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Netdoctor Diagnostic Report",
        f"- **Generated:** {now_str}",
        f"- **Version:** {__version__}",
        f"- **OS:** {platform.platform()}",
        f"- **Admin:** {'yes' if _is_admin_safe() else 'no'}",
        f"- **Routing mode:** {routing_mode}",
        f"- **User comment:** {(user_comment or '—').strip()}",
        "",
        "## Processes",
    ]
    procs = (sup_state or {}).get("processes") or {}
    if isinstance(engine_state, dict) and isinstance(engine_state.get("processes"), dict):
        procs = {**procs, **engine_state["processes"]}
    for name in ("sing-box", "xray", "winws2-tcp", "winws2-udp", "winws2", "tg-ws-proxy"):
        info = procs.get(name)
        if isinstance(info, dict):
            lines.append(f"- `{name}`: running={info.get('running')} pid={info.get('pid')}")
    if not procs:
        lines.append("- (no supervisor_state data)")

    health_list = db_snapshot.get("vpn_node_health") or []
    lines.append("")
    lines.append("## Active Route")
    main_info = _extract_active_node_info(sb_cfg, health_list, "vpn-select")
    if isinstance(engine_state, dict) and engine_state.get("active_node"):
        an = engine_state["active_node"]
        if isinstance(an, dict):
            main_info = {**(main_info or {}), **an}
    if main_info:
        lines.append(
            f"- `vpn-select`: tag=`{main_info.get('tag')}` transport=`{main_info.get('transport')}` "
            f"geo=`{main_info.get('geo')}` clean_egress=`{main_info.get('clean_egress')}` ping=`{main_info.get('ping_ms')}`"
        )
    else:
        lines.append("- `vpn-select`: —")

    ai_info = _extract_active_node_info(sb_cfg, health_list, "vpn-ai")
    if ai_info:
        lines.append(
            f"- `vpn-ai`: tag=`{ai_info.get('tag')}` transport=`{ai_info.get('transport')}` "
            f"geo=`{ai_info.get('geo')}` clean_egress=`{ai_info.get('clean_egress')}` ping=`{ai_info.get('ping_ms')}`"
        )

    lines.extend(
        [
            "",
            "## VPN Node Health (DB)",
            f"- Total: {db_stats['total']} | Alive: {db_stats['alive']} | "
            f"transient_timeout: {db_stats['transient_timeout']} | RU-exit/tainted: {db_stats['ru_exit']}",
            "",
            "## Recent WARNING/ERROR (netdoctor.log)",
        ]
    )
    nd_errs = _tail_warn_error_lines(netdoctor_log_text, limit=50)
    lines.extend(f"- {l[:220]}" for l in nd_errs) if nd_errs else lines.append("- (none)")

    lines.extend(["", "## Recent WARNING/ERROR (sing-box.log)"])
    sb_errs = _tail_warn_error_lines(singbox_log_text, limit=50)
    lines.extend(f"- {l[:220]}" for l in sb_errs) if sb_errs else lines.append("- (none)")

    return "\n".join(lines) + "\n"


def build_diagnostics_bundle(
    base_dir: str | Path,
    *,
    user_comment: str = "",
    db_path: str | Path | None = None,
    configs_dir: str | Path | None = None,
    logs_dir: str | Path | None = None,
    reports_dir: str | Path | None = None,
    engine_state: dict[str, Any] | None = None,
) -> Path:
    """Create a sanitized diagnostics ZIP under `reports/netdoctor_report_YYYYMMDD_HHMMSS.zip`."""
    root = Path(base_dir).resolve()
    cfg_dir = Path(configs_dir).resolve() if configs_dir else (root / "configs")
    log_dir = Path(logs_dir).resolve() if logs_dir else (root / "logs")
    rep_dir = Path(reports_dir).resolve() if reports_dir else (root / "reports")
    db_file = Path(db_path).resolve() if db_path else (root / "netdoctor.db")
    rep_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_path = rep_dir / f"netdoctor_report_{ts}.zip"

    sb_cfg: dict[str, Any] | None = None
    sb_path = cfg_dir / "sing-box.json"
    if sb_path.is_file():
        try:
            sb_cfg = json.loads(sb_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            sb_cfg = None

    sup_state: dict[str, Any] | None = None
    sup_path = log_dir / "supervisor_state.json"
    if sup_path.is_file():
        try:
            sup_state = json.loads(sup_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            sup_state = None

    routing_mode = "unknown"
    if isinstance(engine_state, dict) and engine_state.get("routing_mode"):
        routing_mode = str(engine_state["routing_mode"])
    elif isinstance(sb_cfg, dict):
        rules = (sb_cfg.get("route") or {}).get("rules") or []
        has_catchall = any(
            isinstance(r, dict) and r.get("outbound") == "vpn-select" and isinstance(r.get("protocol"), list)
            for r in rules
        )
        routing_mode = "vpn_first" if has_catchall else "no_vpn"

    db_snapshot, db_stats = _read_db_snapshot(db_file)
    nd_log_text = _read_tail_text(log_dir / "netdoctor.log")
    sb_log_text = _read_tail_text(log_dir / "sing-box.log")

    summary_md = _build_summary_md(
        user_comment=user_comment,
        routing_mode=routing_mode,
        sup_state=sup_state,
        sb_cfg=sb_cfg,
        db_snapshot=db_snapshot,
        db_stats=db_stats,
        netdoctor_log_text=nd_log_text,
        singbox_log_text=sb_log_text,
        engine_state=engine_state,
    )

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("SUMMARY.md", scrub_secrets(summary_md))
        zf.writestr("db_snapshot.json", scrub_secrets(json.dumps(db_snapshot, ensure_ascii=False, indent=2)))

        for rel in ("sing-box.json", "xray.json", "dpi_routes.tsv", "winws2_tcp_preset.txt"):
            fp = cfg_dir / rel
            if fp.is_file():
                zf.writestr(f"configs/{rel}", scrub_secrets(fp.read_text(encoding="utf-8", errors="replace")))

        rules_dir = cfg_dir / "rules"
        if rules_dir.is_dir():
            for rp in sorted(rules_dir.glob("*.json")):
                if rp.is_file():
                    zf.writestr(
                        f"configs/rules/{rp.name}",
                        scrub_secrets(rp.read_text(encoding="utf-8", errors="replace")),
                    )

        for log_name in (
            "netdoctor.log",
            "sing-box.log",
            "xray.log",
            "winws2-tcp.log",
            "winws2-udp.log",
            "supervisor_state.json",
        ):
            lp = log_dir / log_name
            if lp.is_file():
                zf.writestr(f"logs/{log_name}", scrub_secrets(_read_tail_text(lp)))

    return zip_path


def copy_file_to_clipboard_windows(file_path: str | Path, *, retries: int = 3) -> tuple[bool, str]:
    """Copy a file path into the Windows clipboard as CF_HDROP so Ctrl+V pastes the .zip file."""
    if sys.platform != "win32":
        return False, "CF_HDROP is only supported on Windows"

    resolved = str(Path(file_path).resolve())
    file_bytes = resolved.encode("utf-16le") + b"\x00\x00\x00\x00"
    # DROPFILES struct (20 bytes): pFiles, pt.x, pt.y, fNC, fWide
    header = struct.pack("<IIIIi", 20, 0, 0, 0, 1)
    payload = header + file_bytes

    CF_HDROP = 15
    GMEM_MOVEABLE = 0x0002
    GMEM_ZEROINIT = 0x0040

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int

    opened = False
    for attempt in range(max(1, retries)):
        if user32.OpenClipboard(None):
            opened = True
            break
        if attempt + 1 < retries:
            time.sleep(0.05)
    if not opened:
        return False, "Буфер обмена занят другим приложением"

    hmem = None
    try:
        user32.EmptyClipboard()
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len(payload))
        if not hmem:
            return False, "GlobalAlloc failed"
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            hmem = None
            return False, "GlobalLock failed"
        try:
            ctypes.memmove(ptr, payload, len(payload))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_HDROP, hmem):
            kernel32.GlobalFree(hmem)
            hmem = None
            return False, "SetClipboardData failed"
        # Clipboard owns hmem after SetClipboardData succeeds.
        hmem = None
        return True, ""
    except Exception as exc:  # noqa: BLE001
        if hmem:
            kernel32.GlobalFree(hmem)
        return False, str(exc)
    finally:
        user32.CloseClipboard()
