"""Rotating engine logging, sanitized bug-report ZIP bundle, and Windows CF_HDROP clipboard copy."""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import platform
import re
import sqlite3
import struct
import subprocess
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
    "publicKey",
    "shortId",
    "shortIds",
    "privateKey",
    "secretKey",
    "preSharedKey",
    "presharedkey",
    "secret",
    "clash_api_secret",
    "tg_ws_secret",
    "x-netdoctor-token",
    "x_netdoctor_token",
    "api_token",
    "nd-token",
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "pbk",
    "sid",
    "sub_url",
    "url_or_uri",
    "pre_shared_key",
    "peer_public_key",
    "auth_str",
    "auth",
    "obfs",
    "auth_key",
    "control_url",
    "username",
    "user",
    "private_key_passphrase",
    "plugin_opts",
    "x-api-key",
    "x_api_key",
)
_SECRET_KEYS_LOWER = frozenset(k.lower() for k in _SECRET_KEYS)

_SENSITIVE_KEY_RE = re.compile(
    r'("(?:%s)"\s*:\s*)"(?:\\.|[^"\\])*"' % "|".join(re.escape(k) for k in _SECRET_KEYS),
    re.IGNORECASE,
)
_ENCRYPTION_KEY_RE = re.compile(
    r'("encryption"\s*:\s*)"(?!none")((?:\\.|[^"\\])+)"',
    re.IGNORECASE,
)
_SENSITIVE_KV_RE = re.compile(
    r'''(?i)(?<![A-Za-z0-9_-])(%s)\s*([=:])\s*(?:"(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+'|[^\s&,;"'\]}]+)'''
    % "|".join(re.escape(k) for k in _SECRET_KEYS)
)
_ENCRYPTION_KV_RE = re.compile(
    r'''(?i)(?<![A-Za-z0-9_-])(encryption)\s*([=:])\s*(?:"(?!none")((?:\\.|[^"\\])+)"|'(?!none')((?:\\.|[^'\\])+)'|(?!none(?:\s|&|,|;|"|'|\]|\}|$))([^\s&,;"'\]}]+))'''
)
_CLI_SECRET_ARG_RE = re.compile(
    r'''(?i)(--(?:secret|token|password|api-key|clash-secret))(\s+|=)(?:"(?:\\.|[^"\\])+"|'(?:\\.|[^'\\])+'|[^\s"']+)'''
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})")
_AUTH_URL_RE = re.compile(r"(?i)(https?://)([^/\s@]+)(@)")
_URI_RE = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|happ|vpn|wg|awg|wireguard|hy|hysteria|anytls|shadowtls|naive\+https|naive\+quic|ssr|socks|socks4|socks4a|socks5|socks5h|ssh|v2raytun|hiddify|sing-box|streisand|tg)://[^\s\"'<>\]]+"
)
_CYGWIN_USERS_RE = re.compile(r"(?i)(/cygdrive/[a-z]/Users/)([^/\"'\s<>]+)")
_WIN_USERS_RE = re.compile(r"(?i)([A-Za-z]:[\\/]+Users[\\/]+)([^\\/\"'\s<>]+)")
_NETWORK_KEY_MAC_RE = re.compile(
    r"\b(AS\d+:[^:\s\"']+:)([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}|(?!default\b)[^:\s\"']+(?::[^:\s\"']+)*)"
)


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

    for h in list(root_log.handlers):
        if isinstance(h, RotatingFileHandler):
            try:
                if Path(h.baseFilename).resolve() == log_path:
                    return root_log
            except OSError:
                continue
            if getattr(h, "_netdoctor_managed", False):
                root_log.removeHandler(h)
                try:
                    h.close()
                except OSError:
                    pass

    handler = RotatingFileHandler(
        log_path,
        maxBytes=_LOG_MAX_BYTES,
        backupCount=_LOG_BACKUP_COUNT,
        encoding="utf-8",
        delay=False,
    )
    handler._netdoctor_managed = True  # type: ignore[attr-defined]
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    root_log.addHandler(handler)
    root_log.info("Tako logging initialized (logs_dir=%s)", target_dir)
    handler.flush()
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


def _mask_network_key(value: str) -> str:
    """Hash gateway_mac inside AS<asn>:<kind>:<mac> keys to AS<asn>:<kind>:<mac_hash8>."""
    if not value:
        return value

    def _repl(m: re.Match[str]) -> str:
        prefix, tail = m.group(1), m.group(2)
        if tail.lower() == "default" or (len(tail) == 8 and all(c in "0123456789abcdefABCDEF" for c in tail)):
            return m.group(0)
        digest = hashlib.sha256(tail.lower().encode("utf-8")).hexdigest()[:8]
        return f"{prefix}{digest}"

    return _NETWORK_KEY_MAC_RE.sub(_repl, value)


def _redact_json_obj(obj: Any, *, parent_key: str = "") -> Any:
    """Recursively redact sensitive keys in parsed JSON (including Xray camelCase user IDs and Reality keys)."""
    if isinstance(obj, list):
        return [_redact_json_obj(item, parent_key=parent_key) for item in obj]
    if not isinstance(obj, dict):
        return obj
    out: dict[str, Any] = {}
    is_xray_user_obj = parent_key == "users" or any(k in obj for k in ("encryption", "flow", "alterId", "level"))
    is_dns_server_obj = parent_key == "servers" or str(obj.get("type") or "").strip().lower() == "https"
    for k, v in obj.items():
        ks = str(k)
        kl = ks.lower()
        if kl == "path" and is_dns_server_obj and isinstance(v, str):
            pv = v.strip()
            out[ks] = "/***REDACTED***" if pv and pv != "/dns-query" else v
        elif kl == "encryption" and isinstance(v, str):
            ev = v.strip()
            out[ks] = "***REDACTED***" if ev and ev.lower() != "none" else v
        elif kl in _SECRET_KEYS_LOWER:
            if kl == "obfs" and isinstance(v, dict):
                out[ks] = _redact_json_obj(v, parent_key=kl)
            elif isinstance(v, list):
                out[ks] = [
                    ("***REDACTED***" if isinstance(item, str) and item else _redact_json_obj(item, parent_key=kl))
                    for item in v
                ]
            else:
                out[ks] = "***REDACTED***" if v not in ("", None) else v
        elif kl == "id" and isinstance(v, str) and is_xray_user_obj:
            out[ks] = "***REDACTED***" if v else v
        else:
            out[ks] = _redact_json_obj(v, parent_key=kl)
    return out


def scrub_secrets(
    text: str,
    *,
    extra_usernames: Iterable[str] = (),
    extra_literals: Iterable[str] = (),
) -> str:
    """Mask known literals, credentials, proxy/subscription URIs, and Windows user directory names."""
    if not text:
        return text
    out = text
    literals: set[str] = set()
    for raw_lit in extra_literals:
        lit = str(raw_lit or "").strip()
        if len(lit) >= 6:
            literals.add(lit)
            stripped = lit.rstrip("/")
            if len(stripped) >= 6:
                literals.add(stripped)
    for lit in sorted(literals, key=len, reverse=True):
        out = out.replace(lit, "***REDACTED***")
    out = _URI_RE.sub("***REDACTED***", out)
    out = _AUTH_URL_RE.sub(r"\1***REDACTED***\3", out)
    out = _CLI_SECRET_ARG_RE.sub(r"\1\2***REDACTED***", out)
    out = _BEARER_RE.sub(r"\1 ***REDACTED***", out)
    out = _SENSITIVE_KEY_RE.sub(r'\1"***REDACTED***"', out)
    out = _ENCRYPTION_KEY_RE.sub(r'\1"***REDACTED***"', out)
    out = _SENSITIVE_KV_RE.sub(r"\1\2***REDACTED***", out)
    out = _ENCRYPTION_KV_RE.sub(r"\1\2***REDACTED***", out)
    out = _mask_network_key(out)
    # Match known local usernames (raw and JSON \uXXXX-escaped, incl. spaces/Cyrillic) strictly BEFORE _WIN_USERS_RE.
    for name in _collect_local_usernames(extra_usernames):
        escaped_name = json.dumps(name, ensure_ascii=True)[1:-1]
        # Also cover regex-escaped names (e.g. "John\ Doe") as stored in process_path_regex, raw and JSON-escaped.
        regex_name = re.escape(name)
        for variant in {name, escaped_name, regex_name, json.dumps(regex_name, ensure_ascii=True)[1:-1]}:
            if not variant:
                continue
            out = re.sub(
                r"(?i)(Users[\\/]+)" + re.escape(variant) + r"(?=[\\/\"'\s<>]|$)",
                r"\1<USER>",
                out,
            )
    out = _CYGWIN_USERS_RE.sub(r"\1<USER>", out)
    out = _WIN_USERS_RE.sub(r"\1<USER>", out)
    return out


def _scrub_json_text(
    raw: str,
    *,
    extra_usernames: Iterable[str] = (),
    extra_literals: Iterable[str] = (),
) -> str:
    """Structurally redact JSON before applying text-level secret scrubbing."""
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return scrub_secrets(raw, extra_usernames=extra_usernames, extra_literals=extra_literals)
    redacted = _redact_json_obj(parsed)
    dumped = json.dumps(redacted, ensure_ascii=False, indent=2)
    return scrub_secrets(dumped, extra_usernames=extra_usernames, extra_literals=extra_literals)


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


_SESSION_MARKERS: tuple[str, ...] = (
    "Tako logging initialized",
    "Netdoctor logging initialized",
)


def _extract_current_session_log(text: str) -> str:
    """Return log lines starting from the last session initialization marker."""
    if not text:
        return ""
    last_idx = -1
    for marker in _SESSION_MARKERS:
        pos = text.rfind(marker)
        if pos > last_idx:
            last_idx = pos
    if last_idx == -1:
        return text
    line_start = text.rfind("\n", 0, last_idx)
    return text[line_start + 1 :] if line_start != -1 else text


def _tail_warn_error_lines(text: str, limit: int = 50, *, current_session_only: bool = False) -> list[str]:
    if not text:
        return []
    scope = _extract_current_session_log(text) if current_session_only else text
    hits = [
        line.strip()
        for line in scope.splitlines()
        if any(lvl in line for lvl in ("WARNING", "WARN", "ERROR", "FATAL", "CRITICAL", "Traceback"))
    ]
    return hits[-limit:]


def _is_sensitive_setting_key(key: str) -> bool:
    low = key.lower()
    return any(tok in low for tok in ("secret", "token", "pass", "url", "uri", "key"))


_DB_NODE_SECRET_KEYS = frozenset(
    {
        "uuid",
        "password",
        "private_key",
        "public_key",
        "short_id",
        "pre_shared_key",
        "auth_str",
        "secret",
        "secretkey",
        "presharedkey",
        "publickey",
        "shortid",
        "shortids",
        "privatekey",
        "encryption",
        "plugin_opts",
        "peer_public_key",
        "pbk",
        "sid",
        "auth_key",
        "control_url",
        "auth",
        "obfs",
    }
)


def _add_doh_url_literals(raw_url: str, literals: set[str]) -> None:
    import urllib.parse

    s = str(raw_url or "").strip()
    if not s:
        return
    if len(s) >= 8:
        literals.add(s)
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        return
    p = (parsed.path or "").strip()
    if p and p != "/dns-query":
        if len(p) >= 6:
            literals.add(p)
        for seg in p.split("/"):
            seg_c = seg.strip()
            if len(seg_c) >= 6 and seg_c.lower() not in ("dns-query", "resolve"):
                literals.add(seg_c)


def _extract_json_secret_literals(obj: Any, out: set[str]) -> None:
    if isinstance(obj, list):
        for item in obj:
            _extract_json_secret_literals(item, out)
        return
    if not isinstance(obj, dict):
        return
    for k, v in obj.items():
        kl = str(k).lower()
        if kl in _DB_NODE_SECRET_KEYS:
            if isinstance(v, str):
                s = v.strip()
                if kl == "encryption" and s.lower() == "none":
                    continue
                if len(s) >= 8:
                    out.add(s)
            elif isinstance(v, list):
                for elem in v:
                    if isinstance(elem, str) and len(elem.strip()) >= 8:
                        out.add(elem.strip())
        else:
            _extract_json_secret_literals(v, out)


def _collect_db_secret_literals(db_path: Path) -> list[str]:
    """Read subscription URLs, node credentials, and sensitive settings from DB for literal log redaction (never included in snapshot)."""
    if not db_path.is_file():
        return []
    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    literals: set[str] = set()
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "subscriptions" in tables:
            sub_cols = {c[1] for c in conn.execute("PRAGMA table_info(subscriptions)").fetchall()}
            unwrap_fn = None
            try:
                from netdoctor.vpn import _unwrap_subscription_deeplink

                unwrap_fn = _unwrap_subscription_deeplink
            except Exception:  # noqa: BLE001
                unwrap_fn = None
            if "url_or_uri" in sub_cols:
                for (val,) in conn.execute("SELECT url_or_uri FROM subscriptions").fetchall():
                    s = str(val or "").strip()
                    if len(s) >= 8:
                        literals.add(s)
                    if unwrap_fn is not None and s:
                        try:
                            unwrapped = unwrap_fn(s).strip()
                            if len(unwrapped) >= 8:
                                literals.add(unwrapped)
                        except Exception:  # noqa: BLE001
                            pass
            if "nodes_json" in sub_cols:
                for (raw_nodes,) in conn.execute("SELECT nodes_json FROM subscriptions").fetchall():
                    if not raw_nodes:
                        continue
                    try:
                        parsed_nodes = json.loads(str(raw_nodes))
                        _extract_json_secret_literals(parsed_nodes, literals)
                    except (json.JSONDecodeError, ValueError):
                        pass
        if "custom_dns" in tables:
            cd_cols = {c[1] for c in conn.execute("PRAGMA table_info(custom_dns)").fetchall()}
            if "doh_url" in cd_cols:
                for (raw_doh,) in conn.execute("SELECT doh_url FROM custom_dns").fetchall():
                    _add_doh_url_literals(str(raw_doh or ""), literals)
        if "settings" in tables:
            for k, v in conn.execute("SELECT key, value FROM settings").fetchall():
                ks = str(k or "")
                vs = str(v or "").strip()
                if _is_sensitive_setting_key(ks) and len(vs) >= 8:
                    literals.add(vs)
                    if ks.lower() == "tg_ws_secret":
                        literals.add(f"dd{vs}")
                    elif ks.lower() == "custom_doh_url":
                        _add_doh_url_literals(vs, literals)
        return sorted(literals, key=len, reverse=True)
    except sqlite3.Error:
        return []
    finally:
        conn.close()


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
                masked_k = _mask_network_key(k)
                settings[masked_k] = "***REDACTED***" if _is_sensitive_setting_key(k) else v

        decisions: list[dict[str, Any]] = []
        if "decisions" in tables:
            for r in conn.execute("SELECT * FROM decisions ORDER BY updated_at DESC").fetchall():
                d = dict(r)
                if "network_key" in d and d["network_key"] is not None:
                    d["network_key"] = _mask_network_key(str(d["network_key"]))
                decisions.append(d)

        domain_tests: list[dict[str, Any]] = []
        if "domain_tests" in tables:
            for r in conn.execute("SELECT * FROM domain_tests ORDER BY id DESC LIMIT 80").fetchall():
                d = dict(r)
                if "network_key" in d and d["network_key"] is not None:
                    d["network_key"] = _mask_network_key(str(d["network_key"]))
                domain_tests.append(d)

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
                "https_verified",
                "verified_country",
                "http_ttfb_ms",
                "ru_egress",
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
                    geo = str(d.get("verified_country") or d.get("effective_geo") or d.get("egress_country") or "").upper()
                    if geo == "RU" or d.get("geo_ru_tainted") or d.get("ru_egress"):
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


DEFAULT_REPORT_SETTINGS: dict[str, str] = {
    "expert_mode": "0",
    "ui_theme": "dark",
    "telegram_mode": "mtproto",
    "stack_mode": "hybrid",
    "tun_stack": "mixed",
    "game_filter": "1",
    "auto_start_protection": "0",
    "auto_heal_enabled": "1",
    "byedpi_fallback": "0",
    "winws2_debug_log": "0",
    "active_zapret_preset_id": "auto",
    "active_dns_id": "quad9",
    "dns_selection_mode": "auto",
    "smartdns_enabled": "1",
    "unlocker_guard": "1",
    "vpn_selection_mode": "auto",
    "vpn_sub_auto_update_enabled": "1",
    "vpn_sub_auto_update_hours": "6",
    "custom_bundles": "[]",
}

_EPHEMERAL_SETTING_PREFIXES = ("update_cache", "base_dns_id:", "network_profile:", "last_")


def _build_non_default_settings_lines(
    settings: dict[str, Any],
    *,
    extra_literals: Iterable[str] = (),
) -> list[str]:
    lines: list[str] = []
    for key in sorted(settings.keys()):
        k = str(key)
        k_low = k.lower()
        if any(k_low.startswith(pref) for pref in _EPHEMERAL_SETTING_PREFIXES):
            continue
        raw_val = "" if settings[key] is None else str(settings[key])
        if k in DEFAULT_REPORT_SETTINGS:
            if raw_val == DEFAULT_REPORT_SETTINGS[k]:
                continue
        elif not raw_val.strip():
            continue
        if _is_sensitive_setting_key(k):
            safe_val = "***REDACTED***"
        else:
            safe_val = scrub_secrets(raw_val, extra_literals=extra_literals).replace("\n", " ").strip()
            if len(safe_val) > 120:
                safe_val = safe_val[:117] + "..."
        lines.append(f"- `{k}` = `{safe_val}`")
    return lines or ["- (all default)"]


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
    extra_literals: Iterable[str] = (),
    nrpt_conflicts: list[dict[str, Any]] | None = None,
) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    settings_map = db_snapshot.get("settings") if isinstance(db_snapshot.get("settings"), dict) else {}
    if isinstance(engine_state, dict) and "expert_mode" in engine_state:
        expert_on = bool(engine_state.get("expert_mode"))
    else:
        expert_on = str(settings_map.get("expert_mode", "0")).strip().lower() in ("1", "true", "yes", "on")
    lines = [
        "# Tako Diagnostic Report",
        f"- **Generated:** {now_str}",
        f"- **Version:** {__version__}",
        f"- **OS:** {platform.platform()}",
        f"- **Admin:** {'yes' if _is_admin_safe() else 'no'}",
        f"- **Routing mode:** {routing_mode}",
        f"- **Expert mode:** {'on' if expert_on else 'off'}",
        f"- **User comment:** {(user_comment or '—').strip()}",
    ]
    drift_raw = engine_state.get("clock_drift_sec") if isinstance(engine_state, dict) else None
    if isinstance(drift_raw, (int, float)) and not isinstance(drift_raw, bool):
        drift_val = float(drift_raw)
        if abs(drift_val) > 30.0:
            lines.append(
                f"- **Clock drift:** WARNING {drift_val:+.1f}s (exceeds 30s — VLESS Reality may fail)"
            )
        else:
            lines.append(f"- **Clock drift:** OK ({drift_val:+.1f}s)")
    lines.extend(["", "## Non-default settings"])
    lines.extend(_build_non_default_settings_lines(settings_map, extra_literals=extra_literals))
    lines.extend([
        "",
        "## Processes",
    ])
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
            "## Windows NRPT Conflicts",
        ]
    )
    if nrpt_conflicts is None:
        try:
            from netdoctor.probes import detect_conflicting_nrpt_rules

            nrpt_list = detect_conflicting_nrpt_rules()
        except Exception:  # noqa: BLE001
            nrpt_list = []
    else:
        nrpt_list = list(nrpt_conflicts)
    if nrpt_list:
        from netdoctor.probes import format_nrpt_conflict_warning

        lines.append(f"- **WARNING:** {format_nrpt_conflict_warning(nrpt_list)}")
        for c in nrpt_list[:20]:
            rid = str(c.get("rule_id") or "")
            srvs = ", ".join(str(s) for s in (c.get("servers") or [])) or "—"
            nss = ", ".join(str(n) for n in (c.get("namespaces") or [])[:5]) or "—"
            ai_hits = ", ".join(str(d) for d in (c.get("matched_ai_domains") or [])[:4])
            extra = f" ai=[{ai_hits}]" if ai_hits else ""
            lines.append(f"- `{rid}` servers=[{srvs}] namespaces=[{nss}]{extra}")
    else:
        lines.append("- (none)")
    lines.extend(
        [
            "",
            "## Recent WARNING/ERROR (netdoctor.log)",
        ]
    )
    nd_errs = _tail_warn_error_lines(netdoctor_log_text, limit=50, current_session_only=True)
    lines.extend(
        f"- {scrub_secrets(l, extra_literals=extra_literals)[:220]}" for l in nd_errs
    ) if nd_errs else lines.append("- (none)")

    lines.extend(["", "## Recent WARNING/ERROR (sing-box.log)"])
    sb_errs = _tail_warn_error_lines(singbox_log_text, limit=50)
    lines.extend(
        f"- {scrub_secrets(l, extra_literals=extra_literals)[:220]}" for l in sb_errs
    ) if sb_errs else lines.append("- (none)")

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
    extra_secrets: Iterable[str] = (),
) -> Path:
    """Create a sanitized diagnostics ZIP under `reports/tako_report_YYYYMMDD_HHMMSS.zip`."""
    root = Path(base_dir).resolve()
    cfg_dir = Path(configs_dir).resolve() if configs_dir else (root / "configs")
    log_dir = Path(logs_dir).resolve() if logs_dir else (root / "logs")
    rep_dir = Path(reports_dir).resolve() if reports_dir else (root / "reports")
    db_file = Path(db_path).resolve() if db_path else (root / "netdoctor.db")
    rep_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_path = rep_dir / f"tako_report_{ts}.zip"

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
    secret_literals_set = set(_collect_db_secret_literals(db_file))
    for es in extra_secrets:
        s = str(es or "").strip()
        if len(s) >= 8:
            secret_literals_set.add(s)
    if isinstance(sup_state, dict):
        stack = [sup_state]
        while stack:
            cur = stack.pop()
            for k, v in cur.items():
                if isinstance(v, dict):
                    stack.append(v)
                elif str(k).lower() == "clash_api_secret" and isinstance(v, str) and len(v.strip()) >= 6:
                    secret_literals_set.add(v.strip())
    secret_literals = sorted(secret_literals_set, key=len, reverse=True)
    logging.getLogger("netdoctor.diagnostics").info("Exporting diagnostics bundle to %s", zip_path.name)
    for h in logging.getLogger("netdoctor").handlers:
        try:
            h.flush()
        except OSError:
            pass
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
        extra_literals=secret_literals,
    )

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("SUMMARY.md", scrub_secrets(summary_md, extra_literals=secret_literals))
        zf.writestr(
            "db_snapshot.json",
            scrub_secrets(json.dumps(db_snapshot, ensure_ascii=False, indent=2), extra_literals=secret_literals),
        )

        for rel in ("sing-box.json", "xray.json", "dpi_routes.tsv", "winws2_tcp_preset.txt"):
            fp = cfg_dir / rel
            if fp.is_file():
                raw = fp.read_text(encoding="utf-8", errors="replace")
                cleaned = (
                    _scrub_json_text(raw, extra_literals=secret_literals)
                    if rel.endswith(".json")
                    else scrub_secrets(raw, extra_literals=secret_literals)
                )
                zf.writestr(f"configs/{rel}", cleaned)

        rules_dir = cfg_dir / "rules"
        if rules_dir.is_dir():
            for rp in sorted(rules_dir.glob("*.json")):
                if rp.is_file():
                    zf.writestr(
                        f"configs/rules/{rp.name}",
                        _scrub_json_text(
                            rp.read_text(encoding="utf-8", errors="replace"),
                            extra_literals=secret_literals,
                        ),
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
                raw = _read_tail_text(lp)
                cleaned = (
                    _scrub_json_text(raw, extra_literals=secret_literals)
                    if log_name.endswith(".json")
                    else scrub_secrets(raw, extra_literals=secret_literals)
                )
                zf.writestr(f"logs/{log_name}", cleaned)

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


def validate_explorer_path(
    raw_path: str | Path | None,
    allowed_roots: Iterable[Path],
    *,
    default_dir: Path | None = None,
) -> Path:
    """Validate that an Explorer target path is free of control/UNC/switch prefixes and stays within allowed_roots."""
    roots = tuple(Path(r).resolve() for r in allowed_roots)
    if not roots:
        raise ValueError("Путь вне разрешённой папки Tako")
    raw = str(raw_path or "").strip()
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise ValueError("Путь вне разрешённой папки Tako")
    if raw:
        if raw.startswith(("\\\\", "//", "/")):
            raise ValueError("Путь вне разрешённой папки Tako")
        candidate = Path(raw).expanduser()
        target = candidate.resolve() if candidate.is_absolute() else (roots[0] / candidate).resolve()
    else:
        target = Path(default_dir).resolve() if default_dir is not None else roots[0]

    if not any(target == r or target.is_relative_to(r) for r in roots):
        raise ValueError("Путь вне разрешённой папки Tako")
    eff = target if target.exists() else target.parent
    if not any(eff == r or eff.is_relative_to(r) for r in roots):
        raise ValueError("Путь вне разрешённой папки Tako")
    return target


def open_path_in_explorer(path: str | Path) -> dict[str, Any]:
    """Open a folder or select a file in Windows Explorer without suppressing its window."""
    raw = str(path or "").strip()
    if not raw:
        raise ValueError("Path is required")
    if any(ch in raw for ch in ("\x00", "\r", "\n")) or raw.startswith(("\\\\", "//", "/", "-")):
        raise ValueError("Invalid Explorer path")
    target = Path(raw).expanduser().resolve()
    if sys.platform != "win32":
        return {"ok": False, "path": str(target), "command": [], "error": "Windows only"}
    if target.is_file():
        norm_path = os.path.normpath(str(target))
        cmd = ["explorer.exe", f"/select,{norm_path}"]
    else:
        folder = target if target.is_dir() else target.parent
        norm_path = os.path.normpath(str(folder))
        cmd = ["explorer.exe", norm_path]
    try:
        subprocess.Popen(cmd, close_fds=True)
        return {"ok": True, "path": os.path.normpath(str(target)), "command": cmd}
    except OSError as exc:
        logging.getLogger("netdoctor.diagnostics").warning("open_path_in_explorer failed for %s: %s", target, exc)
        return {"ok": False, "path": os.path.normpath(str(target)), "command": cmd, "error": str(exc)}
