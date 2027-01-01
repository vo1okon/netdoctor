"""FastAPI + WebSocket server bound strictly to 127.0.0.1 with ephemeral port and per-run token."""

from __future__ import annotations

import asyncio
import hmac
import html
import logging
import mimetypes
import secrets
import socket
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any, Mapping

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from netdoctor.api.routes_apps import create_apps_router
from netdoctor.api.routes_core import build_status_response, create_core_router
from netdoctor.api.routes_expert import create_expert_router
from netdoctor.api.routes_settings import create_settings_router
from netdoctor.api.routes_vpn import create_vpn_router
from netdoctor.clash_api import classify_clash_connection

logger = logging.getLogger(__name__)

DEFAULT_DIST_DIR = Path(__file__).resolve().parent.parent / "ui_v2" / "dist"
WS_STATUS_INTERVAL_SEC = 1.5
_DEV_CORS_ORIGINS = ["http://127.0.0.1:5173", "http://localhost:5173"]
_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    if not raw_host:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ch in "/\\@?#" for ch in raw_host):
        return None
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw_host}")
        if parsed.username is not None or parsed.password is not None:
            return None
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port
    except ValueError:
        return None
    if not host:
        return None
    return host, port


def _is_allowed_host(
    raw_host: str,
    *,
    client_host: str | None,
    bound_port: int | None,
) -> tuple[bool, tuple[str, int | None] | None]:
    parsed = _parse_host_header(raw_host)
    if parsed is None:
        return False, None
    host, port = parsed
    is_testclient = client_host == "testclient"
    allowed_hosts = _ALLOWED_LOOPBACK_HOSTS | ({"testserver"} if is_testclient else set())
    if host not in allowed_hosts:
        return False, None
    if not is_testclient and bound_port is not None and port is not None and port != bound_port:
        return False, None
    return True, (host, port)


def _is_allowed_origin(
    raw_origin: str,
    *,
    req_host_port: tuple[str, int | None],
    client_host: str | None,
    dev_cors: bool,
) -> bool:
    if not raw_origin:
        return False
    if raw_origin.strip().lower() == "null":
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in raw_origin):
        return False
    if dev_cors and raw_origin in _DEV_CORS_ORIGINS:
        return True
    try:
        parsed = urllib.parse.urlsplit(raw_origin)
        if parsed.scheme.lower() != "http":
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return False
        orig_host = (parsed.hostname or "").strip().lower()
        orig_port = parsed.port
    except ValueError:
        return False
    is_testclient = client_host == "testclient"
    allowed_hosts = _ALLOWED_LOOPBACK_HOSTS | ({"testserver"} if is_testclient else set())
    if orig_host not in allowed_hosts:
        return False
    return (orig_host, orig_port or 80) == (req_host_port[0], req_host_port[1] or 80)


def _validate_request_origin_and_host(
    headers: Mapping[str, str],
    *,
    client_host: str | None,
    bound_port: int | None,
    dev_cors: bool,
) -> tuple[int, str] | None:
    raw_host = headers.get("host", "")
    host_ok, req_hp = _is_allowed_host(raw_host, client_host=client_host, bound_port=bound_port)
    if not host_ok or req_hp is None:
        return 403, "Forbidden host"
    sec_fetch_site = headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site == "cross-site":
        return 403, "Cross-site request blocked"
    raw_origin = headers.get("origin")
    if raw_origin is not None:
        if not _is_allowed_origin(raw_origin, req_host_port=req_hp, client_host=client_host, dev_cors=dev_cors):
            return 403, "Forbidden origin"
    return None

_FALLBACK_HTML = """<!doctype html>
<html lang="ru">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Tako</title>
  </head>
  <body style="background:#09090B;color:#FAFAFA;font-family:system-ui,sans-serif;padding:2rem;">
    <h1>Tako</h1>
    <p>Фронтенд не собран. Запустите <code>npm run build</code> в папке <code>frontend/</code>.</p>
  </body>
</html>
"""


class ApiContext:
    """Shared runtime state between HTTP routes and WebSocket event subscribers."""

    def __init__(self, engine: Any, *, api_token: str | None = None, dist_dir: Path | None = None) -> None:
        self.engine = engine
        self.api_token = api_token or secrets.token_urlsafe(32)
        self.bound_port: int | None = None
        self.dist_dir = (dist_dir or DEFAULT_DIST_DIR).resolve()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ws_clients: set[WebSocket] = set()
        self._status_event: asyncio.Event | None = None
        self._ws_lock = threading.Lock()
        self.last_diagnostics_check: Any | None = None
        self.restart_required: bool = False
        self.restart_reason: str | None = None
        self._traffic_lock = threading.Lock()
        self._traffic_last_ts: float | None = None
        self._traffic_last_up: int | None = None
        self._traffic_last_down: int | None = None
        self._traffic_cache_ts: float = 0.0
        self._traffic_cache: dict[str, Any] | None = None
        self._session_started_ts: float | None = None
        self.session_layer_bytes: dict[str, int] = {"direct": 0, "dpi": 0, "dns": 0, "vpn": 0, "ai": 0}
        self._traffic_history: deque[dict[str, Any]] = deque(maxlen=40)
        self.conn_bytes_seen: dict[str, tuple[str, int, str]] = {}
        self.host_last_seen: dict[str, float] = {}
        self.host_last_layer: dict[str, str] = {}
        self.host_session_bytes: dict[str, int] = {}
        self._smartdns_domains_cache_ts: float = 0.0
        self._smartdns_domains_cache: set[str] = set()

    def record_host_last_seen(self, host: str, ts: float | None = None) -> None:
        clean = str(host or "").strip().lower().rstrip(".")
        if not clean or clean == "—":
            return
        eff_ts = float(ts if ts is not None else time.time())
        with self._traffic_lock:
            self.host_last_seen[clean] = eff_ts
            if len(self.host_last_seen) > 5000:
                oldest = sorted(self.host_last_seen.items(), key=lambda kv: kv[1])[:500]
                for k, _ in oldest:
                    self.host_last_seen.pop(k, None)

    def get_host_last_seen_map(self) -> dict[str, float]:
        with self._traffic_lock:
            return dict(self.host_last_seen)

    def get_host_last_layer_map(self) -> dict[str, str]:
        with self._traffic_lock:
            return dict(self.host_last_layer)

    def get_host_session_bytes_map(self) -> dict[str, int]:
        with self._traffic_lock:
            return dict(self.host_session_bytes)

    def reset_session_traffic(self) -> None:
        with self._traffic_lock:
            self._traffic_last_ts = None
            self._traffic_last_up = None
            self._traffic_last_down = None
            self._traffic_cache_ts = 0.0
            self._traffic_cache = None
            self._session_started_ts = None
            self.session_layer_bytes = {"direct": 0, "dpi": 0, "dns": 0, "vpn": 0, "ai": 0}
            self._traffic_history.clear()
            self.conn_bytes_seen = {}
            self.host_last_layer = {}
            self.host_session_bytes = {}

    def _read_smartdns_domains_cached(self) -> set[str]:
        now_mono = time.monotonic()
        if self._smartdns_domains_cache_ts > 0.0 and (now_mono - self._smartdns_domains_cache_ts) < 10.0:
            return self._smartdns_domains_cache
        domains: set[str] = set()
        try:
            cfg_dir = getattr(self.engine, "configs_dir", None)
            if cfg_dir is not None:
                import json

                rs_file = Path(cfg_dir) / "rules" / "rs-smartdns.json"
                if rs_file.is_file():
                    data = json.loads(rs_file.read_text(encoding="utf-8"))
                    for rule in (data.get("rules") or []):
                        if isinstance(rule, dict):
                            for d in (rule.get("domain_suffix") or []):
                                clean = str(d).strip().lower().rstrip(".")
                                if clean:
                                    domains.add(clean)
        except Exception:  # noqa: BLE001
            pass
        self._smartdns_domains_cache = domains
        self._smartdns_domains_cache_ts = now_mono
        return domains

    @staticmethod
    def _classify_clash_layer(
        conn: dict[str, Any],
        dpi_domains: set[str] | frozenset[str] | None = None,
        ai_domains: set[str] | frozenset[str] | None = None,
        smartdns_domains: set[str] | frozenset[str] | None = None,
        *,
        dpi_routes_map: dict[str, int] | None = None,
        default_on_dpi: bool = False,
        winws2_udp_active: bool = False,
        game_filter: bool = False,
    ) -> str:
        layer, _ = classify_clash_connection(
            conn,
            dpi_domains=dpi_domains,
            ai_domains=ai_domains,
            smartdns_domains=smartdns_domains,
            dpi_routes_map=dpi_routes_map,
            default_on_dpi=default_on_dpi,
            winws2_udp_active=winws2_udp_active,
            game_filter=game_filter,
        )
        return layer

    def _resolve_session_started_ts(self, snap: dict[str, Any], now_wall: float) -> float:
        sup = getattr(self.engine, "supervisor", None)
        ct_map = getattr(sup, "_create_times", None) if sup is not None else None
        if isinstance(ct_map, dict):
            ct = ct_map.get("sing-box")
            if isinstance(ct, (int, float)) and ct > 0:
                return float(ct)
        procs = snap.get("processes") or {}
        sb = procs.get("sing-box") if isinstance(procs, dict) else None
        pid = sb.get("pid") if isinstance(sb, dict) else None
        if isinstance(pid, int) and pid > 0:
            try:
                import psutil

                return float(psutil.Process(pid).create_time())
            except Exception:  # noqa: BLE001
                pass
        return now_wall

    def sample_traffic(self, *, running: bool, snap: dict[str, Any]) -> dict[str, Any]:
        zero = {
            "up_bps": 0,
            "down_bps": 0,
            "session_up_bytes": 0,
            "session_down_bytes": 0,
            "uptime_sec": 0,
            "started_at": None,
            "bypass_vpn_percent": None,
            "layers": {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0},
            "layer_bytes": {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0},
            "layer_bps": {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0},
            "traffic_history": [],
            "live_sockets": 0,
        }
        if not running:
            self.reset_session_traffic()
            return zero

        now_mono = time.monotonic()
        with self._traffic_lock:
            if self._traffic_cache is not None and (now_mono - self._traffic_cache_ts) < 0.8:
                cached = dict(self._traffic_cache)
                cached["layers"] = dict(self._traffic_cache["layers"])
                cached["layer_bytes"] = dict(self._traffic_cache["layer_bytes"])
                cached["layer_bps"] = dict(self._traffic_cache["layer_bps"])
                cached["traffic_history"] = list(self._traffic_history)
                if self._session_started_ts is not None:
                    cached["uptime_sec"] = max(0, int(time.time() - self._session_started_ts))
                    cached["started_at"] = self._session_started_ts
                return cached

        now_wall = time.time()
        snap = snap if isinstance(snap, dict) else {}
        up_total = 0
        down_total = 0
        layers = {"dpi": 0, "dns": 0, "vpn": 0, "ai": 0, "direct": 0}
        live_sockets = 0
        clash_ok = False
        conn_totals: dict[str, tuple[str, int, str]] = {}
        clash_client = getattr(self.engine, "clash_api", None)
        get_conns_fn = getattr(clash_client, "get_connections_sync", None) if clash_client is not None else None
        if callable(get_conns_fn):
            try:
                try:
                    payload = get_conns_fn(timeout=1.5)
                except TypeError:
                    payload = get_conns_fn()
                if isinstance(payload, dict):
                    up_total = max(0, int(payload.get("uploadTotal") or 0))
                    down_total = max(0, int(payload.get("downloadTotal") or 0))
                    conns = payload.get("connections") or []
                    if not isinstance(conns, list):
                        conns = []
                    dpi_map = getattr(self.engine, "_dpi_routes_cache", None)
                    if not dpi_map and hasattr(self.engine, "_read_current_dpi_routes_map"):
                        try:
                            dpi_map = self.engine._read_current_dpi_routes_map()[0]
                        except Exception:  # noqa: BLE001
                            dpi_map = {}
                    if not isinstance(dpi_map, Mapping):
                        dpi_map = {}
                    smartdns_domains = self._read_smartdns_domains_cached()
                    is_dpi_only = str(snap.get("stack_mode") or "hybrid").strip().lower() == "dpi_only"
                    default_on_dpi = False
                    if hasattr(self.engine, "_is_default_on_dpi") and isinstance(getattr(self.engine, "db_path", None), (str, Path)):
                        try:
                            from netdoctor.storage import Storage as _StorageDpi

                            _st_dpi = _StorageDpi(self.engine.db_path)
                            try:
                                default_on_dpi = bool(self.engine._is_default_on_dpi(_st_dpi))
                            finally:
                                _st_dpi.close()
                        except Exception:  # noqa: BLE001
                            default_on_dpi = is_dpi_only
                    else:
                        default_on_dpi = is_dpi_only
                    ai_domains: set[str] | None = None
                    if not is_dpi_only:
                        try:
                            from netdoctor.core.services import (
                                get_ai_cluster_domains,
                                get_locked_session_roots,
                                load_service_catalog,
                            )
                            from netdoctor.storage import Storage as _Storage

                            _ai_route = "vpn_ai"
                            try:
                                _db_p = getattr(self.engine, "db_path", None)
                                if isinstance(_db_p, (str, Path)):
                                    _st = _Storage(_db_p)
                                    try:
                                        _ai_route = _st.get_setting("routing_ai_route", "vpn_ai").strip().lower() or "vpn_ai"
                                    finally:
                                        _st.close()
                            except Exception:  # noqa: BLE001
                                pass
                            ai_domains = set(get_ai_cluster_domains())
                            if _ai_route == "vpn_ai":
                                _locked = get_locked_session_roots(load_service_catalog(), ai_route_active=True)
                                ai_domains.update(r for r, kind in _locked.items() if kind == "ai")
                        except Exception:  # noqa: BLE001
                            ai_domains = None
                    procs_snap = snap.get("processes") if isinstance(snap.get("processes"), dict) else {}
                    winws2_udp_active = bool(
                        (procs_snap.get("winws2-udp") or {}).get("running")
                        or (procs_snap.get("winws2") or {}).get("running")
                    )
                    if "game_filter" in snap:
                        game_filter_active = bool(snap.get("game_filter"))
                    else:
                        game_filter_active = bool(getattr(self.engine, "_last_game_udp_dpi", True))
                    live_sockets = len(conns)
                    seen_hosts_batch: list[str] = []
                    for c in conns:
                        if not isinstance(c, dict):
                            continue
                        meta = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
                        raw_h = str(meta.get("host") or meta.get("sniffHost") or c.get("host") or "").strip().lower().rstrip(".")
                        if raw_h and raw_h != "—":
                            seen_hosts_batch.append(raw_h)
                        bucket = self._classify_clash_layer(
                            c,
                            ai_domains=ai_domains,
                            smartdns_domains=smartdns_domains,
                            dpi_routes_map=dpi_map or {},
                            default_on_dpi=default_on_dpi,
                            winws2_udp_active=winws2_udp_active,
                            game_filter=game_filter_active,
                        )
                        if bucket not in layers:
                            bucket = "direct"
                        layers[bucket] += 1
                        cid = str(c.get("id") or "").strip()
                        if cid:
                            try:
                                c_up = max(0, int(c.get("upload") or 0))
                            except (TypeError, ValueError):
                                c_up = 0
                            try:
                                c_dn = max(0, int(c.get("download") or 0))
                            except (TypeError, ValueError):
                                c_dn = 0
                            clean_h = raw_h if (raw_h and raw_h != "—") else ""
                            conn_totals[cid] = (bucket, c_up + c_dn, clean_h)
                    if not is_dpi_only:
                        demotion_mgr = getattr(self.engine, "demotion", None)
                        if demotion_mgr is not None:
                            try:
                                demotion_mgr.record_clash_connections(conns)
                                demotion_mgr.flush_to_storage(force=False)
                            except Exception:  # noqa: BLE001
                                pass
                        sched_demotion = getattr(self.engine, "schedule_demotion_tick_if_due", None)
                        if callable(sched_demotion):
                            try:
                                sched_demotion()
                            except Exception:  # noqa: BLE001
                                pass
                    clash_ok = True
            except Exception:  # noqa: BLE001
                clash_ok = False

        with self._traffic_lock:
            if clash_ok and seen_hosts_batch:
                for h in seen_hosts_batch:
                    self.host_last_seen[h] = now_wall
                if len(self.host_last_seen) > 5000:
                    oldest = sorted(self.host_last_seen.items(), key=lambda kv: kv[1])[:500]
                    for k, _ in oldest:
                        self.host_last_seen.pop(k, None)
            if self._session_started_ts is None:
                self._session_started_ts = self._resolve_session_started_ts(snap, now_wall)
            started_at = self._session_started_ts
            uptime_sec = max(0, int(now_wall - started_at))

            up_bps = 0
            down_bps = 0
            layer_bps = {"direct": 0, "dpi": 0, "dns": 0, "vpn": 0, "ai": 0}
            if clash_ok:
                had_prev_tick = self._traffic_last_ts is not None
                dt = (now_mono - self._traffic_last_ts) if had_prev_tick else 0.0
                if (
                    had_prev_tick
                    and self._traffic_last_up is not None
                    and self._traffic_last_down is not None
                    and dt >= 0.1
                    and up_total >= self._traffic_last_up
                    and down_total >= self._traffic_last_down
                ):
                    up_bps = int((up_total - self._traffic_last_up) / dt)
                    down_bps = int((down_total - self._traffic_last_down) / dt)
                self._traffic_last_ts = now_mono
                self._traffic_last_up = up_total
                self._traffic_last_down = down_total

                tick_layer_delta = {"direct": 0, "dpi": 0, "dns": 0, "vpn": 0, "ai": 0}
                new_seen: dict[str, tuple[str, int, str]] = {}
                for cid, (bucket, cur_total, host_h) in conn_totals.items():
                    prev_entry = self.conn_bytes_seen.get(cid)
                    prev_total = prev_entry[1] if prev_entry is not None else 0
                    delta = max(0, cur_total - prev_total)
                    if bucket not in self.session_layer_bytes:
                        self.session_layer_bytes[bucket] = 0
                    self.session_layer_bytes[bucket] += delta
                    if bucket not in tick_layer_delta:
                        tick_layer_delta[bucket] = 0
                    tick_layer_delta[bucket] += delta
                    if host_h:
                        self.host_last_layer[host_h] = bucket
                        if delta > 0:
                            self.host_session_bytes[host_h] = self.host_session_bytes.get(host_h, 0) + delta
                    new_seen[cid] = (bucket, cur_total, host_h)
                # Only compute per-layer bps after tick 1 so pre-existing socket totals don't spike.
                if had_prev_tick and dt >= 0.1:
                    layer_bps = {
                        "direct": int(tick_layer_delta.get("direct", 0) / dt),
                        "dpi": int(tick_layer_delta.get("dpi", 0) / dt),
                        "dns": int(tick_layer_delta.get("dns", 0) / dt),
                        "vpn": int((tick_layer_delta.get("vpn", 0) + tick_layer_delta.get("ai", 0)) / dt),
                        "ai": 0,
                    }
                if len(self.host_last_layer) > 5000:
                    stale_keys = [k for k in self.host_last_layer if k not in self.host_last_seen][:500]
                    for k in stale_keys:
                        self.host_last_layer.pop(k, None)
                    while len(self.host_last_layer) > 5000:
                        self.host_last_layer.pop(next(iter(self.host_last_layer)), None)
                if len(self.host_session_bytes) > 5000:
                    smallest = sorted(self.host_session_bytes.items(), key=lambda kv: kv[1])[:500]
                    for k, _ in smallest:
                        self.host_session_bytes.pop(k, None)
                self.conn_bytes_seen = new_seen
            elif self._traffic_cache is not None:
                up_total = int(self._traffic_cache.get("session_up_bytes") or 0)
                down_total = int(self._traffic_cache.get("session_down_bytes") or 0)
                live_sockets = int(self._traffic_cache.get("live_sockets") or 0)
                layers = dict(self._traffic_cache.get("layers") or layers)

            layer_bytes = {
                "direct": int(self.session_layer_bytes.get("direct") or 0),
                "dpi": int(self.session_layer_bytes.get("dpi") or 0),
                "dns": int(self.session_layer_bytes.get("dns") or 0),
                "vpn": int(self.session_layer_bytes.get("vpn") or 0),
                "ai": int(self.session_layer_bytes.get("ai") or 0),
            }
            total_lb = sum(layer_bytes.values())
            bypass_vpn_percent: float | None = (
                round(((layer_bytes["direct"] + layer_bytes["dpi"] + layer_bytes["dns"]) / total_lb) * 100.0, 1)
                if total_lb > 0
                else None
            )

            if running:
                self._traffic_history.append(
                    {
                        "ts": round(now_wall, 1),
                        "vpn_bps": int(layer_bps["vpn"]),
                        "dpi_bps": int(layer_bps["dpi"]),
                        "direct_bps": int(layer_bps["direct"]),
                        "dns_bps": int(layer_bps["dns"]),
                    }
                )
            history_snapshot = list(self._traffic_history)

            result = {
                "up_bps": up_bps,
                "down_bps": down_bps,
                "session_up_bytes": up_total,
                "session_down_bytes": down_total,
                "uptime_sec": uptime_sec,
                "started_at": started_at,
                "bypass_vpn_percent": bypass_vpn_percent,
                "layers": layers,
                "layer_bytes": layer_bytes,
                "layer_bps": layer_bps,
                "traffic_history": history_snapshot,
                "live_sockets": live_sockets,
            }
            self._traffic_cache = dict(result)
            self._traffic_cache["layers"] = dict(layers)
            self._traffic_cache["layer_bytes"] = dict(layer_bytes)
            self._traffic_cache["layer_bps"] = dict(layer_bps)
            self._traffic_cache["traffic_history"] = history_snapshot
            self._traffic_cache_ts = now_mono
            return result

    def mark_restart_required_if_running(self, reason: str) -> bool:
        try:
            running = bool(self.engine.get_status_snapshot().get("running"))
        except Exception:  # noqa: BLE001
            running = False
        if running:
            self.restart_required = True
            self.restart_reason = reason
            return True
        return False

    def clear_restart_required(self) -> None:
        self.restart_required = False
        self.restart_reason = None

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        if self._status_event is None:
            self._status_event = asyncio.Event()

    def notify_status_changed(self) -> None:
        loop = self._loop
        ev = self._status_event
        if loop is not None and not loop.is_closed():
            if ev is not None:
                loop.call_soon_threadsafe(ev.set)
            with self._ws_lock:
                has_clients = bool(self._ws_clients)
            if has_clients:
                loop.call_soon_threadsafe(lambda: asyncio.create_task(self.push_status_now()))

    async def push_status_now(self) -> None:
        with self._ws_lock:
            has_clients = bool(self._ws_clients)
        if not has_clients:
            return
        try:
            status = await asyncio.to_thread(build_status_response, self.engine, ctx=self)
            await self.broadcast_json({"type": "status", "data": status.model_dump(mode="json")})
        except Exception as exc:  # noqa: BLE001
            logger.warning("push_status_now error (ignored): %s", exc)

    async def broadcast_json(self, payload: dict[str, Any]) -> None:
        with self._ws_lock:
            clients = list(self._ws_clients)
        stale: list[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(payload)
            except Exception:  # noqa: BLE001
                stale.append(ws)
        if stale:
            with self._ws_lock:
                for ws in stale:
                    self._ws_clients.discard(ws)

    async def broadcast_toast(self, level: str, message: str) -> None:
        eff_level = level if level in ("info", "warn", "error") else "info"
        await self.broadcast_json({"type": "toast", "level": eff_level, "message": str(message)})

    def register_ws(self, ws: WebSocket) -> None:
        with self._ws_lock:
            self._ws_clients.add(ws)

    def unregister_ws(self, ws: WebSocket) -> None:
        with self._ws_lock:
            self._ws_clients.discard(ws)


def _inject_meta_token(raw_html: str, token: str) -> str:
    safe_token = html.escape(token, quote=True)
    meta_tag = f'    <meta name="nd-token" content="{safe_token}" />\n'
    if "</head>" in raw_html:
        return raw_html.replace("</head>", meta_tag + "</head>", 1)
    return meta_tag + raw_html


def create_app(
    engine: Any,
    *,
    api_token: str | None = None,
    dist_dir: Path | None = None,
    dev_cors: bool = False,
) -> FastAPI:
    ctx = ApiContext(engine, api_token=api_token, dist_dir=dist_dir)
    if hasattr(engine, "set_toast_callback"):
        def _engine_toast(level: str, message: str) -> None:
            loop = ctx._loop
            if loop is not None and not loop.is_closed():
                asyncio.run_coroutine_threadsafe(ctx.broadcast_toast(level, message), loop)
        engine.set_toast_callback(_engine_toast)
    app = FastAPI(title="Tako Local API", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx

    if dev_cors:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=_DEV_CORS_ORIGINS,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        client_host = request.client.host if request.client else None
        guard_err = _validate_request_origin_and_host(
            request.headers,
            client_host=client_host,
            bound_port=ctx.bound_port,
            dev_cors=dev_cors,
        )
        if guard_err is not None:
            status_code, detail = guard_err
            resp = JSONResponse({"detail": detail}, status_code=status_code)
            resp.headers.setdefault("X-Frame-Options", "DENY")
            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("Referrer-Policy", "no-referrer")
            return resp

        path = request.url.path
        origin = request.headers.get("origin", "")
        is_dev_preflight = bool(dev_cors and request.method == "OPTIONS" and origin in _DEV_CORS_ORIGINS)
        if path == "/api/v1/health" and request.method == "GET":
            response = await call_next(request)
        elif path.startswith("/api/") and not is_dev_preflight:
            provided = request.headers.get("X-Netdoctor-Token", "")
            if not provided and path == "/api/v1/apps/icon" and request.method == "GET":
                provided = request.query_params.get("token", "")
            if not provided or not hmac.compare_digest(provided, ctx.api_token):
                response = JSONResponse({"detail": "Unauthorized"}, status_code=401)
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)

        if response.status_code >= 400 and (
            path.startswith("/api/v1/stack/") or path == "/api/v1/vpn/subscriptions"
        ):
            log_fn = logger.error if response.status_code >= 500 else logger.warning
            log_fn("API %s %s -> HTTP %d", request.method, path, response.status_code)

        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    @app.get("/api/v1/health")
    async def api_health() -> dict[str, bool]:
        return {"ok": True}

    app.include_router(create_core_router())
    app.include_router(create_apps_router())
    app.include_router(create_vpn_router())
    app.include_router(create_settings_router())
    app.include_router(create_expert_router())

    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        ctx.attach_loop(asyncio.get_running_loop())
        client_host = websocket.client.host if websocket.client else None
        guard_err = _validate_request_origin_and_host(
            websocket.headers,
            client_host=client_host,
            bound_port=ctx.bound_port,
            dev_cors=dev_cors,
        )
        token = websocket.query_params.get("token", "")
        if guard_err is not None or not token or not hmac.compare_digest(token, ctx.api_token):
            await websocket.close(code=1008)
            return

        await websocket.accept()
        ctx.register_ws(websocket)
        ev = ctx._status_event or asyncio.Event()
        ctx._status_event = ev

        async def _send_status() -> None:
            status = await asyncio.to_thread(build_status_response, ctx.engine, ctx=ctx)
            await websocket.send_json({"type": "status", "data": status.model_dump(mode="json")})

        async def _reader() -> None:
            while True:
                await websocket.receive_text()

        reader_task = asyncio.create_task(_reader())
        try:
            await _send_status()
            while True:
                ev.clear()
                wait_ev = asyncio.create_task(ev.wait())
                done, pending = await asyncio.wait(
                    {wait_ev, reader_task},
                    timeout=WS_STATUS_INTERVAL_SEC,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if reader_task in done:
                    wait_ev.cancel()
                    break
                if wait_ev in pending:
                    wait_ev.cancel()
                try:
                    await _send_status()
                except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
                    break
                except Exception as exc:  # noqa: BLE001
                    logger.warning("WS status push error (continuing loop): %s", exc)
        except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
            pass
        finally:
            reader_task.cancel()
            ctx.unregister_ws(websocket)

    @app.get("/assets/{file_path:path}")
    async def serve_asset(file_path: str):
        if "\x00" in file_path or "\\" in file_path:
            return JSONResponse({"detail": "Not found"}, status_code=404)
        assets_root = (ctx.dist_dir / "assets").resolve()
        target = (assets_root / file_path).resolve()
        if not target.is_relative_to(assets_root) or not target.is_file():
            return JSONResponse({"detail": "Not found"}, status_code=404)
        media_type, _ = mimetypes.guess_type(str(target))
        return FileResponse(target, media_type=media_type or "application/octet-stream")

    @app.get("/{full_path:path}", response_class=HTMLResponse)
    async def serve_spa(full_path: str):
        if "\x00" in full_path or "\\" in full_path:
            return JSONResponse({"detail": "Not found"}, status_code=404)
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        # Serve root-level static files (e.g. favicon.ico, *.svg) if present inside dist_dir.
        if full_path:
            dist_root = ctx.dist_dir.resolve()
            candidate = (dist_root / full_path).resolve()
            if candidate.is_relative_to(dist_root) and candidate.is_file() and candidate.name != "index.html":
                media_type, _ = mimetypes.guess_type(str(candidate))
                return FileResponse(candidate, media_type=media_type or "application/octet-stream")

        index_path = ctx.dist_dir / "index.html"
        raw_html = index_path.read_text(encoding="utf-8") if index_path.is_file() else _FALLBACK_HTML
        return HTMLResponse(
            content=_inject_meta_token(raw_html, ctx.api_token),
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Pragma": "no-cache",
            },
        )

    return app


class ApiServerThread:
    """Runs uvicorn serving the local API strictly on 127.0.0.1 with an OS-assigned ephemeral port."""

    def __init__(
        self,
        engine: Any,
        *,
        api_token: str | None = None,
        dist_dir: Path | None = None,
        dev_cors: bool = False,
    ) -> None:
        self.app = create_app(engine, api_token=api_token, dist_dir=dist_dir, dev_cors=dev_cors)
        self.ctx: ApiContext = self.app.state.ctx
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(128)
        self.port: int = int(self._sock.getsockname()[1])
        self.ctx.bound_port = self.port
        self.token: str = self.ctx.api_token
        self.url: str = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(self.app, log_level="warning", access_log=False)
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._run, name="netdoctor-api", daemon=True)

    def _run(self) -> None:
        try:
            self._server.run(sockets=[self._sock])
        finally:
            try:
                self._sock.close()
            except OSError:
                pass

    def start(self, timeout: float = 5.0) -> None:
        effective_timeout = min(max(0.1, float(timeout)), 5.0)
        self._thread.start()
        deadline = time.monotonic() + effective_timeout
        while not self._server.started and self._thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)

        if not self._server.started:
            raise RuntimeError(
                f"Local API server failed to start on 127.0.0.1:{self.port} within {effective_timeout:.1f}s"
            )

        ready = False
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=min(remaining, 0.5)) as conn:
                    conn.settimeout(min(remaining, 0.5))
                    conn.sendall(
                        f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                    resp = conn.recv(256)
                    if resp.startswith(b"HTTP/1.1 200") or resp.startswith(b"HTTP/1.0 200"):
                        ready = True
                        break
            except OSError:
                time.sleep(0.02)
        if not ready:
            raise RuntimeError(
                f"Local API server failed to become ready on 127.0.0.1:{self.port} within {effective_timeout:.1f}s"
            )

    def stop(self, timeout: float = 3.0) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=timeout)
        try:
            self._sock.close()
        except OSError:
            pass
