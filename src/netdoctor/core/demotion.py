"""Adaptive Demotion: quiet background offload of heavy/frequent VPN FQDNs to Direct or DPI."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

from netdoctor.clash_api import classify_clash_connection
from netdoctor.core.domain_utils import extract_etld1, is_ip_address
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.core.services import (
    SHARED_ROOT_DOMAINS,
    get_ai_cluster_domains,
    get_geo_vpn_domains,
    get_locked_session_roots,
    get_multi_tenant_cdn_suffixes,
    is_dpi_primary_domain,
    load_service_catalog,
    resolve_offload_target,
)
from netdoctor.core.strategy_ranker import StrategyRanker
from netdoctor.models import Decision, Protocol
from netdoctor.probes import is_waf_or_geo_403
from netdoctor.storage import Storage, normalize_domain_etld1

logger = logging.getLogger(__name__)

CLEAN_HTTP_STATUSES: frozenset[int] = frozenset({200, 204, 301, 302, 304, 307, 308})
CDN_COMPARABLE_STATUSES: frozenset[int] = frozenset({400, 403, 404})
HTTP_PROBE_READ_LIMIT: int = 65536
MIN_CDN_MATCH_BYTES: int = 65536
BYTES_THRESHOLD: int = 5 * 1024 * 1024  # 5 MB
VISITS_THRESHOLD: int = 3
MIN_VISIT_BYTES: int = 1024 * 1024  # 1 MB
VISIT_DEBOUNCE_SEC: float = 300.0  # 5 minutes
FLUSH_INTERVAL_SEC: float = 30.0
CANDIDATE_RATE_LIMIT_SEC: float = 20.0
COOLDOWN_SEC: float = 7 * 86400.0  # 7 days
VPN_REF_RETRY_COOLDOWN_SEC: float = 600.0  # 10 minutes
DIRECT_MAX_LATENCY_MS: float = 1800.0
DPI_MAX_LATENCY_MS: float = 2200.0
DIRECT_PROBE_TIMEOUT_SEC: float = 3.5
DPI_PROBE_TIMEOUT_SEC: float = 3.5
VPN_REF_PROBE_TIMEOUT_SEC: float = 3.5
CANDIDATE_PROBE_BUDGET_SEC: float = 16.0
DEMOTION_SOURCE: str = "auto_demotion"

SHARED_CLOUD_ROOTS: frozenset[str] = SHARED_ROOT_DOMAINS


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def normalize_fqdn(raw: str | None) -> str:
    """Normalize a host string to lowercase FQDN without trailing dot or port."""
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in s and not s.startswith("["):
        s = s.rsplit(":", 1)[0]
    return s.strip().strip(".")


def is_ip_or_local_host(host: str) -> bool:
    """Return True if host is empty, a raw IP literal, localhost, or private/local name."""
    if not host or "." not in host:
        return True
    clean = host.strip("[]")
    if is_ip_address(clean):
        return True
    if clean in ("localhost", "local") or clean.endswith((".local", ".lan", ".internal", ".home.arpa")):
        return True
    return False


def _matches_suffix(host: str, suffixes: set[str] | frozenset[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes if s)


def _extract_clash_host(conn: dict[str, Any]) -> str:
    meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
    raw_host = meta.get("host") or meta.get("sniffHost") or conn.get("host") or ""
    return normalize_fqdn(str(raw_host))


def _is_vpn_select_only_conn(conn: dict[str, Any]) -> bool:
    """Return True strictly for connections classified as `"vpn"` (NOT `"ai"`, `"dpi"`, or `"direct"`)."""
    layer, _ = classify_clash_connection(conn)
    return layer == "vpn"


def _compute_root_domain(host: str) -> str:
    """Return eTLD+1 for non-shared hosts, or exact FQDN for shared cloud/CDN roots."""
    norm = normalize_fqdn(host)
    if not norm:
        return ""
    shared_all = SHARED_CLOUD_ROOTS | set(get_multi_tenant_cdn_suffixes())
    if _matches_suffix(norm, shared_all):
        return norm
    return extract_etld1(norm)


def _is_clean_probe_result(res: dict[str, Any] | None, *, max_latency_ms: float) -> bool:
    if not isinstance(res, dict):
        return False
    if res.get("timeout") or res.get("body_timeout"):
        return False
    status_code = res.get("status_code")
    if status_code not in CLEAN_HTTP_STATUSES:
        return False
    if res.get("is_waf_or_geo_403") or res.get("waf_403"):
        return False
    body = str(res.get("body") or res.get("body_head") or "")
    location = str(res.get("location") or "")
    if is_waf_or_geo_403(status_code, body, location):
        return False
    latency_ms = res.get("latency_ms")
    if latency_ms is None:
        return False
    try:
        lat = float(latency_ms)
    except (TypeError, ValueError):
        return False
    if lat > max_latency_ms or lat < 0:
        return False
    return bool(res.get("ok", True))


def _is_fast_non_waf_probe(res: dict[str, Any] | None, *, max_latency_ms: float) -> bool:
    """Return True if probe completed quickly without timeouts or WAF/geo-block 403 signatures."""
    if not isinstance(res, dict):
        return False
    if res.get("timeout") or res.get("body_timeout"):
        return False
    status_code = res.get("status_code")
    if not isinstance(status_code, int):
        return False
    if res.get("is_waf_or_geo_403") or res.get("waf_403"):
        return False
    body = str(res.get("body") or res.get("body_head") or "")
    location = str(res.get("location") or "")
    if is_waf_or_geo_403(status_code, body, location):
        return False
    latency_ms = res.get("latency_ms")
    if latency_ms is None:
        return False
    try:
        lat = float(latency_ms)
    except (TypeError, ValueError):
        return False
    return 0.0 <= lat <= max_latency_ms


def _fmt_probe(res: dict[str, Any] | None) -> str:
    if not isinstance(res, dict):
        return "none"
    sc = res.get("status_code")
    if res.get("timeout"):
        return "timeout"
    if sc is None:
        return f"err({str(res.get('error') or 'fail')[:24]})"
    lat = res.get("latency_ms")
    if isinstance(lat, (int, float)):
        return f"{sc}/{lat:.0f}ms"
    return str(sc)


_PROTECTED_MEDIA_403_SUFFIXES: frozenset[str] = frozenset(
    {
        "soundcloud.cloud",
        "soundcloud.com",
        "sndcdn.com",
    }
)
_PROTECTED_GOOGLE_COMPANION_SUFFIXES: frozenset[str] = frozenset(
    {
        "gstatic.com",
        "googleapis.com",
        "googleusercontent.com",
    }
)


def _is_protected_403_host(host: str) -> bool:
    """Return True when a bare 403==403 match must NOT demote the host to direct."""
    clean = normalize_fqdn(host)
    if not clean:
        return False
    if (
        clean.startswith(("playback.", "media-streaming."))
        or ".playback." in clean
        or ".media-streaming." in clean
    ):
        return True
    if _matches_suffix(clean, _PROTECTED_MEDIA_403_SUFFIXES):
        return True
    if _matches_suffix(clean, _PROTECTED_GOOGLE_COMPANION_SUFFIXES):
        return True
    if _matches_suffix(clean, set(get_geo_vpn_domains(ignore_country=True))):
        return True
    if _matches_suffix(clean, set(get_ai_cluster_domains())):
        return True
    locked_roots = get_locked_session_roots(load_service_catalog(), ai_route_active=True)
    if _compute_root_domain(clean) in locked_roots:
        return True
    return False


def _evaluate_probe_with_vpn_ref(
    res: dict[str, Any] | None,
    *,
    max_latency_ms: float,
    get_vpn_ref: Callable[[], dict[str, Any] | None],
    host: str = "",
) -> tuple[bool, bool]:
    """Evaluate a probe result, using differential `vpn_ref` comparison for media-CDN 400/403/404.

    Returns `(accepted, used_vpn_ref_match)`.
    """
    if _is_clean_probe_result(res, max_latency_ms=max_latency_ms):
        return True, False
    if (
        isinstance(res, dict)
        and res.get("status_code") in CDN_COMPARABLE_STATUSES
        and _is_fast_non_waf_probe(res, max_latency_ms=max_latency_ms)
    ):
        # Protected geo/AI/session roots and token-gated streaming endpoints always return 403 on bare GET.
        if res.get("status_code") == 403 and host and _is_protected_403_host(host):
            return False, False
        raw_b = res.get("bytes_read")
        bytes_read = (
            int(raw_b)
            if isinstance(raw_b, (int, float)) and not isinstance(raw_b, bool)
            else len(str(res.get("body") or res.get("body_head") or "").encode("utf-8", errors="ignore"))
        )
        # Short 404/403 responses (< 64 KB) do not prove absence of 16KB DPI throttling.
        if bytes_read < MIN_CDN_MATCH_BYTES:
            return False, False
        vpn_ref = get_vpn_ref()
        if (
            isinstance(vpn_ref, dict)
            and not vpn_ref.get("timeout")
            and not vpn_ref.get("is_waf_or_geo_403")
            and vpn_ref.get("status_code") == res.get("status_code")
        ):
            v_body = str(vpn_ref.get("body") or vpn_ref.get("body_head") or "")
            v_loc = str(vpn_ref.get("location") or "")
            if not is_waf_or_geo_403(vpn_ref.get("status_code"), v_body, v_loc):
                return True, True
    return False, False


async def _default_http_probe(
    host: str,
    *,
    timeout: float = 3.5,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Perform an HTTPS GET probe for `host` either directly or through `proxy_url`."""
    url = f"https://{host}/"
    eff_timeout = max(0.2, float(timeout))
    t0 = time.perf_counter()

    async def _run() -> dict[str, Any]:
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(eff_timeout, connect=eff_timeout, read=eff_timeout),
            "follow_redirects": False,
            "trust_env": False,
        }
        if proxy_url:
            client_kwargs["proxy"] = proxy_url
        async with httpx.AsyncClient(**client_kwargs) as client:
            async with client.stream(
                "GET",
                url,
                headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"},
            ) as resp:
                status_code = int(resp.status_code)
                loc = str(resp.headers.get("location") or "")
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) >= HTTP_PROBE_READ_LIMIT:
                        break
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                body_head = bytes(buf[:8192]).decode("utf-8", errors="ignore")
                waf = is_waf_or_geo_403(status_code, body_head, loc)
                return {
                    "ok": (status_code in CLEAN_HTTP_STATUSES and not waf),
                    "status_code": status_code,
                    "latency_ms": elapsed_ms,
                    "bytes_read": len(buf),
                    "is_waf_or_geo_403": waf,
                    "body_head": body_head,
                    "location": loc,
                    "timeout": False,
                }

    try:
        return await asyncio.wait_for(_run(), timeout=eff_timeout)
    except (asyncio.TimeoutError, httpx.TimeoutException):
        return {"ok": False, "status_code": None, "latency_ms": None, "timeout": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status_code": None, "latency_ms": None, "error": str(exc)[:120]}


async def _default_direct_http_probe(host: str, *, timeout: float = DIRECT_PROBE_TIMEOUT_SEC) -> dict[str, Any]:
    """Perform a clean HTTPS GET probe for `host` directly without proxies."""
    return await _default_http_probe(host, timeout=timeout, proxy_url=None)


async def _default_vpn_http_probe(
    host: str,
    *,
    proxy_url: str,
    timeout: float = VPN_REF_PROBE_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Perform a reference HTTPS GET probe for `host` through the local VPN proxy."""
    return await _default_http_probe(host, timeout=timeout, proxy_url=proxy_url)


class AdaptiveDemotionManager:
    """Tracks per-FQDN `vpn-select` traffic and quietly demotes eligible hosts to Direct or DPI."""

    def __init__(
        self,
        db_path: str | None = None,
        *,
        visit_debounce_sec: float = VISIT_DEBOUNCE_SEC,
        flush_interval_sec: float = FLUSH_INTERVAL_SEC,
        rate_limit_sec: float = CANDIDATE_RATE_LIMIT_SEC,
        cooldown_sec: float = COOLDOWN_SEC,
    ) -> None:
        self.db_path = db_path
        self.visit_debounce_sec = float(visit_debounce_sec)
        self.flush_interval_sec = float(flush_interval_sec)
        self.rate_limit_sec = float(rate_limit_sec)
        self.cooldown_sec = float(cooldown_sec)

        self._lock = threading.Lock()
        self._conn_bytes_seen: dict[str, int] = {}
        self._pending_bytes: dict[str, int] = {}
        self._pending_visits: dict[str, int] = {}
        self._last_visit_ts: dict[str, float] = {}
        self._last_flush_ts: float = 0.0
        self._last_tick_ts: float = 0.0
        self._tick_running: bool = False

    def reset_connection_tracker(self) -> None:
        """Clear in-memory Clash connection baseline (does not erase persisted usage)."""
        with self._lock:
            self._conn_bytes_seen.clear()

    def record_vpn_traffic(
        self,
        host: str,
        delta_bytes: int,
        conn_id: str | None = None,
        *,
        now: float | None = None,
    ) -> dict[str, int]:
        """Accumulate VPN byte delta and debounced visit count for a single non-AI/non-DPI host."""
        clean = normalize_fqdn(host)
        if is_ip_or_local_host(clean):
            return {"bytes_delta": 0, "visits_delta": 0}
        ai_domains = set(get_ai_cluster_domains())
        if _matches_suffix(clean, ai_domains):
            return {"bytes_delta": 0, "visits_delta": 0}
        eff_now = float(now if now is not None else time.time())
        b_delta = max(0, int(delta_bytes or 0))
        v_delta = 0
        with self._lock:
            if conn_id:
                self._conn_bytes_seen[str(conn_id).strip()] = max(
                    self._conn_bytes_seen.get(str(conn_id).strip(), 0), b_delta
                )
            if b_delta > 0:
                self._pending_bytes[clean] = self._pending_bytes.get(clean, 0) + b_delta
            last_v = self._last_visit_ts.get(clean, 0.0)
            if last_v <= 0.0 or (eff_now - last_v) >= self.visit_debounce_sec:
                self._last_visit_ts[clean] = eff_now
                self._pending_visits[clean] = self._pending_visits.get(clean, 0) + 1
                v_delta = 1
        return {"bytes_delta": b_delta, "visits_delta": v_delta}

    def record_clash_connections(
        self,
        connections: list[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> dict[str, dict[str, int]]:
        """Accumulate byte deltas and debounced visits for active VPN connections.

        Strictly ignores `ai`, `direct`, `dpi`, raw IPs, local hosts, and `rs-ai` domains.
        """
        eff_now = float(now if now is not None else time.time())
        ai_domains = set(get_ai_cluster_domains())
        deltas: dict[str, dict[str, int]] = {}
        new_seen: dict[str, int] = {}

        with self._lock:
            for idx, conn in enumerate(connections or ()):
                if not isinstance(conn, dict):
                    continue
                if not _is_vpn_select_only_conn(conn):
                    continue
                host = _extract_clash_host(conn)
                if is_ip_or_local_host(host):
                    continue
                if _matches_suffix(host, ai_domains):
                    continue

                cid = str(conn.get("id") or f"idx-{idx}:{host}").strip()
                try:
                    up = max(0, int(conn.get("upload") or 0))
                except (TypeError, ValueError):
                    up = 0
                try:
                    dn = max(0, int(conn.get("download") or 0))
                except (TypeError, ValueError):
                    dn = 0
                total_bytes = up + dn
                prev_bytes = self._conn_bytes_seen.get(cid, 0)
                byte_delta = max(0, total_bytes - prev_bytes)
                new_seen[cid] = total_bytes

                if byte_delta > 0:
                    self._pending_bytes[host] = self._pending_bytes.get(host, 0) + byte_delta
                    d_entry = deltas.setdefault(host, {"bytes_delta": 0, "visits_delta": 0})
                    d_entry["bytes_delta"] += byte_delta

                last_v = self._last_visit_ts.get(host, 0.0)
                if last_v <= 0.0 or (eff_now - last_v) >= self.visit_debounce_sec:
                    self._last_visit_ts[host] = eff_now
                    self._pending_visits[host] = self._pending_visits.get(host, 0) + 1
                    d_entry = deltas.setdefault(host, {"bytes_delta": 0, "visits_delta": 0})
                    d_entry["visits_delta"] += 1

            self._conn_bytes_seen = new_seen
        return deltas

    def flush_to_storage(
        self,
        storage: Storage | None = None,
        *,
        force: bool = False,
        now: float | None = None,
    ) -> int:
        """Flush pending in-memory usage deltas to SQLite every `flush_interval_sec` (or immediately if `force=True`)."""
        eff_now = float(now if now is not None else time.time())
        with self._lock:
            if not force and self._last_flush_ts > 0.0 and (eff_now - self._last_flush_ts) < self.flush_interval_sec:
                return 0
            hosts = set(self._pending_bytes.keys()) | set(self._pending_visits.keys())
            if not hosts:
                self._last_flush_ts = eff_now
                return 0
            batch: list[dict[str, Any]] = []
            for h in hosts:
                b_delta = int(self._pending_bytes.pop(h, 0))
                v_delta = int(self._pending_visits.pop(h, 0))
                last_v = float(self._last_visit_ts.get(h, eff_now)) if v_delta > 0 else 0.0
                if b_delta > 0 or v_delta > 0:
                    batch.append(
                        {
                            "host": h,
                            "root_domain": _compute_root_domain(h),
                            "bytes_delta": b_delta,
                            "visits_delta": v_delta,
                            "last_visit_at": last_v,
                            "updated_at": eff_now,
                        }
                    )
            self._last_flush_ts = eff_now

        if not batch:
            return 0
        own_st = storage is None
        if own_st:
            if not self.db_path:
                return 0
            st = Storage(self.db_path)
        else:
            st = storage
        try:
            return st.upsert_vpn_usage_batch(batch)
        finally:
            if own_st:
                st.close()

    def is_eligible_for_demotion(
        self,
        host: str,
        storage: Storage,
        network_key: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Validate all hard safety filters and traffic thresholds for an exact FQDN."""
        clean = normalize_fqdn(host)
        if is_ip_or_local_host(clean):
            return False, "ip_or_local"

        eff_now = float(now if now is not None else time.time())
        ai_domains = set(get_ai_cluster_domains())
        if _matches_suffix(clean, ai_domains):
            return False, "rs_ai"

        geo_vpn_domains = set(get_geo_vpn_domains(ignore_country=True))
        if _matches_suffix(clean, geo_vpn_domains):
            return False, "geo_vpn"

        ai_route_raw = storage.get_setting("routing_ai_route", "vpn_ai").strip().lower()
        ai_route_active = ai_route_raw in ("", "vpn_ai", "vpn_main")
        if ai_route_active and _matches_suffix(clean, _PROTECTED_GOOGLE_COMPANION_SUFFIXES):
            return False, "google_ai_companion"
        locked_roots = get_locked_session_roots(
            load_service_catalog(),
            ai_route_active=ai_route_active,
        )
        root_domain = _compute_root_domain(clean)
        if root_domain in locked_roots:
            return False, f"session_root_lock:{locked_roots[root_domain]}"

        pinned = storage.get_pinned_domains(network_key)
        if clean in pinned or _matches_suffix(clean, pinned):
            return False, "pinned"

        try:
            pe = PolicyEngine(storage)
            user_targets = {
                normalize_fqdn(p.target)
                for p in pe.list_policies(scope="domain", source="user", enabled_only=True)
                if p.target
            }
            if clean in user_targets or _matches_suffix(clean, user_targets):
                return False, "user_policy"
        except Exception:  # noqa: BLE001
            pass

        row = storage.get_vpn_usage(clean)
        if row is None:
            return False, "not_tracked"

        status = str(row.get("status") or "tracking")
        if status in ("demoted_direct", "demoted_dpi"):
            return False, "already_demoted"
        cd_until = float(row.get("cooldown_until") or 0.0)
        if status == "vpn_verified" and cd_until > eff_now:
            return False, "vpn_verified_cooldown"
        if cd_until > eff_now:
            return False, "cooldown"

        bytes_total = int(row.get("vpn_bytes_total") or 0)
        visits = int(row.get("vpn_visits") or 0)
        meets_threshold = (
            bytes_total >= BYTES_THRESHOLD
            or (visits >= VISITS_THRESHOLD and bytes_total >= MIN_VISIT_BYTES)
        )
        if not meets_threshold:
            return False, "below_threshold"
        return True, "eligible"

    def _get_top_dpi_strategies(
        self,
        storage: Storage,
        network_key: str,
        *,
        domain: str | None = None,
        strategy_family: str | None = None,
        limit: int = 3,
    ) -> list[str]:
        try:
            all_strats = [
                str(s.id)
                for s in storage.get_strategies(protocol=Protocol.TLS)
                if getattr(s, "id", None)
                and str(s.id) not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
            ]
        except Exception:  # noqa: BLE001
            all_strats = []
        if not all_strats:
            return []
        try:
            from netdoctor.core.services import get_strategy_family

            eff_family = (strategy_family or get_strategy_family(domain)).strip().lower() or "general"
            ranker = StrategyRanker(storage)
            ranked = ranker.rank_candidates(network_key, eff_family, all_strats)
            return list(ranked[:limit])
        except Exception:  # noqa: BLE001
            return all_strats[:limit]

    def reset_legacy_vpn_verified_once(self, storage: Storage) -> int:
        """One-time reset of pre-v0.7.3 `vpn_verified` rows that lacked differential media-CDN probing."""
        flag_key = "demotion_vpn_verified_reset_v073"
        try:
            if storage.get_setting(flag_key, "") == "1":
                return 0
            reset_count = storage.reset_vpn_verified_usage()
            storage.set_setting(flag_key, "1")
            if reset_count > 0:
                logger.info(
                    "AdaptiveDemotion: reset %d legacy vpn_verified rows for v0.7.3 differential re-check",
                    reset_count,
                )
            return reset_count
        except Exception:  # noqa: BLE001
            logger.debug("reset_legacy_vpn_verified_once failed", exc_info=True)
            return 0

    def reset_vpn_ref_bug_v074_once(self, storage: Storage) -> int:
        """One-time reset of v0.7.3 `vpn_verified` rows potentially locked when `vpn_ref` returned None."""
        flag_key = "demotion_vpn_ref_fix_v074"
        try:
            if storage.get_setting(flag_key, "") == "1":
                return 0
            reset_count = storage.reset_vpn_verified_usage()
            storage.set_setting(flag_key, "1")
            if reset_count > 0:
                logger.info(
                    "AdaptiveDemotion: reset %d vpn_verified rows for v0.7.4 vpn_ref=none fix re-check",
                    reset_count,
                )
            return reset_count
        except Exception:  # noqa: BLE001
            logger.debug("reset_vpn_ref_bug_v074_once failed", exc_info=True)
            return 0

    def cleanup_locked_roots_v076_once(self, storage: Storage) -> int:
        """One-time dynamic cleanup of unpinned auto_demotion rows under locked session roots."""
        flag_key = "demotion_root_lock_cleanup_v076"
        try:
            if storage.get_setting(flag_key, "") == "1":
                return 0
            ai_route_raw = storage.get_setting("routing_ai_route", "vpn_ai").strip().lower()
            ai_route_active = ai_route_raw in ("", "vpn_ai", "vpn_main")
            locked_roots = get_locked_session_roots(
                load_service_catalog(),
                ai_route_active=ai_route_active,
            )
            cleaned = storage.cleanup_locked_root_demotions(
                locked_roots,
                normalize_fqdn,
                _compute_root_domain,
                DEMOTION_SOURCE,
            )
            storage.set_setting(flag_key, "1")
            if cleaned > 0:
                logger.info(
                    "AdaptiveDemotion: v0.7.6 session root lock cleanup removed %d unpinned rows across %d locked roots",
                    cleaned,
                    len(locked_roots),
                )
            return cleaned
        except Exception:  # noqa: BLE001
            logger.debug("cleanup_locked_roots_v076_once failed", exc_info=True)
            return 0

    def probe_and_demote_host(
        self,
        host: str,
        *,
        storage: Storage,
        network_key: str,
        direct_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        dpi_probe_fn: Callable[[str, str], dict[str, Any]] | None = None,
        vpn_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        vpn_proxy_url: str | None = None,
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
        post_demote_cb: Callable[[str, str, str], Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Test a single FQDN bottom-up: Direct -> top-3 DPI strategies -> mark `vpn_verified` (7d).

        For media-CDN roots returning fast clean `400`/`403` (non-WAF)/`404`, performs a differential
        reference probe via VPN (`vpn_ref`). If VPN returns the same status code, counts as success.
        """
        clean = normalize_fqdn(host)
        eff_now = float(now if now is not None else time.time())
        eligible, reason = self.is_eligible_for_demotion(clean, storage, network_key, now=eff_now)
        if not eligible:
            return {"host": clean, "action": "skipped", "reason": reason}

        usage_row = storage.get_vpn_usage(clean) or {}
        logger.info(
            "Demotion candidate picked: %s (bytes=%d, visits=%d)",
            clean,
            int(usage_row.get("vpn_bytes_total") or 0),
            int(usage_row.get("vpn_visits") or 0),
        )

        probe_start = time.monotonic()
        vpn_ref_state: dict[str, Any] = {"fetched": False, "result": None}

        def _get_vpn_ref() -> dict[str, Any] | None:
            if vpn_ref_state["fetched"]:
                return vpn_ref_state["result"]
            if (time.monotonic() - probe_start) >= CANDIDATE_PROBE_BUDGET_SEC:
                return None
            vpn_ref_state["fetched"] = True
            try:
                if vpn_probe_fn is not None:
                    vpn_ref_state["result"] = vpn_probe_fn(clean)
                elif vpn_proxy_url:
                    vpn_ref_state["result"] = asyncio.run(
                        _default_vpn_http_probe(clean, proxy_url=vpn_proxy_url, timeout=VPN_REF_PROBE_TIMEOUT_SEC)
                    )
            except Exception as exc:  # noqa: BLE001
                vpn_ref_state["result"] = {"ok": False, "status_code": None, "error": str(exc)[:120]}
            return vpn_ref_state["result"]

        def _requires_dpi_layer_only() -> tuple[bool, str]:
            if is_dpi_primary_domain(clean):
                return True, "dpi_primary_catalog"
            try:
                if resolve_offload_target(clean).policy == "atomic_cluster":
                    return True, "dpi_atomic_cluster"
            except Exception:  # noqa: BLE001
                pass
            try:
                for dec in storage.get_decisions(network_key, active_only=True):
                    if dec.layer != "dpi" or dec.protocol == Protocol.QUIC:
                        continue
                    d_dom = normalize_fqdn(dec.domain)
                    if d_dom and (clean == d_dom or clean.endswith("." + d_dom)):
                        return True, "active_dpi_decision"
            except Exception:  # noqa: BLE001
                pass
            return False, ""

        dpi_only, dpi_only_reason = _requires_dpi_layer_only()

        # Step 1: Probe Direct (skipped for dpi_primary / atomic_cluster / active DPI domains)
        if dpi_only:
            d_res: dict[str, Any] = {"ok": False, "skipped": True, "reason": dpi_only_reason}
            direct_ok, direct_used_ref = False, False
        else:
            try:
                if direct_probe_fn is not None:
                    d_res = direct_probe_fn(clean)
                else:
                    d_res = asyncio.run(_default_direct_http_probe(clean, timeout=DIRECT_PROBE_TIMEOUT_SEC))
            except Exception as exc:  # noqa: BLE001
                d_res = {"ok": False, "error": str(exc)[:120]}

            if d_res.get("isolated_direct") is False:
                direct_ok, direct_used_ref = False, False
            else:
                direct_ok, direct_used_ref = _evaluate_probe_with_vpn_ref(
                    d_res,
                    max_latency_ms=DIRECT_MAX_LATENCY_MS,
                    get_vpn_ref=_get_vpn_ref,
                    host=clean,
                )
        if direct_ok:
            lat = float(d_res.get("latency_ms") or 0.0)
            dec = Decision(
                network_key=network_key,
                domain=clean,
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=DEMOTION_SOURCE,
                ttfb_ms=lat,
                consecutive_fails=0,
                status="active",
                updated_at=_now_iso(),
                pinned=False,
                source=DEMOTION_SOURCE,
            )
            storage.save_decision(dec, preserve_subdomain=True, source=DEMOTION_SOURCE)
            storage.update_vpn_usage_status(
                clean,
                "demoted_direct",
                demoted_strategy_id=DEMOTION_SOURCE,
                last_probe_at=eff_now,
                cooldown_until=0.0,
                updated_at=eff_now,
            )
            logger.info(
                "Demotion probe result: %s direct=%s dpi=skip vpn_ref=%s -> demoted_direct%s",
                clean,
                _fmt_probe(d_res),
                _fmt_probe(vpn_ref_state["result"]),
                " (cdn_match)" if direct_used_ref else "",
            )
            if callable(post_demote_cb):
                post_demote_cb(clean, "direct", DEMOTION_SOURCE)
            if callable(apply_configs_cb):
                apply_configs_cb()
            logger.info("Demotion applied: %s -> direct (configs reloaded)", clean)
            return {
                "host": clean,
                "action": "demoted_direct",
                "layer": "direct",
                "strategy_id": DEMOTION_SOURCE,
                "latency_ms": lat,
                "vpn_ref_status": (vpn_ref_state["result"] or {}).get("status_code"),
            }

        # Step 2: Probe top-3 DPI TLS strategies from StrategyRanker
        last_dpi_res: dict[str, Any] | None = None
        if dpi_probe_fn is not None:
            top_strats = self._get_top_dpi_strategies(storage, network_key, domain=clean, limit=3)
            for strat_id in top_strats:
                if (time.monotonic() - probe_start) >= CANDIDATE_PROBE_BUDGET_SEC:
                    logger.info(
                        "Demotion probe budget (%.1fs) reached for %s; stopping DPI attempts",
                        CANDIDATE_PROBE_BUDGET_SEC,
                        clean,
                    )
                    break
                try:
                    p_res = dpi_probe_fn(clean, strat_id)
                except Exception:  # noqa: BLE001
                    p_res = {"ok": False}
                last_dpi_res = p_res
                dpi_ok, dpi_used_ref = _evaluate_probe_with_vpn_ref(
                    p_res,
                    max_latency_ms=DPI_MAX_LATENCY_MS,
                    get_vpn_ref=_get_vpn_ref,
                    host=clean,
                )
                if dpi_ok:
                    lat = float(p_res.get("latency_ms") or 0.0)
                    dec = Decision(
                        network_key=network_key,
                        domain=clean,
                        protocol=Protocol.TLS,
                        layer="dpi",
                        strategy_id=strat_id,
                        ttfb_ms=lat,
                        consecutive_fails=0,
                        status="offloaded",
                        updated_at=_now_iso(),
                        pinned=False,
                        source=DEMOTION_SOURCE,
                    )
                    storage.save_decision(dec, preserve_subdomain=True, source=DEMOTION_SOURCE)
                    storage.update_vpn_usage_status(
                        clean,
                        "demoted_dpi",
                        demoted_strategy_id=strat_id,
                        last_probe_at=eff_now,
                        cooldown_until=0.0,
                        updated_at=eff_now,
                    )
                    logger.info(
                        "Demotion probe result: %s direct=%s dpi=%s(%s) vpn_ref=%s -> demoted_dpi%s",
                        clean,
                        _fmt_probe(d_res),
                        _fmt_probe(p_res),
                        strat_id,
                        _fmt_probe(vpn_ref_state["result"]),
                        " (cdn_match)" if dpi_used_ref else "",
                    )
                    if callable(update_dpi_routes_cb):
                        update_dpi_routes_cb(clean, strat_id)
                    if callable(post_demote_cb):
                        post_demote_cb(clean, "dpi", strat_id)
                    if callable(apply_configs_cb):
                        apply_configs_cb()
                    logger.info("Demotion applied: %s -> dpi (configs reloaded)", clean)
                    return {
                        "host": clean,
                        "action": "demoted_dpi",
                        "layer": "dpi",
                        "strategy_id": strat_id,
                        "latency_ms": lat,
                        "vpn_ref_status": (vpn_ref_state["result"] or {}).get("status_code"),
                    }

        # Step 3: Both Direct and DPI failed to demote.
        # If differential comparison was attempted and vpn_ref itself failed (None/timeout/no status_code),
        # we have NO proof VPN beats Direct -> short 10-minute retry cooldown while staying in 'tracking'.
        vpn_ref_res = vpn_ref_state["result"]
        vpn_ref_unavailable = bool(vpn_ref_state["fetched"]) and (
            not isinstance(vpn_ref_res, dict)
            or bool(vpn_ref_res.get("timeout"))
            or not isinstance(vpn_ref_res.get("status_code"), int)
        )
        if vpn_ref_unavailable:
            cd_until = eff_now + VPN_REF_RETRY_COOLDOWN_SEC
            storage.update_vpn_usage_status(
                clean,
                "tracking",
                demoted_strategy_id="",
                last_probe_at=eff_now,
                cooldown_until=cd_until,
                updated_at=eff_now,
            )
            logger.info(
                "Demotion probe result: %s direct=%s dpi=%s vpn_ref=%s -> retry_later (vpn_ref_unavailable, cooldown=600s)",
                clean,
                _fmt_probe(d_res),
                _fmt_probe(last_dpi_res),
                _fmt_probe(vpn_ref_res),
            )
            return {
                "host": clean,
                "action": "retry_later",
                "reason": "vpn_ref_unavailable",
                "cooldown_until": cd_until,
                "vpn_ref_status": None,
            }

        cd_until = eff_now + self.cooldown_sec
        storage.update_vpn_usage_status(
            clean,
            "vpn_verified",
            demoted_strategy_id="",
            last_probe_at=eff_now,
            cooldown_until=cd_until,
            updated_at=eff_now,
        )
        logger.info(
            "Demotion probe result: %s direct=%s dpi=%s vpn_ref=%s -> vpn_verified",
            clean,
            _fmt_probe(d_res),
            _fmt_probe(last_dpi_res),
            _fmt_probe(vpn_ref_res),
        )
        return {
            "host": clean,
            "action": "vpn_verified",
            "cooldown_until": cd_until,
            "vpn_ref_status": (vpn_ref_res or {}).get("status_code"),
        }

    def rollback_host(
        self,
        host: str,
        *,
        storage: Storage,
        network_key: str,
        reason: str = "",
        apply_configs_cb: Callable[[], Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Immediately roll back a demoted host to VPN and apply a 7-day cooldown."""
        clean = normalize_fqdn(host)
        eff_now = float(now if now is not None else time.time())
        row = storage.get_vpn_usage(clean)
        if row is None or str(row.get("status") or "") not in ("demoted_direct", "demoted_dpi"):
            return {"host": clean, "rolled_back": False, "reason": "not_demoted"}

        cd_until = eff_now + self.cooldown_sec
        dec = Decision(
            network_key=network_key,
            domain=clean,
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            consecutive_fails=0,
            status="active",
            updated_at=_now_iso(),
            pinned=False,
            source=DEMOTION_SOURCE,
        )
        storage.save_decision(dec, preserve_subdomain=True, source=DEMOTION_SOURCE)
        storage.update_vpn_usage_status(
            clean,
            "cooldown",
            demoted_strategy_id="",
            last_probe_at=eff_now,
            cooldown_until=cd_until,
            updated_at=eff_now,
        )
        if callable(apply_configs_cb):
            apply_configs_cb()
        logger.warning(
            "AdaptiveDemotion rollback: %s -> VPN (7d cooldown, reason=%s)",
            clean,
            reason or "auto_heal",
        )
        return {
            "host": clean,
            "rolled_back": True,
            "cooldown_until": cd_until,
            "reason": reason or "auto_heal",
        }

    def handle_host_failure(
        self,
        host: str,
        consecutive_fails: int,
        *,
        storage: Storage,
        network_key: str,
        reason: str = "consecutive_fails",
        apply_configs_cb: Callable[[], Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Trigger instant rollback if a demoted host reaches `consecutive_fails >= 2`."""
        if int(consecutive_fails or 0) < 2:
            return {"host": normalize_fqdn(host), "rolled_back": False, "reason": "below_fail_threshold"}
        return self.rollback_host(
            host,
            storage=storage,
            network_key=network_key,
            reason=reason,
            apply_configs_cb=apply_configs_cb,
            now=now,
        )

    def tick(
        self,
        *,
        storage: Storage,
        network_key: str,
        stack_mode: str,
        offload_enabled: bool,
        running: bool,
        direct_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        dpi_probe_fn: Callable[[str, str], dict[str, Any]] | None = None,
        vpn_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        vpn_proxy_url: str | None = None,
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
        post_demote_cb: Callable[[str, str, str], Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Process at most 1 eligible candidate per `rate_limit_sec` (default 20s)."""
        if not running or stack_mode != "hybrid" or not offload_enabled:
            return None
        eff_now = float(now if now is not None else time.time())
        with self._lock:
            if self._last_tick_ts > 0.0 and (eff_now - self._last_tick_ts) < self.rate_limit_sec:
                return None
            self._last_tick_ts = eff_now

        self.reset_legacy_vpn_verified_once(storage)
        self.reset_vpn_ref_bug_v074_once(storage)
        cleaned_v076 = self.cleanup_locked_roots_v076_once(storage)
        cleaned_dpi_primary = 0
        try:
            cleaned_dpi_primary = storage.cleanup_dpi_primary_direct_demotions(
                is_dpi_primary_domain,
                DEMOTION_SOURCE,
            )
            if cleaned_dpi_primary > 0:
                logger.info(
                    "AdaptiveDemotion: cleaned %d bogus direct auto_demotion rows on dpi_primary domains",
                    cleaned_dpi_primary,
                )
        except Exception:  # noqa: BLE001
            logger.debug("cleanup_dpi_primary_direct_demotions failed", exc_info=True)
        if (cleaned_v076 > 0 or cleaned_dpi_primary > 0) and callable(apply_configs_cb):
            apply_configs_cb()

        candidates = storage.list_demotion_candidates(
            min_bytes=BYTES_THRESHOLD,
            min_visits=VISITS_THRESHOLD,
            min_visit_bytes=MIN_VISIT_BYTES,
            now=eff_now,
            limit=20,
        )
        for cand in candidates:
            host = str(cand.get("host") or "")
            eligible, _ = self.is_eligible_for_demotion(host, storage, network_key, now=eff_now)
            if not eligible:
                continue
            return self.probe_and_demote_host(
                host,
                storage=storage,
                network_key=network_key,
                direct_probe_fn=direct_probe_fn,
                dpi_probe_fn=dpi_probe_fn,
                vpn_probe_fn=vpn_probe_fn,
                vpn_proxy_url=vpn_proxy_url,
                apply_configs_cb=apply_configs_cb,
                update_dpi_routes_cb=update_dpi_routes_cb,
                post_demote_cb=post_demote_cb,
                now=eff_now,
            )
        return None

    def schedule_tick_if_due(
        self,
        *,
        network_key: str,
        stack_mode: str,
        offload_enabled: bool,
        running: bool,
        direct_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        dpi_probe_fn: Callable[[str, str], dict[str, Any]] | None = None,
        vpn_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        vpn_proxy_url: str | None = None,
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
        post_demote_cb: Callable[[str, str, str], Any] | None = None,
    ) -> bool:
        """Spawn a non-blocking daemon thread to flush & run one demotion tick when due."""
        if not running or stack_mode != "hybrid" or not offload_enabled or not self.db_path:
            return False
        now = time.time()
        with self._lock:
            if self._tick_running:
                return False
            if self._last_tick_ts > 0.0 and (now - self._last_tick_ts) < self.rate_limit_sec:
                return False
            self._tick_running = True

        def _worker() -> None:
            try:
                st = Storage(self.db_path)  # type: ignore[arg-type]
                try:
                    self.flush_to_storage(st, force=False)
                    self.tick(
                        storage=st,
                        network_key=network_key,
                        stack_mode=stack_mode,
                        offload_enabled=offload_enabled,
                        running=running,
                        direct_probe_fn=direct_probe_fn,
                        dpi_probe_fn=dpi_probe_fn,
                        vpn_probe_fn=vpn_probe_fn,
                        vpn_proxy_url=vpn_proxy_url,
                        apply_configs_cb=apply_configs_cb,
                        update_dpi_routes_cb=update_dpi_routes_cb,
                        post_demote_cb=post_demote_cb,
                    )
                finally:
                    st.close()
            except Exception:  # noqa: BLE001
                logger.debug("AdaptiveDemotion tick failed", exc_info=True)
            finally:
                with self._lock:
                    self._tick_running = False

        threading.Thread(target=_worker, name="adaptive-demotion-tick", daemon=True).start()
        return True
