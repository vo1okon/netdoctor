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

from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.core.services import (
    get_ai_cluster_domains,
    get_geo_vpn_domains,
    get_multi_tenant_cdn_suffixes,
)
from netdoctor.core.strategy_ranker import StrategyRanker
from netdoctor.models import Decision, Protocol
from netdoctor.probes import is_waf_or_geo_403
from netdoctor.storage import Storage, normalize_domain_etld1

logger = logging.getLogger(__name__)

CLEAN_HTTP_STATUSES: frozenset[int] = frozenset({200, 204, 301, 302, 304, 307, 308})
BYTES_THRESHOLD: int = 5 * 1024 * 1024  # 5 MB
VISITS_THRESHOLD: int = 3
MIN_VISIT_BYTES: int = 256 * 1024  # 256 KB
VISIT_DEBOUNCE_SEC: float = 300.0  # 5 minutes
FLUSH_INTERVAL_SEC: float = 30.0
CANDIDATE_RATE_LIMIT_SEC: float = 20.0
COOLDOWN_SEC: float = 7 * 86400.0  # 7 days
DIRECT_MAX_LATENCY_MS: float = 1800.0
DPI_MAX_LATENCY_MS: float = 2200.0
DEMOTION_SOURCE: str = "auto_demotion"

SHARED_CLOUD_ROOTS: frozenset[str] = frozenset(
    {
        "cloudfront.net",
        "amazonaws.com",
        "googleapis.com",
        "googleusercontent.com",
        "akamaized.net",
        "fastly.net",
        "azureedge.net",
        "workers.dev",
        "pages.dev",
        "github.io",
        "vercel.app",
        "netlify.app",
    }
)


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
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    if clean in ("localhost", "local") or clean.endswith((".local", ".lan", ".internal", ".home.arpa")):
        return True
    return False


def _matches_suffix(host: str, suffixes: set[str] | frozenset[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes if s)


def _extract_clash_host(conn: dict[str, Any]) -> str:
    meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
    raw_host = meta.get("host") or conn.get("host") or meta.get("sniffHost") or ""
    return normalize_fqdn(str(raw_host))


def _is_vpn_select_only_conn(conn: dict[str, Any]) -> bool:
    """Return True strictly for connections routed via `vpn-select` (NOT `vpn-ai`, `direct`, or `dpi`)."""
    chains_low = [str(x).strip().lower() for x in (conn.get("chains") or []) if str(x).strip()]
    chains_joined = " ".join(chains_low)
    rule_low = str(conn.get("rule") or "").lower()
    payload_low = str(conn.get("rulePayload") or "").lower()

    # Never track AI, direct, or DPI connections.
    if (
        "vpn-ai" in chains_joined
        or "ai-proxy" in chains_joined
        or "ai-vpn" in chains_joined
        or "rs-ai" in rule_low
        or "rs-ai" in payload_low
    ):
        return False
    if any(tok in chains_joined for tok in ("direct", "dpi", "winws", "byedpi")):
        return False
    return any(tag in chains_low for tag in ("vpn-select", "vpn-auto"))


def _compute_root_domain(host: str) -> str:
    """Return eTLD+1 for non-shared hosts, or exact FQDN for shared cloud/CDN roots."""
    norm = normalize_fqdn(host)
    if not norm:
        return ""
    shared_all = SHARED_CLOUD_ROOTS | set(get_multi_tenant_cdn_suffixes())
    if _matches_suffix(norm, shared_all):
        return norm
    return normalize_domain_etld1(norm)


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


async def _default_direct_http_probe(host: str, *, timeout: float = 2.5) -> dict[str, Any]:
    """Perform a clean HTTPS GET probe for `host` directly without proxies."""
    url = f"https://{host}/"
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, read=timeout),
            follow_redirects=False,
            trust_env=False,
        ) as client:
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
                    if len(buf) >= 16384:
                        break
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                body_head = bytes(buf).decode("utf-8", errors="ignore")
                waf = is_waf_or_geo_403(status_code, body_head, loc)
                return {
                    "ok": (status_code in CLEAN_HTTP_STATUSES and not waf),
                    "status_code": status_code,
                    "latency_ms": elapsed_ms,
                    "is_waf_or_geo_403": waf,
                    "body_head": body_head,
                    "location": loc,
                    "timeout": False,
                }
    except httpx.TimeoutException:
        return {"ok": False, "status_code": None, "latency_ms": None, "timeout": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status_code": None, "latency_ms": None, "error": str(exc)[:120]}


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

    def record_clash_connections(
        self,
        connections: list[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> dict[str, dict[str, int]]:
        """Accumulate byte deltas and debounced visits for active `vpn-select` connections.

        Strictly ignores `vpn-ai`, `direct`, `dpi`, raw IPs, local hosts, and `rs-ai` domains.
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
            ranker = StrategyRanker(storage)
            ranked = ranker.rank_strategies(network_key, "general", all_strats)
            return list(ranked[:limit])
        except Exception:  # noqa: BLE001
            return all_strats[:limit]

    def probe_and_demote_host(
        self,
        host: str,
        *,
        storage: Storage,
        network_key: str,
        direct_probe_fn: Callable[[str], dict[str, Any]] | None = None,
        dpi_probe_fn: Callable[[str, str], dict[str, Any]] | None = None,
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Test a single FQDN bottom-up: Direct -> top-3 DPI strategies -> mark `vpn_verified` (7d)."""
        clean = normalize_fqdn(host)
        eff_now = float(now if now is not None else time.time())
        eligible, reason = self.is_eligible_for_demotion(clean, storage, network_key, now=eff_now)
        if not eligible:
            return {"host": clean, "action": "skipped", "reason": reason}

        # Step 1: Probe Direct
        try:
            if direct_probe_fn is not None:
                d_res = direct_probe_fn(clean)
            else:
                d_res = asyncio.run(_default_direct_http_probe(clean, timeout=2.5))
        except Exception as exc:  # noqa: BLE001
            d_res = {"ok": False, "error": str(exc)[:120]}

        if _is_clean_probe_result(d_res, max_latency_ms=DIRECT_MAX_LATENCY_MS):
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
            )
            storage.save_decision(dec, preserve_subdomain=True)
            storage.update_vpn_usage_status(
                clean,
                "demoted_direct",
                demoted_strategy_id=DEMOTION_SOURCE,
                last_probe_at=eff_now,
                cooldown_until=0.0,
                updated_at=eff_now,
            )
            if callable(apply_configs_cb):
                apply_configs_cb()
            logger.info("AdaptiveDemotion: %s demoted VPN -> Direct (%.0fms)", clean, lat)
            return {
                "host": clean,
                "action": "demoted_direct",
                "layer": "direct",
                "strategy_id": DEMOTION_SOURCE,
                "latency_ms": lat,
            }

        # Step 2: Probe top-3 DPI TLS strategies from StrategyRanker
        if dpi_probe_fn is not None:
            top_strats = self._get_top_dpi_strategies(storage, network_key, limit=3)
            for strat_id in top_strats:
                try:
                    p_res = dpi_probe_fn(clean, strat_id)
                except Exception:  # noqa: BLE001
                    p_res = {"ok": False}
                if _is_clean_probe_result(p_res, max_latency_ms=DPI_MAX_LATENCY_MS):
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
                    )
                    storage.save_decision(dec, preserve_subdomain=True)
                    storage.update_vpn_usage_status(
                        clean,
                        "demoted_dpi",
                        demoted_strategy_id=strat_id,
                        last_probe_at=eff_now,
                        cooldown_until=0.0,
                        updated_at=eff_now,
                    )
                    if callable(update_dpi_routes_cb):
                        update_dpi_routes_cb(clean, strat_id)
                    if callable(apply_configs_cb):
                        apply_configs_cb()
                    logger.info(
                        "AdaptiveDemotion: %s demoted VPN -> DPI (%s, %.0fms)",
                        clean,
                        strat_id,
                        lat,
                    )
                    return {
                        "host": clean,
                        "action": "demoted_dpi",
                        "layer": "dpi",
                        "strategy_id": strat_id,
                        "latency_ms": lat,
                    }

        # Step 3: Both Direct and DPI failed -> mark vpn_verified for 7 days
        cd_until = eff_now + self.cooldown_sec
        storage.update_vpn_usage_status(
            clean,
            "vpn_verified",
            demoted_strategy_id="",
            last_probe_at=eff_now,
            cooldown_until=cd_until,
            updated_at=eff_now,
        )
        logger.info("AdaptiveDemotion: %s marked vpn_verified (7d cooldown)", clean)
        return {
            "host": clean,
            "action": "vpn_verified",
            "cooldown_until": cd_until,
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
        )
        storage.save_decision(dec, preserve_subdomain=True)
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
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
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
                apply_configs_cb=apply_configs_cb,
                update_dpi_routes_cb=update_dpi_routes_cb,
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
        apply_configs_cb: Callable[[], Any] | None = None,
        update_dpi_routes_cb: Callable[[str, str], Any] | None = None,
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
                        apply_configs_cb=apply_configs_cb,
                        update_dpi_routes_cb=update_dpi_routes_cb,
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
