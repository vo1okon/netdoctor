"""Expert mode API routes: routing config, monitor (sites/connections/logs), DNS overview, DPI reset."""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any, Mapping

import httpx
from fastapi import APIRouter, HTTPException, Query, Request

from netdoctor.api.routes_core import _clean_domain_input
from netdoctor.api.schemas import (
    ActionResult,
    DnsAutoPickRequest,
    DnsAutoPickResponse,
    DnsBenchmarkRequest,
    DnsConfigPatchRequest,
    DnsOverviewResponse,
    DnsProviderItem,
    DomainLastCheck,
    DpiFamilyStrategyPatchRequest,
    DpiStatItem,
    DpiStrategiesInfo,
    DpiStrategyOption,
    MonitorConnectionItem,
    MonitorConnectionsResponse,
    MonitorLogLine,
    MonitorLogsDirResponse,
    MonitorLogsResponse,
    MonitorSiteAutopickResponse,
    MonitorSiteDetailsResponse,
    MonitorSiteItem,
    MonitorSiteProbeResponse,
    MonitorSitesMaintenanceRequest,
    MonitorSitesResponse,
    MonitorSiteUpdateRequest,
    RoutingConfigPatchRequest,
    RoutingConfigResponse,
)
from netdoctor.clash_api import classify_clash_connection
from netdoctor.core.domain_utils import LAYER_RU_MAP, is_ip_address, lookup_dpi_slot
from netdoctor.core.geo_region import normalize_country_code
from netdoctor.core.domain_utils import (
    is_ip_address,
    lookup_domain_suffix_value,
    lookup_dpi_slot_match,
    normalize_host,
)
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.config_gen import bump_dpi_routes_ver_atomic
from netdoctor.core.services import (
    get_ai_cluster_domains,
    get_direct_cdn_domains,
    get_domain_group,
    get_domains_for_strategy_family,
    get_locked_session_roots,
    load_service_catalog,
)
from netdoctor.models import Decision, Protocol, parse_iso_utc
from netdoctor.orchestrators import is_filtered_dns_server, is_smartdns_server
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ERROR_RE = re.compile(r"\b(error|err|fatal|panic|crit|critical|exception|traceback)\b", re.IGNORECASE)
_WARN_RE = re.compile(r"\b(warn|warning)\b", re.IGNORECASE)

_LOG_WHITELIST: dict[str, str] = {
    "netdoctor": "netdoctor.log",
    "sing-box": "sing-box.log",
    "xray": "xray.log",
    "winws2-tcp": "winws2-tcp.log",
    "winws2-udp": "winws2-udp.log",
}

_TOP_DNS_IDS: tuple[str, ...] = (
    "cloudflare",
    "quad9",
    "google",
    "adguard",
    "controld_free",
    "controld_adblock",
)


_NON_DPI_STRATEGY_IDS: frozenset[str] = frozenset(
    {"direct", "vpn-select", "vpn-ai", "quic_fallback_tcp"}
)

_DISCORD_DOMAINS: tuple[str, ...] = (
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "gateway.discord.gg",
)


def _list_available_tls_strategies(st: Storage) -> list[DpiStrategyOption]:
    pool = list(st.get_strategies(protocol=Protocol.TLS) or [])
    if not pool:
        pool = [s for s in DEFAULT_STRATEGIES if getattr(s, "protocol", None) == Protocol.TLS]
    out: list[DpiStrategyOption] = []
    seen: set[str] = set()
    for s in pool:
        sid = str(getattr(s, "id", "") or "").strip()
        if not sid or sid in seen or sid in _NON_DPI_STRATEGY_IDS:
            continue
        if not getattr(s, "args_template", None):
            continue
        seen.add(sid)
        out.append(DpiStrategyOption(id=sid, name=str(getattr(s, "name", "") or sid)))
    return out


def _domains_for_dpi_family(family: str) -> tuple[str, ...]:
    if family == "discord":
        return _DISCORD_DOMAINS
    if family == "cloudflare":
        cf_doms = [d for d in get_domains_for_strategy_family("cloudflare") if "discord" not in d]
        return tuple(dict.fromkeys([*cf_doms, "cloudflare.com"]))
    if family == "video":
        return tuple(get_domains_for_strategy_family("video"))
    return tuple(get_domains_for_strategy_family("general"))


def build_dpi_strategies_info(
    engine: Any,
    *,
    st: Storage | None = None,
    net_key: str | None = None,
) -> DpiStrategiesInfo:
    own_st = st is None
    store = st if st is not None else Storage(engine.db_path)
    try:
        nk = net_key if net_key is not None else engine._resolve_network_info(store)[0]
        prof = store.get_network_profile(nk) or {}
        raw_by_fam = {
            str(k).strip().lower(): str(v).strip()
            for k, v in dict(prof.get("best_tls_by_family") or {}).items()
            if str(k).strip() and str(v).strip()
        }
        tls_decs: dict[str, str] = {}
        for d in store.get_decisions(nk, active_only=True):
            if (
                d.protocol == Protocol.TLS
                and getattr(d, "layer", "") == "dpi"
                and getattr(d, "strategy_id", "")
                and d.domain
            ):
                tls_decs[d.domain.strip().lower()] = str(d.strategy_id).strip()
        default_strat = str(
            prof.get("best_tls_strategy")
            or raw_by_fam.get("general")
            or ""
        ).strip()
        by_family = {
            "video": (
                raw_by_fam.get("video")
                or tls_decs.get("googlevideo.com")
                or tls_decs.get("youtube.com")
                or default_strat
            ),
            "discord": (
                raw_by_fam.get("discord")
                or tls_decs.get("discord.com")
                or raw_by_fam.get("cloudflare")
                or default_strat
            ),
            "cloudflare": (
                raw_by_fam.get("cloudflare")
                or tls_decs.get("cloudflare.com")
                or default_strat
            ),
            "general": raw_by_fam.get("general") or default_strat,
        }
        available = _list_available_tls_strategies(store)
    finally:
        if own_st:
            store.close()
    return DpiStrategiesInfo(
        network_key=nk,
        default_strategy=default_strat,
        by_family=by_family,
        available=available,
    )


def _read_routing_config(engine: Any) -> RoutingConfigResponse:
    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        net_key, _, _, _ = engine._resolve_network_info(st)
        def_pol = pe.get_default_policy()
        stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"

        if stack_mode == "dpi_only":
            dpi_def_raw = (st.get_setting("dpi_only_default_route", "") or "").strip().lower()
            default_route = "direct" if dpi_def_raw == "direct" else "dpi"
        else:
            default_route = def_pol.action if def_pol.action in ("vpn", "dpi", "direct") else "vpn"

        auto_esc_raw = st.get_setting("routing_auto_escalate", "").strip().lower()
        if auto_esc_raw in ("full", "dpi_only", "off"):
            auto_escalate = auto_esc_raw
        else:
            auto_heal = engine.get_auto_heal_enabled(st)
            if not auto_heal:
                auto_escalate = "off"
            elif def_pol.auto_escalate:
                auto_escalate = "full"
            else:
                auto_escalate = "dpi_only"

        offload_bool_raw = st.get_setting("routing_offload_enabled", "").strip().lower()
        if offload_bool_raw:
            offload_enabled = offload_bool_raw not in ("0", "false", "no", "off")
        else:
            offload_mode_raw = st.get_setting("routing_offload_mode", "auto").strip().lower()
            offload_enabled = offload_mode_raw != "off"

        ai_raw = st.get_setting("routing_ai_route", "vpn_main").strip().lower()
        if ai_raw == "vpn_ai":
            ai_route = "vpn_main"
        elif ai_raw in ("vpn_main", "smartdns", "direct"):
            ai_route = ai_raw
        else:
            ai_route = "vpn_main" if stack_mode == "hybrid" else "smartdns"

        local_cc = engine.geo_region.get_local_country_setting(st)
        detected_cc = engine.geo_region.get_effective_country(net_key, storage=st)

        cdn_raw = st.get_setting("routing_cdn_games_direct", "1").strip().lower()
        cdn_games_direct = cdn_raw not in ("0", "false", "no", "off")

        geo_raw = st.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
        geo_services_mode = geo_raw if geo_raw in ("auto_region", "always_vpn", "direct") else "auto_region"

        tg_raw = st.get_setting("routing_telegram_route", "").strip().lower()
        if tg_raw == "dpi":
            telegram_route = "ws_proxy"
        elif tg_raw in ("ws_proxy", "vpn", "direct"):
            telegram_route = tg_raw
        else:
            tg_mode = engine.get_telegram_mode(st)
            telegram_route = "ws_proxy" if tg_mode == "mtproto" else "vpn"

        quic_raw = st.get_setting("routing_quic_policy", "reject").strip().lower()
        quic_policy = quic_raw if quic_raw in ("reject", "allow") else "reject"
        dpi_strategies = build_dpi_strategies_info(engine, st=st, net_key=net_key)
    finally:
        st.close()

    return RoutingConfigResponse(
        default_route=default_route,  # type: ignore[arg-type]
        stack_mode=stack_mode,  # type: ignore[arg-type]
        auto_escalate=auto_escalate,  # type: ignore[arg-type]
        offload_enabled=offload_enabled,
        ai_route=ai_route,  # type: ignore[arg-type]
        local_country=local_cc,
        detected_country=detected_cc.upper() if detected_cc else None,
        cdn_games_direct=cdn_games_direct,
        geo_services_mode=geo_services_mode,  # type: ignore[arg-type]
        telegram_route=telegram_route,  # type: ignore[arg-type]
        quic_policy=quic_policy,  # type: ignore[arg-type]
        dpi_strategies=dpi_strategies,
    )


def _apply_routing_config(engine: Any, body: RoutingConfigPatchRequest) -> RoutingConfigResponse:
    tg_mode_to_set: str | None = None
    auto_heal_to_set: bool | None = None

    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"

        if stack_mode == "dpi_only":
            if body.default_route == "vpn":
                raise ValueError("Нельзя выбрать маршрут по умолчанию VPN в режиме Без VPN (dpi_only)")
            if body.auto_escalate == "full":
                raise ValueError("Эскалация в VPN недоступна в режиме Без VPN (dpi_only)")
            if body.default_route is not None:
                st.set_setting("dpi_only_default_route", body.default_route)
            if body.auto_escalate is not None:
                st.set_setting("routing_auto_escalate", body.auto_escalate)
                auto_heal_to_set = body.auto_escalate == "dpi_only"
        else:
            cur_def = pe.get_default_policy()
            new_def_action = body.default_route or cur_def.action
            new_auto_esc_flag = cur_def.auto_escalate

            if body.auto_escalate is not None:
                st.set_setting("routing_auto_escalate", body.auto_escalate)
                if body.auto_escalate == "full":
                    auto_heal_to_set = True
                    new_auto_esc_flag = True
                elif body.auto_escalate == "dpi_only":
                    auto_heal_to_set = True
                    new_auto_esc_flag = False
                else:
                    auto_heal_to_set = False
                    new_auto_esc_flag = False

            if body.default_route is not None or body.auto_escalate is not None:
                pe.set_default_policy(new_def_action, auto_escalate=new_auto_esc_flag)

        if body.offload_enabled is not None:
            st.set_setting("routing_offload_enabled", "1" if body.offload_enabled else "0")
            st.set_setting("routing_offload_mode", "auto" if body.offload_enabled else "off")

        if body.ai_route is not None:
            norm_ai_route = "vpn_main" if body.ai_route == "vpn_ai" else body.ai_route
            st.set_setting("routing_ai_route", norm_ai_route)

        if body.local_country is not None:
            raw_cc = body.local_country.strip().lower()
            if raw_cc in ("auto", "off"):
                val = raw_cc
            else:
                norm = normalize_country_code(raw_cc)
                if not norm:
                    raise ValueError(f"Некорректный код страны: {body.local_country!r}")
                val = norm
            st.set_setting("local_country", val)

        if body.cdn_games_direct is not None:
            st.set_setting("routing_cdn_games_direct", "1" if body.cdn_games_direct else "0")

        if body.geo_services_mode is not None:
            st.set_setting("routing_geo_services_mode", body.geo_services_mode)

        if body.telegram_route is not None:
            st.set_setting("routing_telegram_route", body.telegram_route)
            tg_mode_to_set = "mtproto" if body.telegram_route == "ws_proxy" else "transparent"

        if body.quic_policy is not None:
            st.set_setting("routing_quic_policy", body.quic_policy)
    finally:
        st.close()

    if auto_heal_to_set is not None:
        try:
            engine.set_auto_heal_enabled(auto_heal_to_set)
        except Exception:  # noqa: BLE001
            pass

    if tg_mode_to_set is not None:
        try:
            engine.set_telegram_mode(tg_mode_to_set)
        except Exception:  # noqa: BLE001
            pass

    try:
        engine.trigger_apply_configs()
    except Exception:  # noqa: BLE001
        pass

    try:
        clash_api = getattr(engine, "clash_api", None)
        close_all = getattr(clash_api, "close_all_connections_sync", None) if clash_api is not None else None
        if callable(close_all):
            close_all()
    except Exception:  # noqa: BLE001
        pass

    try:
        engine.flush_windows_dns_cache()
    except Exception:  # noqa: BLE001
        pass

    return _read_routing_config(engine)


def build_block_picture(
    stage: str = "",
    error: str = "",
    verdicts: Any = (),
    *,
    has_problem: bool = False,
    status: str = "active",
    effective_layer: str = "",
) -> tuple[str, str, str]:
    """Map technical stage/error/verdicts to (diagnosis, short_label, block_picture)."""
    st_low = str(stage or "").strip().lower()
    err_low = str(error or "").strip().lower()
    verdicts_txt = " ".join(str(v).lower() for v in (verdicts or ()))
    combined = f"{st_low} {err_low} {verdicts_txt}"
    status_low = str(status or "active").strip().lower()

    if status_low == "offloaded" and not has_problem:
        return "offloaded", "DPI Offload", ""
    if has_problem:
        if any(k in combined for k in ("stall_16kb", "16kb", "throttle")):
            return "stalled", "Обрыв ~16 КБ", "Обрыв по объёму (~16 КБ ТСПУ)"
        if any(k in combined for k in ("0b_stall", "stalled")):
            return "stalled", "Зависает · ↓ 0 B", "Зависание после рукопожатия (↓ 0 Б)"
        if any(k in combined for k in ("ip_block", "syn_timeout", "syn_sent", "needs_vpn")):
            return "ip_block", "Блок по IP", "Блокировка по IP — нужен VPN"
        if any(
            k in combined
            for k in (
                "dns_stub",
                "cert_mismatch",
                "russian_trusted_ca",
                "isp_stub_cert",
                "dns_poison",
                "dns",
                "nxdomain",
                "poison",
                "spoof",
                "resolve",
            )
        ):
            return "dns_poison", "Заглушка DNS / TLS", "Заглушка DNS / чужой сертификат"
        if any(
            k in combined
            for k in ("sni_dpi", "dpi_rst", "rst", "reset", "connectionreset", "dpi", "tspu", "eof")
        ):
            return "dpi_rst", "Сброс по SNI", "Сброс по SNI (ТСПУ)"
        if any(
            k in combined
            for k in (
                "geo_403",
                "geo_block",
                "403",
                "forbidden",
                "geo",
                "unavailable_for_legal",
                "unavailable in your region",
                "451",
            )
        ):
            return "geo_403", "Геоблок (403)", "Ограничение по региону (Geo 403)"
        if any(k in combined for k in ("timeout", "timed out", "deadline")):
            return "timeout", "Таймаут", "Превышено время ожидания"
        return "timeout", "Сбой", "Неопределённый сбой соединения"
    if any(k in verdicts_txt for k in ("ip_block", "syn_timeout", "needs_vpn")):
        return "ip_block", "Блок по IP", "Блокировка по IP — нужен VPN"
    if any(k in verdicts_txt for k in ("geo", "403")) and str(effective_layer or "") == "vpn":
        return "geo_403", "Геоблок (403)", "Ограничение по региону (Geo 403)"
    return "ok", "OK", ""


def _classify_site_diagnosis_with_picture(row: dict[str, Any]) -> tuple[str, str, bool, str]:
    status = str(row.get("status") or "active").strip().lower()
    fails = int(row.get("consecutive_fails") or 0)
    last_ok = row.get("last_test_ok")
    last_stage = str(row.get("last_test_stage") or "").strip()
    last_err = str(row.get("last_test_error") or "").strip()
    verdicts_raw = row.get("verdicts") or []
    has_problem = (fails > 0) or (last_ok is False) or status in ("failed", "error", "stale", "degraded")
    diag, diag_label, block_pic = build_block_picture(
        stage=last_stage,
        error=last_err,
        verdicts=verdicts_raw,
        has_problem=has_problem,
        status=status,
        effective_layer=str(row.get("effective_layer") or ""),
    )
    if has_problem and fails == 0 and diag == "timeout" and diag_label == "Сбой":
        diag = "unknown"
        diag_label = "Неизвестно"
    return diag, diag_label, has_problem, block_pic


def _classify_site_diagnosis(row: dict[str, Any]) -> tuple[str, str, bool]:
    diag, diag_label, has_problem, _block_pic = _classify_site_diagnosis_with_picture(row)
    return diag, diag_label, has_problem


def _classify_probe_error(err: str, status_code: int | None) -> tuple[bool, str, str]:
    low = (err or "").lower()
    if status_code is not None:
        if status_code in (403, 451):
            return False, "geo_403", "Geo 403"
        if 200 <= status_code < 500:
            return True, "ok", "OK"
        return False, "unknown", f"HTTP {status_code}"
    if any(k in low for k in ("rst", "reset", "eof", "ssl", "tls")):
        return False, "dpi_rst", "ТСПУ / RST"
    if any(k in low for k in ("timeout", "timed out")):
        return False, "timeout", "Timeout"
    if any(k in low for k in ("getaddrinfo", "name or service", "dns", "nodename")):
        return False, "dns_poison", "DNS сбой"
    return False, "unknown", "Ошибка"


def _matches_domain_suffix(domain: str, suffixes: set[str] | frozenset[str]) -> bool:
    if not domain or not suffixes:
        return False
    return any(domain == s or domain.endswith("." + s) for s in suffixes if s)


def _parse_ts_safe(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        dt = parse_iso_utc(raw)
        if dt is None:
            return None
        ts = float(dt.timestamp())
        return ts if ts > 0.0 else None
    except Exception:  # noqa: BLE001
        return None


def _is_engine_default_on_dpi(engine: Any) -> bool:
    st_d = Storage(engine.db_path)
    try:
        if hasattr(engine, "_is_default_on_dpi"):
            return bool(engine._is_default_on_dpi(st_d))
        sm = st_d.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        if sm == "dpi_only":
            return (st_d.get_setting("dpi_only_default_route", "") or "").strip().lower() != "direct"
        return False
    except Exception:  # noqa: BLE001
        return False
    finally:
        st_d.close()


def _load_dpi_maps(engine: Any, *, default_on_dpi: bool = False) -> tuple[dict[str, int], dict[int, str]]:
    dpi_map = getattr(engine, "_dpi_routes_cache", None)
    if not dpi_map and hasattr(engine, "_read_current_dpi_routes_map"):
        try:
            dpi_map = engine._read_current_dpi_routes_map()[0]
        except Exception:  # noqa: BLE001
            dpi_map = {}
    dpi_map = dict(dpi_map or {})
    pal = getattr(engine, "_dpi_palette_index", None) or {}
    if not pal:
        try:
            from netdoctor.config_gen import build_dpi_palette

            st_p = Storage(engine.db_path)
            try:
                nk = engine._resolve_network_info(st_p)[0]
                prof = st_p.get_network_profile(nk) or {}
                strats = {s.id: s for s in st_p.get_strategies()}
                _, pal = build_dpi_palette(
                    strats,
                    isp_best_tls=str(prof.get("best_tls_strategy") or "").strip() or None,
                    start_index=1 if default_on_dpi else 2,
                )
            finally:
                st_p.close()
        except Exception:  # noqa: BLE001
            pal = {}
    slot_to_sid = {int(slot): str(sid) for sid, slot in pal.items() if isinstance(slot, int) and int(slot) > 0}
    return dpi_map, slot_to_sid


def _resolve_dpi_strategy_for_host(
    host: str,
    dpi_map: dict[str, int],
    slot_to_sid: dict[int, str],
    by_domain: dict[str, MonitorSiteItem],
    *,
    default_on_dpi: bool = False,
) -> tuple[str | None, bool]:
    matched = lookup_dpi_slot_match(host, dpi_map)
    if matched is not None:
        _, slot = matched
        if slot == 0:
            return None, False
        sid = slot_to_sid.get(slot)
        if sid:
            return sid, False
    parent_match = lookup_domain_suffix_value(host, by_domain)
    if parent_match is not None:
        parent_item = parent_match[1]
        if parent_item.effective_layer == "dpi" and parent_item.strategy_id:
            return parent_item.strategy_id, (parent_item.source == "default_dpi")
    if default_on_dpi and host and not is_ip_address(host) and not host.endswith(
        (".local", ".localhost", ".lan", ".internal", ".home.arpa", ".in-addr.arpa", ".ip6.arpa")
    ):
        return (slot_to_sid.get(1) or "dpi"), True
    return None, False


def _detect_stalled_hosts(
    raw_conns: list[dict[str, Any]],
    *,
    min_upload_bytes: int = 512,
    min_age_sec: float = 3.0,
) -> set[str]:
    now_ts = time.time()
    stalled: set[str] = set()
    healthy: set[str] = set()
    for c in raw_conns:
        if not isinstance(c, dict):
            continue
        host = normalize_host(c.get("domain") or c.get("host") or c.get("matched_domain") or "")
        if not host or host == "—":
            continue
        try:
            up_b = int(c.get("upload_bytes") if c.get("upload_bytes") is not None else (c.get("upload") or 0))
            dn_b = int(c.get("download_bytes") if c.get("download_bytes") is not None else (c.get("download") or 0))
        except (TypeError, ValueError):
            continue
        if dn_b > 0:
            healthy.add(host)
            continue
        if up_b <= min_upload_bytes:
            continue
        age_sec: float | None = None
        if isinstance(c.get("age_sec"), (int, float)):
            age_sec = float(c["age_sec"])
        elif c.get("start"):
            dt = parse_iso_utc(str(c.get("start")))
            if dt is not None:
                age_sec = max(0.0, now_ts - dt.timestamp())
        is_closed = bool(c.get("closed"))
        if is_closed or (age_sec is not None and age_sec >= min_age_sec) or (age_sec is None and up_b >= 1536):
            stalled.add(host)
    return stalled - healthy


def _list_monitor_sites(
    engine: Any,
    q: str,
    layer: str,
    limit: int,
    problems_only: bool = False,
    sort: str = "recent",
    host_last_seen: dict[str, float] | None = None,
    host_session_bytes: dict[str, int] | None = None,
    include_catalog: bool = False,
    host_last_layer: dict[str, str] | None = None,
) -> MonitorSitesResponse:
    rows = engine.get_domain_rows()
    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        pols = pe.list_policies(scope="domain", enabled_only=True)
        usage_map = st.get_vpn_usage_map()
        stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        ai_route = st.get_setting("routing_ai_route", "vpn_ai").strip().lower() or "vpn_ai"
    finally:
        st.close()

    is_dpi_only = stack_mode == "dpi_only"
    default_on_dpi = _is_engine_default_on_dpi(engine)
    dpi_map, slot_to_sid = _load_dpi_maps(engine, default_on_dpi=default_on_dpi)
    stalled_hosts: set[str] = set()
    try:
        snap_s = engine.get_connections_snapshot(include_live=True)
        stalled_hosts = _detect_stalled_hosts(snap_s.get("active_connections") or [])
    except Exception:  # noqa: BLE001
        stalled_hosts = set()
    catalog = load_service_catalog()
    ai_domains = set(get_ai_cluster_domains())
    ai_roots: set[str] = set()
    if not is_dpi_only and ai_route == "vpn_ai":
        locked = get_locked_session_roots(catalog, ai_route_active=True)
        ai_roots = {r for r, kind in locked.items() if kind == "ai"}
    ai_match_set = ai_domains | ai_roots
    direct_cdn_set = {str(d).strip().lower().rstrip(".") for d in get_direct_cdn_domains() if str(d).strip()}
    last_seen_map = host_last_seen or {}
    session_bytes_map = host_session_bytes or {}
    last_layer_map = host_last_layer or {}
    unvisited_catalog_domains: set[str] = set()

    def _compute_last_seen(
        dom: str,
        updated_at_iso: str,
        u_row: dict[str, Any] | None,
        *,
        decision_source: str = "runtime",
    ) -> float | None:
        cands: list[float] = []
        ls_mem = last_seen_map.get(dom)
        if isinstance(ls_mem, (int, float)) and ls_mem > 0.0:
            cands.append(float(ls_mem))
        if u_row:
            u_upd = u_row.get("updated_at")
            if isinstance(u_upd, (int, float)) and u_upd > 0.0:
                cands.append(float(u_upd))
            u_vis = u_row.get("last_visit_at")
            if isinstance(u_vis, (int, float)) and u_vis > 0.0:
                cands.append(float(u_vis))
        if decision_source != "calibration":
            ts_iso = _parse_ts_safe(updated_at_iso)
            if ts_iso is not None:
                cands.append(ts_iso)
        return max(cands) if cands else None

    by_domain: dict[str, MonitorSiteItem] = {}
    for r in rows:
        dom = str(r.get("domain") or "").strip().lower()
        if not dom:
            continue
        eff_layer = str(r.get("effective_layer") or r.get("layer") or "direct").strip().lower()
        r_strat = str(r["strategy_id"]) if r.get("strategy_id") else None
        r_strat_low = str(r_strat or "").strip().lower()
        r_rule_low = " ".join(
            str(r.get(k) or "").lower()
            for k in ("rule", "rule_display", "clash_rule", "clash_rule_payload")
        )
        r_pinned = bool(r.get("pinned"))
        if eff_layer == "ai":
            eff_layer = "vpn"
        if r_strat_low == "vpn-ai":
            r_strat = "vpn-select"
            r_strat_low = "vpn-select"
        if "rs-ai" in r_rule_low and eff_layer != "dpi":
            eff_layer = "vpn"
            if not r_strat:
                r_strat = "vpn-select"
        ttfb = r.get("ttfb_ms")
        diag, diag_label, has_problem, block_pic = _classify_site_diagnosis_with_picture(r)
        u_row = usage_map.get(dom)
        u_status = str(u_row.get("status") or "") if u_row else ""
        is_demoted_row = u_status in ("demoted_direct", "demoted_dpi") or r_strat_low == "auto_demotion"
        if r_pinned:
            item_source: str | None = "manual"
            item_source_label: str | None = "Вручную"
        elif is_demoted_row:
            item_source = "auto_demotion"
            item_source_label = "Авто-разгрузка"
        elif u_status == "vpn_verified":
            item_source = "vpn_verified"
            item_source_label = "Проверено: VPN"
        else:
            item_source = None
            item_source_label = None
        sess_b = int(session_bytes_map.get(dom, 0))
        vpn_b = int(u_row.get("vpn_bytes_total") or 0) if u_row else 0
        eff_traffic = max(sess_b, vpn_b)
        item_traffic_bytes = eff_traffic if eff_traffic > 0 else None
        item_vpn_bytes = eff_traffic if eff_traffic > 0 else (vpn_b if u_row else None)
        upd_iso = str(r.get("updated_at") or "")
        grp_key, grp_label = get_domain_group(dom, catalog)
        dec_source = str(r.get("source") or "runtime").strip().lower() or "runtime"
        last_seen_val = _compute_last_seen(dom, upd_iso, u_row, decision_source=dec_source)
        if (
            not r_pinned
            and dec_source in ("calibration", "catalog", "policy")
            and last_seen_val is None
            and eff_traffic == 0
        ):
            unvisited_catalog_domains.add(dom)
        by_domain[dom] = MonitorSiteItem(
            domain=dom,
            effective_layer=eff_layer,
            strategy_id=r_strat,
            status=str(r.get("status") or "active"),
            pinned=r_pinned,
            ttfb_ms=round(float(ttfb), 1) if isinstance(ttfb, (int, float)) else None,
            consecutive_fails=int(r.get("consecutive_fails") or 0),
            updated_at=upd_iso,
            diagnosis=diag,  # type: ignore[arg-type]
            diagnosis_label=diag_label,
            block_picture=block_pic,
            has_problem=has_problem,
            source=item_source,
            source_label=item_source_label,
            vpn_bytes_total=item_vpn_bytes,
            traffic_bytes=item_traffic_bytes,
            group_key=grp_key,
            group_label=grp_label,
            last_seen_at=last_seen_val,
        )

    for p in pols:
        dom = str(p.target or "").strip().lower()
        if not dom:
            continue
        p_action = str(p.action or "direct").strip().lower()
        p_strat = str(p.meta["strategy_id"]) if p.meta.get("strategy_id") else None
        if p_action == "ai":
            p_action = "vpn"
        if p_strat == "vpn-ai":
            p_strat = "vpn-select"
        existing = by_domain.get(dom)
        p_upd = str(p.updated_at or "")
        u_row = usage_map.get(dom)
        sess_b = int(session_bytes_map.get(dom, 0))
        vpn_b = int(u_row.get("vpn_bytes_total") or 0) if u_row else 0
        eff_traffic = max(sess_b, vpn_b)
        p_traffic_bytes = eff_traffic if eff_traffic > 0 else None
        p_vpn_bytes = eff_traffic if eff_traffic > 0 else (vpn_b if u_row else None)
        p_src_low = str(p.source or "").strip().lower()
        if existing is None:
            grp_key, grp_label = get_domain_group(dom, catalog)
            p_last_seen = _compute_last_seen(
                dom,
                p_upd,
                u_row,
                decision_source=("catalog" if p_src_low != "user" else "user"),
            )
            if p_src_low != "user" and p_last_seen is None and eff_traffic == 0:
                unvisited_catalog_domains.add(dom)
            by_domain[dom] = MonitorSiteItem(
                domain=dom,
                effective_layer=p_action,
                strategy_id=p_strat,
                status="pinned" if p.source == "user" else "active",
                pinned=(p.source == "user"),
                ttfb_ms=None,
                consecutive_fails=0,
                updated_at=p_upd,
                diagnosis="ok",
                diagnosis_label="OK",
                has_problem=False,
                source="manual" if p.source == "user" else None,
                source_label="Вручную" if p.source == "user" else None,
                vpn_bytes_total=p_vpn_bytes,
                traffic_bytes=p_traffic_bytes,
                group_key=grp_key,
                group_label=grp_label,
                last_seen_at=p_last_seen,
            )
        elif p.source == "user":
            unvisited_catalog_domains.discard(dom)
            eff_upd = p_upd or existing.updated_at or ""
            by_domain[dom] = existing.model_copy(
                update={
                    "effective_layer": p_action or existing.effective_layer,
                    "pinned": True,
                    "status": "pinned",
                    "updated_at": eff_upd,
                    "strategy_id": p_strat if p_strat else existing.strategy_id,
                    "source": "manual",
                    "source_label": "Вручную",
                    "vpn_bytes_total": p_vpn_bytes,
                    "traffic_bytes": p_traffic_bytes,
                    "last_seen_at": _compute_last_seen(dom, eff_upd, u_row, decision_source="user"),
                }
            )

    # Surface real visited hosts from domain_vpn_usage / host_last_seen / host_session_bytes
    # even when no row exists in `decisions` (clean DBs & migrated v0.7.x DBs).
    observed_hosts: set[str] = set()
    for u_host, u_rec in usage_map.items():
        if not isinstance(u_rec, dict):
            continue
        if (
            int(u_rec.get("vpn_bytes_total") or 0) > 0
            or float(u_rec.get("last_visit_at") or 0.0) > 0.0
            or float(u_rec.get("updated_at") or 0.0) > 0.0
        ):
            observed_hosts.add(str(u_host or "").strip().lower().rstrip("."))
    for ls_host in last_seen_map:
        observed_hosts.add(str(ls_host or "").strip().lower().rstrip("."))
    for sb_host, sb_val in session_bytes_map.items():
        if int(sb_val or 0) > 0:
            observed_hosts.add(str(sb_host or "").strip().lower().rstrip("."))

    for dom in observed_hosts:
        if not dom or dom == "—" or dom in by_domain:
            continue
        if is_ip_address(dom) or dom.endswith((".local", ".localhost", ".in-addr.arpa", ".ip6.arpa")):
            continue
        u_row = usage_map.get(dom)
        u_status = str(u_row.get("status") or "") if u_row else ""
        sess_b = int(session_bytes_map.get(dom, 0))
        vpn_b = int(u_row.get("vpn_bytes_total") or 0) if u_row else 0
        eff_traffic = max(sess_b, vpn_b)
        is_direct_cdn = _matches_domain_suffix(dom, direct_cdn_set)
        if u_status == "demoted_direct":
            eff_layer = "direct"
            item_source: str | None = "auto_demotion"
            item_source_label: str | None = "Авто-разгрузка"
            strat_id: str | None = "auto_demotion"
        elif u_status == "demoted_dpi":
            eff_layer = "dpi"
            item_source = "auto_demotion"
            item_source_label = "Авто-разгрузка"
            strat_id = str(u_row.get("demoted_strategy_id") or "") or "dpi" if u_row else "dpi"
        elif dom in last_layer_map:
            eff_layer = str(last_layer_map[dom] or "direct").strip().lower() or "direct"
            item_source = "vpn_verified" if u_status == "vpn_verified" else None
            item_source_label = "Проверено: VPN" if u_status == "vpn_verified" else None
            if eff_layer == "dpi":
                strat_id, is_def_dpi = _resolve_dpi_strategy_for_host(
                    dom, dpi_map, slot_to_sid, by_domain, default_on_dpi=default_on_dpi
                )
                if is_def_dpi and item_source is None:
                    item_source = "default_dpi"
                    item_source_label = "Авто · DPI по умолчанию"
            elif eff_layer == "direct":
                strat_id, is_def_dpi = _resolve_dpi_strategy_for_host(
                    dom, dpi_map, slot_to_sid, by_domain, default_on_dpi=default_on_dpi
                )
                if strat_id:
                    eff_layer = "dpi"
                    if is_def_dpi and item_source is None:
                        item_source = "default_dpi"
                        item_source_label = "Авто · DPI по умолчанию"
            else:
                strat_id = None
        elif u_row:
            eff_layer = "vpn"
            strat_id = "vpn-select"
            item_source = "vpn_verified" if u_status == "vpn_verified" else None
            item_source_label = "Проверено: VPN" if u_status == "vpn_verified" else None
        else:
            strat_id, is_def_dpi = _resolve_dpi_strategy_for_host(
                dom, dpi_map, slot_to_sid, by_domain, default_on_dpi=default_on_dpi
            )
            if strat_id:
                eff_layer = "dpi"
                if is_def_dpi:
                    item_source = "default_dpi"
                    item_source_label = "Авто · DPI по умолчанию"
                else:
                    item_source = None
                    item_source_label = None
            else:
                eff_layer = "direct"
                item_source = None
                item_source_label = None
        is_stalled = dom in stalled_hosts
        diag = "stalled" if is_stalled else "ok"
        diag_label = "Зависает · ↓ 0 B" if is_stalled else "OK"
        block_pic = "Зависание после рукопожатия (↓ 0 Б)" if is_stalled else ""
        last_seen_val = _compute_last_seen(dom, "", u_row, decision_source="runtime")
        grp_key, grp_label = get_domain_group(dom, catalog)
        by_domain[dom] = MonitorSiteItem(
            domain=dom,
            effective_layer=eff_layer,
            strategy_id=strat_id,
            status="active",
            pinned=False,
            ttfb_ms=None,
            consecutive_fails=0,
            updated_at="",
            diagnosis=diag,  # type: ignore[arg-type]
            diagnosis_label=diag_label,
            block_picture=block_pic,
            has_problem=is_stalled,
            source=item_source,
            source_label=item_source_label,
            vpn_bytes_total=(eff_traffic if eff_traffic > 0 else (vpn_b if u_row else None)),
            traffic_bytes=(eff_traffic if eff_traffic > 0 else None),
            group_key=grp_key,
            group_label=grp_label,
            last_seen_at=last_seen_val,
        )

    clean_q = q.strip().lower()
    clean_layer = layer.strip().lower()
    items = list(by_domain.values())
    if not include_catalog and unvisited_catalog_domains:
        items = [it for it in items if it.domain not in unvisited_catalog_domains]
    if is_dpi_only:
        items = [
            it
            for it in items
            if it.effective_layer not in ("vpn", "ai")
            and (it.strategy_id or "").strip().lower() not in ("vpn-select", "vpn-ai")
        ]
    if clean_q:
        items = [it for it in items if clean_q in it.domain or clean_q in (it.strategy_id or "").lower() or clean_q in it.group_label.lower()]
    if clean_layer and clean_layer != "all":
        items = [it for it in items if it.effective_layer == clean_layer]
    if problems_only:
        items = [it for it in items if it.has_problem]

    clean_sort = str(sort or "recent").strip().lower()
    if clean_sort == "traffic":
        items.sort(key=lambda it: (-(it.traffic_bytes or it.vpn_bytes_total or 0), -(it.last_seen_at or 0.0), it.domain))
    elif clean_sort == "name":
        items.sort(key=lambda it: (it.domain,))
    else:
        items.sort(key=lambda it: (-(it.last_seen_at or 0.0), 0 if it.has_problem else 1, it.domain))
    total = len(items)
    items = items[:limit]

    try:
        catalog = engine.get_strategies_catalog(protocol="tls")
        avail_strats = [str(s["id"]) for s in catalog if isinstance(s, dict) and s.get("id")]
    except Exception:  # noqa: BLE001
        avail_strats = []
    if not avail_strats:
        avail_strats = [s.id for s in DEFAULT_STRATEGIES if s.protocol.value == "tls"]

    return MonitorSitesResponse(items=items, total=total, available_strategies=avail_strats)


def _get_monitor_site(engine: Any, domain: str, *, ctx: Any | None = None) -> MonitorSiteItem | None:
    clean = _clean_domain_input(domain)
    if not clean:
        return None
    hls = ctx.get_host_last_seen_map() if (ctx is not None and hasattr(ctx, "get_host_last_seen_map")) else None
    hsb = ctx.get_host_session_bytes_map() if (ctx is not None and hasattr(ctx, "get_host_session_bytes_map")) else None
    hll = ctx.get_host_last_layer_map() if (ctx is not None and hasattr(ctx, "get_host_last_layer_map")) else None
    res = _list_monitor_sites(
        engine,
        q=clean,
        layer="all",
        limit=200,
        host_last_seen=hls,
        host_session_bytes=hsb,
        include_catalog=True,
        host_last_layer=hll,
    )
    exact = next((it for it in res.items if it.domain == clean), None)
    if exact is not None:
        return exact
    all_res = _list_monitor_sites(
        engine,
        q="",
        layer="all",
        limit=500,
        host_last_seen=hls,
        host_session_bytes=hsb,
        include_catalog=True,
        host_last_layer=hll,
    )
    by_dom_map = {it.domain: it for it in all_res.items}
    matched_parent = lookup_domain_suffix_value(clean, by_dom_map)
    if matched_parent is not None:
        return matched_parent[1].model_copy(update={"domain": clean})
    return None


def _probe_monitor_site(engine: Any, domain: str) -> MonitorSiteProbeResponse:
    clean = _clean_domain_input(domain)
    if not clean:
        raise ValueError("Домен не может быть пустым")
    eff_layer = "direct"
    strategy_id: str | None = None
    try:
        rows = engine.get_domain_rows()
        match = next((r for r in rows if str(r.get("domain") or "").strip().lower() == clean), None)
        if match:
            eff_layer = str(match.get("effective_layer") or match.get("layer") or "direct").strip().lower()
            strategy_id = str(match["strategy_id"]) if match.get("strategy_id") else None
    except Exception:  # noqa: BLE001
        pass

    t0 = time.perf_counter()
    status_code: int | None = None
    err = ""
    try:
        with httpx.Client(timeout=5.0, follow_redirects=False, verify=True) as client:
            resp = client.get(f"https://{clean}/", headers={"User-Agent": "Mozilla/5.0 NetDoctor/0.7"})
            status_code = int(resp.status_code)
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {exc}"
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    ok, diag, diag_label = _classify_probe_error(err, status_code)
    try:
        st = Storage(engine.db_path)
        try:
            nk = engine._resolve_network_info(st)[0]
            st.record_domain_test(
                nk,
                clean,
                ok=ok,
                layer=eff_layer,
                strategy_id=strategy_id or "",
                status_code=status_code,
                latency_ms=latency_ms,
                stage="https",
                error=err,
            )
        finally:
            st.close()
    except Exception:  # noqa: BLE001
        pass
    return MonitorSiteProbeResponse(
        ok=ok,
        domain=clean,
        status_code=status_code,
        latency_ms=latency_ms,
        effective_layer=eff_layer,
        strategy_id=strategy_id,
        diagnosis=diag,  # type: ignore[arg-type]
        diagnosis_label=diag_label,
        error=err,
    )


_RULE_SOURCE_LABELS: dict[str, str] = {
    "manual": "Вручную",
    "autopick": "Автоподбор",
    "offload": "Offload",
    "auto_demotion": "Авто-разгрузка",
    "catalog": "Каталог",
    "default": "По умолчанию",
    "default_dpi": "Авто · DPI по умолчанию",
}


def _get_monitor_site_details(engine: Any, domain: str, *, ctx: Any | None = None) -> MonitorSiteDetailsResponse:
    clean = _clean_domain_input(domain)
    if not clean:
        raise ValueError("Домен не может быть пустым")

    site = _get_monitor_site(engine, clean, ctx=ctx)
    fallback_catalog_rule = False
    if site is None:
        fb_layer = "direct"
        fb_strat: str | None = None
        fb_source = "default"
        fb_source_label = "По умолчанию"
        fb_diag = "unknown"
        fb_diag_label = "Нет данных"
        fb_grp_key = ""
        fb_grp_label = ""
        try:
            st_fb = Storage(engine.db_path)
            try:
                pe_fb = PolicyEngine(st_fb)
                stack_mode_fb = st_fb.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
                has_vpn_fb = st_fb.has_usable_vpn()
                is_hybrid_vpn = (stack_mode_fb != "dpi_only") and has_vpn_fb
                catalog_fb = load_service_catalog()
                fb_grp_key, fb_grp_label = get_domain_group(clean, catalog_fb)
                matched_svc = pe_fb._match_service_for_domain(clean)
                svc_spec = matched_svc[1] if matched_svc is not None else None
                ai_set = set(get_ai_cluster_domains())
                is_ai = any(clean == d or clean.endswith("." + d) for d in ai_set)
                if is_hybrid_vpn and (
                    is_ai
                    or (svc_spec is not None and str(getattr(svc_spec, "default_layer_vpn_first", "") or "").lower() == "vpn")
                ):
                    fb_layer = "vpn"
                    fb_strat = "vpn-select"
                    fb_source = "catalog"
                    fb_source_label = "Каталог"
                    fb_diag = "ok"
                    fb_diag_label = "OK"
                    fallback_catalog_rule = True
                elif svc_spec is not None and str(getattr(svc_spec, "default_layer_vpn_first", "") or "").lower() == "dpi":
                    fb_layer = "dpi"
                    fb_source = "catalog"
                    fb_source_label = "Каталог"
                    fb_diag = "ok"
                    fb_diag_label = "OK"
                    fallback_catalog_rule = True
            finally:
                st_fb.close()
        except Exception:  # noqa: BLE001
            pass
        site = MonitorSiteItem(
            domain=clean,
            effective_layer=fb_layer,
            strategy_id=fb_strat,
            status="active",
            diagnosis=fb_diag,  # type: ignore[arg-type]
            diagnosis_label=fb_diag_label,
            source=fb_source,
            source_label=fb_source_label,
            group_key=fb_grp_key,
            group_label=fb_grp_label,
        )

    rows = engine.get_domain_rows()
    raw_row = next((r for r in rows if str(r.get("domain") or "").strip().lower() == clean), None)

    rule_source = "default"
    updated_at = str(site.updated_at or "")
    strat_stats_item: DpiStatItem | None = None
    last_check: DomainLastCheck | None = None

    now = time.time()
    vpn_bytes_total: int | None = None
    st = Storage(engine.db_path)
    try:
        nk = engine._resolve_network_info(st)[0]
        usage_row = st.get_vpn_usage(clean)
        if usage_row is not None:
            vpn_bytes_total = int(usage_row.get("vpn_bytes_total") or 0)
        pe = PolicyEngine(st)
        user_pol = next(
            (
                p
                for p in pe.list_policies(scope="domain", enabled_only=True)
                if str(p.target or "").strip().lower() == clean and p.source == "user"
            ),
            None,
        )
        if user_pol is not None or site.pinned:
            rule_source = "manual"
            if user_pol is not None and user_pol.updated_at:
                updated_at = str(user_pol.updated_at)
        elif (
            usage_row is not None
            and str(usage_row.get("status") or "") in ("demoted_direct", "demoted_dpi")
        ) or (raw_row is not None and str(raw_row.get("strategy_id") or "").strip().lower() == "auto_demotion"):
            rule_source = "auto_demotion"
        elif raw_row is not None:
            if str(raw_row.get("status") or "").lower() == "offloaded":
                rule_source = "offload"
            else:
                rule_source = "autopick"
        elif site.source == "catalog":
            rule_source = "catalog"
        else:
            try:
                svc = pe._match_service_for_domain(clean)
                if svc[0] is not None:
                    rule_source = "catalog"
            except Exception:  # noqa: BLE001
                pass

        if site.effective_layer == "dpi" and site.strategy_id:
            s_row = st.get_strategy_stat_for_id(nk, site.strategy_id)
            if s_row is not None:
                w = float(s_row["ewma_wins"] or 0.0)
                f = float(s_row["ewma_fails"] or 0.0)
                total = w + f
                cd_until = float(s_row["cooldown_until"] or 0.0)
                in_cd = cd_until > now
                strat_stats_item = DpiStatItem(
                    network_key=str(s_row["network_key"]),
                    strategy_family=str(s_row["strategy_family"]),
                    strategy_id=str(s_row["strategy_id"]),
                    ewma_wins=round(w, 3),
                    ewma_fails=round(f, 3),
                    win_rate=round((w / total) * 100.0, 1) if total > 0 else 0.0,
                    consecutive_fails=int(s_row["consecutive_fails"] or 0),
                    ewma_ttfb_ms=round(float(s_row["ewma_ttfb_ms"]), 1) if s_row["ewma_ttfb_ms"] is not None else None,
                    cooldown_until=cd_until,
                    in_cooldown=in_cd,
                    cooldown_remaining_sec=max(0, int(cd_until - now)) if in_cd else 0,
                    updated_at=str(s_row["updated_at"] or ""),
                )

        t_row = st.get_latest_domain_test(nk, clean)
        if t_row is not None:
            t_ok = bool(t_row["ok"])
            t_code = int(t_row["status_code"]) if t_row["status_code"] is not None else None
            t_err = str(t_row["error"] or "")
            _, _, t_diag_label = _classify_probe_error(t_err, t_code) if (t_err or t_code is not None) else (t_ok, "ok" if t_ok else "unknown", "OK" if t_ok else "Ошибка")
            last_check = DomainLastCheck(
                ok=t_ok,
                status_code=t_code,
                latency_ms=round(float(t_row["latency_ms"]), 1) if t_row["latency_ms"] is not None else None,
                stage=str(t_row["stage"] or ""),
                error=t_err,
                tested_at=str(t_row["tested_at"] or ""),
                diagnosis_label=t_diag_label,
            )
    finally:
        st.close()

    if last_check is None and raw_row is not None and raw_row.get("last_tested_at"):
        recent = raw_row.get("recent_tests") or []
        r0 = recent[0] if recent and isinstance(recent[0], dict) else {}
        t_code = int(r0["status_code"]) if isinstance(r0.get("status_code"), int) else None
        t_err = str(raw_row.get("last_test_error") or "")
        t_ok = bool(raw_row.get("last_test_ok")) if raw_row.get("last_test_ok") is not None else None
        _, _, t_diag_label = _classify_probe_error(t_err, t_code) if (t_err or t_code is not None) else (bool(t_ok), "ok" if t_ok else "unknown", "OK" if t_ok else "Ошибка")
        last_check = DomainLastCheck(
            ok=t_ok,
            status_code=t_code,
            latency_ms=(
                round(float(raw_row["last_test_latency_ms"]), 1)
                if isinstance(raw_row.get("last_test_latency_ms"), (int, float))
                else None
            ),
            stage=str(raw_row.get("last_test_stage") or ""),
            error=t_err,
            tested_at=str(raw_row.get("last_tested_at") or ""),
            diagnosis_label=t_diag_label,
        )

    active_sockets: list[MonitorConnectionItem] = []
    try:
        conns_resp = _list_monitor_connections(engine, q="", layer="all", process="")
        for c in conns_resp.items:
            h = (c.host or "").strip().lower()
            if h and h != "—" and (h == clean or h.endswith("." + clean)):
                active_sockets.append(c)
    except Exception:  # noqa: BLE001
        pass

    tot_up = sum(int(c.upload_bytes or 0) for c in active_sockets)
    tot_dn = sum(int(c.download_bytes or 0) for c in active_sockets)
    if site.effective_layer.lower() in ("dpi", "direct"):
        cur_sid = str(site.strategy_id or "").strip()
        non_dpi_sids = {"direct", "auto_demotion", "vpn-select", "vpn-auto"}
        resolved_sid: str | None = None
        is_def_dpi = False
        try:
            def_on_dpi_det = _is_engine_default_on_dpi(engine)
            dpi_m, s2s = _load_dpi_maps(engine, default_on_dpi=def_on_dpi_det)
            resolved_sid, is_def_dpi = _resolve_dpi_strategy_for_host(
                clean, dpi_m, s2s, {}, default_on_dpi=def_on_dpi_det
            )
        except Exception:  # noqa: BLE001
            resolved_sid = None
            is_def_dpi = False
        dpi_sock = next(
            (c for c in active_sockets if str(getattr(c, "effective_layer", "") or "").lower() == "dpi"),
            None,
        )
        eff_sid = cur_sid or resolved_sid or (str(dpi_sock.strategy_id or "").strip() if dpi_sock else "")
        should_be_dpi = (
            bool(resolved_sid)
            or (bool(cur_sid) and cur_sid.lower() not in non_dpi_sids)
            or (dpi_sock is not None)
        )
        if should_be_dpi and (site.effective_layer.lower() != "dpi" or (not cur_sid and eff_sid)):
            updates: dict[str, Any] = {"effective_layer": "dpi"}
            if eff_sid:
                updates["strategy_id"] = eff_sid
            if is_def_dpi and rule_source == "default" and not cur_sid:
                updates["source"] = "default_dpi"
                updates["source_label"] = "Авто · DPI по умолчанию"
                rule_source = "default_dpi"
            site = site.model_copy(update=updates)
    elif site.source == "default_dpi" and rule_source == "default":
        rule_source = "default_dpi"
    if active_sockets and tot_up > 512 and tot_dn == 0 and site.diagnosis in ("ok", "unknown"):
        site = site.model_copy(
            update={
                "diagnosis": "stalled",
                "diagnosis_label": "Зависает · ↓ 0 B",
                "block_picture": "Зависание после рукопожатия (↓ 0 Б)",
                "has_problem": True,
            }
        )

    rule_source_label = _RULE_SOURCE_LABELS.get(rule_source, "По умолчанию")
    if rule_source == "catalog" and site.group_label:
        rule_source_label = f"Каталог · {site.group_label}"

    return MonitorSiteDetailsResponse(
        site=site,
        rule_source=rule_source,  # type: ignore[arg-type]
        rule_source_label=rule_source_label,
        updated_at=updated_at,
        strategy_stats=strat_stats_item,
        active_sockets=active_sockets,
        active_sockets_count=len(active_sockets),
        active_up_bytes=tot_up,
        active_down_bytes=tot_dn,
        vpn_bytes_total=vpn_bytes_total,
        last_check=last_check,
    )


def _list_monitor_connections(engine: Any, q: str, layer: str, process: str = "") -> MonitorConnectionsResponse:
    snap = engine.get_connections_snapshot(include_live=True)
    raw_conns = snap.get("active_connections") or []
    default_on_dpi = _is_engine_default_on_dpi(engine)
    dpi_map, slot_to_sid = _load_dpi_maps(engine, default_on_dpi=default_on_dpi)
    ai_domains_conn: set[str] | None = None
    game_filter_conn = bool(getattr(engine, "_last_game_udp_dpi", True))
    winws2_udp_active_conn = False
    try:
        _procs_fn = getattr(engine, "_collect_processes_state", None)
        if callable(_procs_fn):
            _ps = _procs_fn() or {}
            winws2_udp_active_conn = bool(
                (_ps.get("winws2-udp") or {}).get("running")
                or (_ps.get("winws2") or {}).get("running")
            )
    except Exception:  # noqa: BLE001
        winws2_udp_active_conn = False
    try:
        st_c = Storage(engine.db_path)
        try:
            _sm = st_c.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
            _ar = st_c.get_setting("routing_ai_route", "vpn_ai").strip().lower() or "vpn_ai"
            game_filter_conn = st_c.get_setting("game_filter", "1") == "1" or game_filter_conn
        finally:
            st_c.close()
        if _sm != "dpi_only":
            ai_domains_conn = set(get_ai_cluster_domains())
            if _ar == "vpn_ai":
                _locked_c = get_locked_session_roots(load_service_catalog(), ai_route_active=True)
                ai_domains_conn.update(r for r, k in _locked_c.items() if k == "ai")
    except Exception:  # noqa: BLE001
        ai_domains_conn = None
    clean_q = q.strip().lower()
    clean_layer = layer.strip().lower()
    clean_proc = process.strip().lower()
    out: list[MonitorConnectionItem] = []
    procs_set: set[str] = set()
    for idx, c in enumerate(raw_conns):
        if not isinstance(c, dict):
            continue
        eff_layer = str(c.get("effective_layer") or c.get("layer") or "direct").strip().lower()
        host = str(c.get("domain") or c.get("host") or c.get("matched_domain") or "").strip()
        if host == "—":
            host = ""
        raw_chains = c.get("clash_chains") or c.get("chains") or []
        strat = str(c.get("strategy_id") or c.get("node") or c.get("route_display") or "").strip()
        is_default_dpi_conn = False
        if (raw_chains or c.get("clash_rule") or c.get("rule")) and eff_layer != "unlocker":
            c_layer, matched_outbound = classify_clash_connection(
                c,
                ai_domains=ai_domains_conn,
                dpi_routes_map=dpi_map or {},
                default_on_dpi=default_on_dpi,
                winws2_udp_active=winws2_udp_active_conn,
                game_filter=game_filter_conn,
            )
            if raw_chains or c_layer in ("ai", "vpn", "dpi"):
                eff_layer = c_layer
                if c_layer in ("vpn", "ai") and (not strat or strat.lower() in ("direct", "direct-out", "auto_demotion")):
                    strat = matched_outbound
                elif c_layer == "dpi":
                    if not strat or strat.lower() in (
                        "direct",
                        "direct-out",
                        "auto_demotion",
                        "vpn-select",
                        "vpn-auto",
                        "vpn-ai",
                    ):
                        matched_slot = lookup_dpi_slot(host, dpi_map or {})
                        if matched_slot is not None and matched_slot > 0:
                            slot_sid = slot_to_sid.get(matched_slot)
                            strat = slot_sid or "dpi"
                        elif matched_slot is None and default_on_dpi:
                            strat = slot_to_sid.get(1) or "dpi"
                            is_default_dpi_conn = True
                        else:
                            strat = "dpi"
                elif c_layer == "direct":
                    # Never show a VPN node tag in Strategy for DIRECT rows.
                    if strat and strat.lower() not in ("direct", "direct-out", "auto_demotion"):
                        strat = "direct"
        proc = str(c.get("process") or c.get("process_name") or "").strip()
        if proc:
            procs_set.add(proc)
        dst_ip = str(c.get("dst_ip") or c.get("remote_ip") or c.get("ip") or "").strip()
        raw_port = c.get("dst_port") if c.get("dst_port") is not None else c.get("remote_port")
        try:
            dst_port = int(raw_port or 0)
        except (TypeError, ValueError):
            dst_port = 0
        raw_rule = str(c.get("rule") or c.get("rule_display") or c.get("clash_rule") or c.get("reason") or "").strip()
        raw_payload = str(c.get("clash_rule_payload") or c.get("rulePayload") or "").strip()
        if raw_rule and raw_payload and raw_payload not in raw_rule and "=" not in raw_rule:
            rule = f"{raw_rule}={raw_payload}"
        else:
            rule = raw_rule

        if eff_layer == "dpi" and rule.strip().lower() in ("", "final"):
            if is_default_dpi_conn:
                rule = f"Авто · DPI по умолчанию · {strat}" if (strat and strat.lower() != "dpi") else "Авто · DPI по умолчанию"
            else:
                rule = f"DPI · {strat}" if (strat and strat.lower() != "dpi") else "DPI"
        if eff_layer == "ai":
            eff_layer = "vpn"
        if strat.lower() == "vpn-ai":
            strat = "vpn-select"
        if clean_layer and clean_layer != "all" and eff_layer != clean_layer:
            continue
        if clean_proc and proc.lower() != clean_proc:
            continue
        if clean_q:
            haystack = f"{proc} {host} {dst_ip} {strat} {rule}".lower()
            if clean_q not in haystack:
                continue

        try:
            up_b = int(c.get("upload_bytes") if c.get("upload_bytes") is not None else (c.get("upload") or 0))
        except (TypeError, ValueError):
            up_b = 0
        try:
            dn_b = int(c.get("download_bytes") if c.get("download_bytes") is not None else (c.get("download") or 0))
        except (TypeError, ValueError):
            dn_b = 0

        out.append(
            MonitorConnectionItem(
                id=str(c.get("id") or f"conn-{idx}"),
                process=proc,
                host=host,
                dst_ip=dst_ip,
                dst_port=dst_port,
                network=(str(c.get("network") or c.get("protocol") or c.get("proto") or "tcp").strip().lower() or "tcp"),
                effective_layer=eff_layer,
                strategy_id=strat,
                rule=rule,
                upload_bytes=up_b,
                download_bytes=dn_b,
                health=str(c.get("health") or ""),
            )
        )
    return MonitorConnectionsResponse(items=out, processes=sorted(procs_set, key=str.lower))


def _read_monitor_logs(engine: Any, source: str, tail: int, level: str) -> MonitorLogsResponse:
    clean_src = source.strip().lower()
    filename = _LOG_WHITELIST.get(clean_src)
    if not filename:
        raise ValueError(f"Недопустимый источник логов: {source!r}")

    logs_root = Path(engine.logs_dir).resolve()
    target = (logs_root / filename).resolve()
    if not target.is_relative_to(logs_root) or not target.is_file():
        return MonitorLogsResponse(source=clean_src, filename=filename, exists=False, lines=[])

    raw_lines: deque[str] = deque(maxlen=tail)
    with target.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            raw_lines.append(line.rstrip("\r\n"))

    clean_level = level.strip().lower()
    parsed: list[MonitorLogLine] = []
    for raw in raw_lines:
        text = _ANSI_RE.sub("", raw)
        if _ERROR_RE.search(text):
            lvl = "error"
        elif _WARN_RE.search(text):
            lvl = "warn"
        else:
            lvl = "info"
        if clean_level == "error" and lvl != "error":
            continue
        if clean_level == "warn" and lvl not in ("warn", "error"):
            continue
        parsed.append(MonitorLogLine(text=text, level=lvl))  # type: ignore[arg-type]

    return MonitorLogsResponse(source=clean_src, filename=filename, exists=True, lines=parsed)


def validate_custom_doh_url(raw_url: str) -> tuple[str, str, int | None, str]:
    """Strictly validate https://<host>[:port][/path] DoH URL. Returns (url, host, port, path)."""
    clean = str(raw_url or "").strip()
    if not clean or any(ch.isspace() for ch in clean):
        raise ValueError("DoH URL должен быть вида https://<host>[:port][/path]")
    if not clean.lower().startswith("https://"):
        raise ValueError("DoH URL должен начинаться с https://")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError("DoH URL должен начинаться с https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("DoH URL не должен содержать логин/пароль")
    host = (parsed.hostname or "").strip()
    if not host or "." not in host and not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host) and ":" not in host:
        raise ValueError("Укажите корректный хост в DoH URL")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный порт в DoH URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Порт в DoH URL должен быть в диапазоне 1..65535")
    path = parsed.path or "/dns-query"
    return clean, host, port, path


def _dns_tags_for_server(srv: dict[str, Any]) -> list[str]:
    sid = str(srv.get("id") or "").strip().lower()
    desc = str(srv.get("description") or "").lower()
    tags: list[str] = []
    if sid in ("adguard", "controld_adblock") or "без рекламы" in desc:
        tags.append("Без рекламы")
    if sid == "quad9" or "антивирус" in desc:
        tags.append("Антивирус")
    if sid in ("controld_free", "quad9") or "без записи" in desc:
        tags.append("Приватный")
    if sid in ("cloudflare", "google") or "быстрый" in desc:
        tags.append("Быстрый")
    return tags


def _to_dns_provider(srv: dict[str, Any]) -> DnsProviderItem:
    ping_raw = srv.get("ping_ms")
    ping_ms = int(round(float(ping_raw))) if isinstance(ping_raw, (int, float)) else None
    is_adblock = bool(is_filtered_dns_server(srv))
    return DnsProviderItem(
        id=str(srv.get("id") or ""),
        name=str(srv.get("name") or srv.get("id") or ""),
        ip=str(srv.get("ip") or ""),
        doh_url=str(srv.get("doh_url") or ""),
        description=str(srv.get("description") or ""),
        category=str(srv.get("category") or ""),
        filtered=is_adblock,
        is_adblock=is_adblock,
        tags=_dns_tags_for_server(srv),
        ping_ms=ping_ms,
        alive=bool(srv["alive"]) if isinstance(srv.get("alive"), bool) else None,
        pool_enabled=bool(srv.get("pool_enabled", True)),
        builtin=bool(srv.get("builtin", True)),
    )


def _read_dns_overview(engine: Any) -> DnsOverviewResponse:
    cat = engine.get_dns_catalog()
    procs = engine._collect_processes_state()
    sb_running = bool((procs.get("sing-box") or {}).get("running"))

    st = Storage(engine.db_path)
    try:
        stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"
        ai_route = st.get_setting("routing_ai_route", "vpn_ai").strip().lower() or "vpn_ai"
        active_smartdns_id = st.get_setting("active_smartdns_id", "").strip()
        custom_doh_url = st.get_setting("custom_doh_url", "").strip()
    finally:
        st.close()

    servers = list(cat.get("servers") or [])
    standard_servers = [s for s in servers if not is_smartdns_server(s)]
    smartdns_servers = [s for s in servers if is_smartdns_server(s)]

    by_id = {str(s.get("id") or ""): s for s in standard_servers}
    active_dns = cat.get("base_dns") or cat.get("active_dns") or {}
    active_id = str(active_dns.get("id") or cat.get("active_dns_id") or "")
    if active_id and active_id not in by_id and not any(str(s.get("id") or "") == active_id for s in smartdns_servers):
        fallback_srv = by_id.get("cloudflare") or (standard_servers[0] if standard_servers else {})
        if fallback_srv:
            active_dns = fallback_srv
            active_id = str(fallback_srv.get("id") or "cloudflare")
    active_name = str(active_dns.get("name") or active_id)
    active_ping_raw = active_dns.get("ping_ms")
    active_ping = int(round(float(active_ping_raw))) if isinstance(active_ping_raw, (int, float)) else None

    top_ids = list(_TOP_DNS_IDS)
    top_providers = [_to_dns_provider(by_id[tid]) for tid in top_ids if tid in by_id]
    top_set = {p.id for p in top_providers}
    other_providers = [_to_dns_provider(s) for s in standard_servers if str(s.get("id") or "") not in top_set]

    if not custom_doh_url and str(active_dns.get("category") or "") == "custom":
        custom_doh_url = str(active_dns.get("doh_url") or "")

    mode_raw = str(cat.get("dns_selection_mode") or "auto_fast").strip().lower()
    adblock_enabled = bool(is_filtered_dns_server(active_dns))
    if mode_raw == "manual":
        mode = "manual"
    elif mode_raw == "auto_adblock":
        mode = "auto_adblock"
    elif mode_raw == "auto":
        mode = "auto_adblock" if adblock_enabled else "auto_fast"
    else:
        mode = "auto_fast"

    smartdns_active_in_routing = (ai_route == "smartdns") or (stack_mode == "dpi_only")

    return DnsOverviewResponse(
        active_dns_id=active_id,
        active_dns_name=active_name,
        active_dns_ping_ms=active_ping,
        mode=mode,  # type: ignore[arg-type]
        adblock_enabled=adblock_enabled or (mode == "auto_adblock"),
        dns_vpn_status="ok" if (sb_running and stack_mode == "hybrid") else "inactive",
        dns_local_status="ok" if sb_running else "inactive",
        top_providers=top_providers,
        other_providers=other_providers,
        custom_doh_url=custom_doh_url,
        smartdns_enabled=bool(cat.get("smartdns_enabled", True)),
        smartdns_active_in_routing=smartdns_active_in_routing,
        active_smartdns_id=active_smartdns_id or (str(smartdns_servers[0]["id"]) if smartdns_servers else ""),
        smartdns_providers=[_to_dns_provider(s) for s in smartdns_servers],
        stack_mode=stack_mode,  # type: ignore[arg-type]
    )


def _apply_dns_config(engine: Any, body: DnsConfigPatchRequest) -> DnsOverviewResponse:
    if body.custom_doh_url is not None and body.custom_doh_url.strip():
        raw_url, host, _port, _path = validate_custom_doh_url(body.custom_doh_url)
        dns_id = "custom"
        st = Storage(engine.db_path)
        try:
            st.save_custom_dns(
                {
                    "id": dns_id,
                    "name": host,
                    "ip": host,
                    "doh_url": raw_url,
                    "description": f"Custom DoH ({host})",
                    "category": "custom",
                    "badges": ["Свой", "DoH"],
                }
            )
            st.set_setting("custom_doh_url", raw_url)
            st.set_setting("active_dns_id", dns_id)
            st.set_setting("dns_selection_mode", "manual")
            net_key, _, _, _ = engine._resolve_network_info(st)
            st.set_setting(f"base_dns_id:{net_key}", dns_id)
        finally:
            st.close()
        engine.trigger_apply_configs()
        engine._reload_running_services(singbox=True)
        engine.flush_windows_dns_cache()

    if body.adblock is not None:
        engine.auto_pick_dns_profile("adblock" if body.adblock else "fast")

    if body.dns_id is not None and body.dns_id.strip():
        engine.select_dns_server(body.dns_id.strip(), _selection_mode=(body.mode or "manual"))
    elif body.mode is not None:
        engine.set_dns_selection_mode(body.mode)

    if body.smartdns_enabled is not None:
        engine.set_smartdns_enabled(body.smartdns_enabled)

    if body.smartdns_id is not None and body.smartdns_id.strip():
        engine.select_dns_server(body.smartdns_id.strip())

    return _read_dns_overview(engine)


def create_expert_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["expert"])

    @router.get("/routing/config", response_model=RoutingConfigResponse)
    async def get_routing_config(request: Request) -> RoutingConfigResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_read_routing_config, ctx.engine)

    @router.patch("/routing/config", response_model=RoutingConfigResponse)
    async def patch_routing_config(body: RoutingConfigPatchRequest, request: Request) -> RoutingConfigResponse:
        ctx = request.app.state.ctx
        try:
            res = await asyncio.to_thread(_apply_routing_config, ctx.engine, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await asyncio.to_thread(ctx.mark_restart_required_if_running, "Изменены правила маршрутизации")
        await ctx.push_status_now()
        return res

    @router.get("/monitor/sites", response_model=MonitorSitesResponse)
    async def get_monitor_sites(
        request: Request,
        q: str = Query(default=""),
        layer: str = Query(default="all"),
        limit: int = Query(default=200, ge=1, le=1000),
        problems_only: bool = Query(default=False),
        sort: str = Query(default="recent"),
        include_catalog: bool = Query(default=False),
    ) -> MonitorSitesResponse:
        ctx = request.app.state.ctx
        last_seen_map = ctx.get_host_last_seen_map()
        session_bytes_map = ctx.get_host_session_bytes_map()
        last_layer_map = ctx.get_host_last_layer_map()
        return await asyncio.to_thread(
            _list_monitor_sites,
            ctx.engine,
            q,
            layer,
            limit,
            problems_only,
            sort,
            last_seen_map,
            session_bytes_map,
            include_catalog,
            last_layer_map,
        )

    @router.post("/monitor/sites/maintenance", response_model=ActionResult)
    async def maintain_monitor_sites(
        body: MonitorSitesMaintenanceRequest,
        request: Request,
    ) -> ActionResult:
        ctx = request.app.state.ctx

        def _do() -> int:
            st = Storage(ctx.engine.db_path)
            try:
                nk = ctx.engine._resolve_network_info(st)[0]
                deleted = st.delete_unpinned_decisions(
                    nk,
                    problematic_only=(body.action == "reset_problematic"),
                )
            finally:
                st.close()
            try:
                ctx.engine.trigger_apply_configs()
            except Exception:  # noqa: BLE001
                pass
            try:
                ctx.engine.flush_windows_dns_cache()
            except Exception:  # noqa: BLE001
                pass
            return deleted

        deleted = await asyncio.to_thread(_do)
        await ctx.push_status_now()
        label = "Сброшены проблемные" if body.action == "reset_problematic" else "Очищены неподтверждённые"
        return ActionResult(ok=True, message=f"{label}: {deleted}", data={"action": body.action, "deleted": deleted})

    @router.get("/monitor/sites/{domain:path}/details", response_model=MonitorSiteDetailsResponse)
    async def get_monitor_site_details(domain: str, request: Request) -> MonitorSiteDetailsResponse:
        ctx = request.app.state.ctx
        try:
            return await asyncio.to_thread(_get_monitor_site_details, ctx.engine, domain, ctx=ctx)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/monitor/sites/{domain:path}/autopick", response_model=MonitorSiteAutopickResponse)
    async def autopick_monitor_site(domain: str, request: Request) -> MonitorSiteAutopickResponse:
        ctx = request.app.state.ctx
        clean = _clean_domain_input(domain)
        if not clean:
            raise HTTPException(status_code=400, detail="Домен не может быть пустым")
        layer_ru_map = LAYER_RU_MAP

        def _do() -> MonitorSiteAutopickResponse:
            raw = ctx.engine.find_best_bypass_for_domain(clean, respect_pinned=False)
            site = _get_monitor_site(ctx.engine, clean, ctx=ctx)
            winner = raw.get("winner") if isinstance(raw, dict) else None
            ok = bool(raw.get("ok")) if isinstance(raw, dict) else False
            eff_layer = (
                str(winner.get("layer")).strip().lower()
                if isinstance(winner, dict) and winner.get("layer")
                else (site.effective_layer if site else "direct")
            )
            strat_id = (
                str(winner.get("strategy_id"))
                if isinstance(winner, dict) and winner.get("strategy_id")
                else (site.strategy_id if site else None)
            )
            if not ok and eff_layer == "direct":
                try:
                    def_on_dpi_ap = _is_engine_default_on_dpi(ctx.engine)
                    dpi_m_ap, s2s_ap = _load_dpi_maps(ctx.engine, default_on_dpi=def_on_dpi_ap)
                    res_sid_ap, _ = _resolve_dpi_strategy_for_host(
                        clean, dpi_m_ap, s2s_ap, {}, default_on_dpi=def_on_dpi_ap
                    )
                    if res_sid_ap:
                        eff_layer = "dpi"
                        if not strat_id:
                            strat_id = res_sid_ap
                except Exception:  # noqa: BLE001
                    pass
            lat_raw = winner.get("latency_ms") if isinstance(winner, dict) else None
            latency_ms = float(lat_raw) if isinstance(lat_raw, (int, float)) else (site.ttfb_ms if site else None)
            diag = site.diagnosis if site else ("ok" if ok else "unknown")
            diag_label = site.diagnosis_label if site else ("OK" if ok else "Неизвестно")
            if ok:
                layer_ru = layer_ru_map.get(eff_layer, eff_layer)
                message = f"Подобран слой: {layer_ru}" + (f" ({strat_id})" if strat_id else "")
            else:
                message = str((raw or {}).get("failure_reason") or "Не удалось подобрать рабочий обход")
            return MonitorSiteAutopickResponse(
                ok=ok,
                domain=clean,
                effective_layer=eff_layer,
                strategy_id=strat_id,
                diagnosis=diag,  # type: ignore[arg-type]
                diagnosis_label=diag_label,
                latency_ms=latency_ms,
                message=message,
                site=site,
            )

        try:
            resp = await asyncio.to_thread(_do)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return resp

    @router.post("/monitor/sites/{domain:path}/probe", response_model=MonitorSiteProbeResponse)
    async def probe_monitor_site(domain: str, request: Request) -> MonitorSiteProbeResponse:
        ctx = request.app.state.ctx
        try:
            return await asyncio.to_thread(_probe_monitor_site, ctx.engine, domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.delete("/monitor/sites/{domain:path}", response_model=ActionResult)
    async def delete_monitor_site(domain: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        clean = _clean_domain_input(domain)
        if not clean:
            raise HTTPException(status_code=400, detail="Домен не может быть пустым")

        def _do() -> int:
            st = Storage(ctx.engine.db_path)
            try:
                pe = PolicyEngine(st)
                pe.delete_policy("domain", clean, source="user")
                nk = ctx.engine._resolve_network_info(st)[0]
                deleted = st.delete_decisions(nk, [(clean, "tls"), (clean, "quic")])
            finally:
                st.close()
            try:
                ctx.engine.trigger_apply_configs()
            except Exception:  # noqa: BLE001
                pass
            try:
                ctx.engine.flush_windows_dns_cache()
            except Exception:  # noqa: BLE001
                pass
            return deleted

        deleted = await asyncio.to_thread(_do)
        await ctx.push_status_now()
        return ActionResult(ok=True, message=f"Домен {clean} удалён из кэша", data={"domain": clean, "deleted": deleted})

    @router.put("/monitor/sites/{domain:path}", response_model=ActionResult)
    async def update_monitor_site(
        domain: str,
        body: MonitorSiteUpdateRequest,
        request: Request,
    ) -> ActionResult:
        ctx = request.app.state.ctx
        clean = _clean_domain_input(domain)
        if not clean:
            raise HTTPException(status_code=400, detail="Домен не может быть пустым")

        def _do() -> dict[str, Any]:
            if body.mode == "auto":
                st = Storage(ctx.engine.db_path)
                try:
                    pe = PolicyEngine(st)
                    pe.delete_policy("domain", clean, source="user")
                finally:
                    st.close()
                try:
                    ctx.engine.set_domain_pinned(clean, "tls", False)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ctx.engine.trigger_apply_configs()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    clash_api = getattr(ctx.engine, "clash_api", None)
                    close_targets = getattr(clash_api, "close_connections_for_targets_sync", None) if clash_api is not None else None
                    if callable(close_targets):
                        close_targets(domains=[clean])
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ctx.engine.flush_windows_dns_cache()
                except Exception:  # noqa: BLE001
                    pass
                site = _get_monitor_site(ctx.engine, clean)
                return {
                    "domain": clean,
                    "mode": "auto",
                    "site": site.model_dump(mode="json") if site else None,
                }
            eff_mode = "vpn" if body.mode == "ai" else body.mode
            eff_strat = "smartdns" if (eff_mode == "dns" and not body.strategy_id) else body.strategy_id
            res = ctx.engine.pin_domain_strategy(clean, "tls", eff_mode, eff_strat, True)
            site = _get_monitor_site(ctx.engine, clean)
            return {
                "domain": clean,
                "mode": eff_mode,
                "strategy_id": (site.strategy_id if site and site.strategy_id else body.strategy_id),
                "raw": res,
                "site": site.model_dump(mode="json") if site else None,
            }

        try:
            data = await asyncio.to_thread(_do)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return ActionResult(ok=True, message=f"Маршрут для {clean} обновлён", data=data)

    @router.get("/monitor/connections", response_model=MonitorConnectionsResponse)
    async def get_monitor_connections(
        request: Request,
        q: str = Query(default=""),
        layer: str = Query(default="all"),
        process: str = Query(default=""),
    ) -> MonitorConnectionsResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_list_monitor_connections, ctx.engine, q, layer, process)

    @router.get("/monitor/logs/dir", response_model=MonitorLogsDirResponse)
    async def get_monitor_logs_dir(request: Request) -> MonitorLogsDirResponse:
        ctx = request.app.state.ctx
        return MonitorLogsDirResponse(path=str(Path(ctx.engine.logs_dir).resolve()))

    @router.get("/monitor/logs", response_model=MonitorLogsResponse)
    async def get_monitor_logs(
        request: Request,
        source: str = Query(default="netdoctor"),
        tail: int = Query(default=250, ge=1, le=2000),
        level: str = Query(default="all"),
    ) -> MonitorLogsResponse:
        ctx = request.app.state.ctx
        try:
            return await asyncio.to_thread(_read_monitor_logs, ctx.engine, source, tail, level)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/dns/overview", response_model=DnsOverviewResponse)
    async def get_dns_overview(request: Request) -> DnsOverviewResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_read_dns_overview, ctx.engine)

    @router.post("/dns/benchmark", response_model=DnsOverviewResponse)
    async def benchmark_dns(
        request: Request,
        body: DnsBenchmarkRequest | None = None,
    ) -> DnsOverviewResponse:
        ctx = request.app.state.ctx
        ids = body.ids if body is not None else None
        await asyncio.to_thread(ctx.engine.benchmark_dns_servers, ids)
        return await asyncio.to_thread(_read_dns_overview, ctx.engine)

    @router.post("/dns/auto-pick", response_model=DnsAutoPickResponse)
    async def auto_pick_dns(
        body: DnsAutoPickRequest,
        request: Request,
    ) -> DnsAutoPickResponse:
        ctx = request.app.state.ctx
        res = await asyncio.to_thread(ctx.engine.auto_pick_dns_profile, body.profile)
        overview = await asyncio.to_thread(_read_dns_overview, ctx.engine)
        sel = res.get("selected") or {}
        ping_raw = sel.get("ping_ms")
        ping_ms = int(round(float(ping_raw))) if isinstance(ping_raw, (int, float)) else None
        await asyncio.to_thread(ctx.mark_restart_required_if_running, "Изменён профиль DNS")
        await ctx.push_status_now()
        return DnsAutoPickResponse(
            ok=bool(res.get("ok", True)),
            profile=body.profile,
            selected_dns_id=str(sel.get("id") or overview.active_dns_id),
            selected_dns_name=str(sel.get("name") or overview.active_dns_name),
            selected_ping_ms=ping_ms,
            overview=overview,
        )

    @router.patch("/dns/config", response_model=DnsOverviewResponse)
    async def patch_dns_config(body: DnsConfigPatchRequest, request: Request) -> DnsOverviewResponse:
        ctx = request.app.state.ctx
        try:
            res = await asyncio.to_thread(_apply_dns_config, ctx.engine, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await asyncio.to_thread(ctx.mark_restart_required_if_running, "Изменены настройки DNS")
        await ctx.push_status_now()
        return res

    @router.patch("/dpi/strategies", response_model=DpiStrategiesInfo)
    async def patch_dpi_strategy(
        body: DpiFamilyStrategyPatchRequest,
        request: Request,
    ) -> DpiStrategiesInfo:
        ctx = request.app.state.ctx
        family = body.family
        strategy_id = (body.strategy_id or "").strip()

        def _do() -> DpiStrategiesInfo:
            st = Storage(ctx.engine.db_path)
            try:
                available = _list_available_tls_strategies(st)
                valid_ids = {opt.id for opt in available}
                if strategy_id not in valid_ids:
                    raise ValueError(f"Неизвестная TLS-стратегия: {strategy_id}")
                nk = ctx.engine._resolve_network_info(st)[0]
                prof = st.get_network_profile(nk) or {}
                by_fam = {
                    str(k).strip().lower(): str(v).strip()
                    for k, v in dict(prof.get("best_tls_by_family") or {}).items()
                    if str(k).strip() and str(v).strip()
                }
                by_fam[family] = strategy_id
                best_tls_strategy = (
                    strategy_id
                    if family == "general"
                    else str(prof.get("best_tls_strategy") or strategy_id).strip()
                )
                meta = dict(prof.get("meta") or {})
                meta["best_tls_by_family"] = dict(by_fam)
                st.save_network_profile(
                    nk,
                    base_dns_id=str(prof.get("base_dns_id") or ""),
                    best_tls_strategy=best_tls_strategy,
                    best_tls_by_family=by_fam,
                    quic_blocked=bool(prof.get("quic_blocked", True)),
                    calibrated_at=str(prof.get("calibrated_at") or ""),
                    meta=meta,
                )
                if family == "general":
                    st.set_setting(f"dpi_only_calibrated:{nk}", strategy_id)
                existing_pinned = {
                    (d.domain or "").strip().lower()
                    for d in st.get_decisions(nk, active_only=False)
                    if d.protocol == Protocol.TLS and d.domain and getattr(d, "pinned", False)
                }
                for dom_to_save in _domains_for_dpi_family(family):
                    clean_dom = dom_to_save.strip().lower()
                    if not clean_dom or clean_dom in existing_pinned:
                        continue
                    st.save_decision(
                        Decision(
                            network_key=nk,
                            domain=clean_dom,
                            protocol=Protocol.TLS,
                            layer="dpi",
                            strategy_id=strategy_id,
                            status="active",
                            consecutive_fails=0,
                            pinned=False,
                            source="user",
                        ),
                        preserve_subdomain=True,
                        source="user",
                    )
                info = build_dpi_strategies_info(ctx.engine, st=st, net_key=nk)
            finally:
                st.close()

            try:
                ctx.engine.trigger_apply_configs()
                bump_dpi_routes_ver_atomic(ctx.engine.configs_dir)
            except Exception:  # noqa: BLE001
                pass
            return info

        try:
            info = await asyncio.to_thread(_do)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return info

    @router.post("/dpi/stats/reset", response_model=ActionResult)
    async def reset_dpi_stats(
        request: Request,
        network_key: str | None = Query(default=None),
    ) -> ActionResult:
        ctx = request.app.state.ctx

        def _do() -> tuple[str, int]:
            st = Storage(ctx.engine.db_path)
            try:
                nk = network_key.strip() if network_key and network_key.strip() else ctx.engine._resolve_network_info(st)[0]
                deleted = st.clear_strategy_stats(nk)
            finally:
                st.close()
            return nk, deleted

        nk, deleted = await asyncio.to_thread(_do)
        await ctx.push_status_now()
        msg = f"Статистика DPI сброшена ({deleted})"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"network_key": nk, "deleted": deleted})

    return router
