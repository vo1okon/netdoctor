"""Expert mode API routes: routing config, monitor (sites/connections/logs), DNS overview, DPI reset."""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from netdoctor.api.routes_core import _clean_domain_input
from netdoctor.api.schemas import (
    ActionResult,
    DnsConfigPatchRequest,
    DnsOverviewResponse,
    DnsProviderItem,
    MonitorConnectionItem,
    MonitorLogLine,
    MonitorLogsResponse,
    MonitorSiteItem,
    MonitorSitesResponse,
    MonitorSiteUpdateRequest,
    RoutingConfigPatchRequest,
    RoutingConfigResponse,
)
from netdoctor.core.geo_region import normalize_country_code
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.orchestrators import is_filtered_dns_server, is_smartdns_server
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

_TOP_DNS_IDS: tuple[str, ...] = ("cloudflare", "quad9", "google", "adguard", "controld_free")


def _read_routing_config(engine: Any) -> RoutingConfigResponse:
    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        net_key, _, _, _ = engine._resolve_network_info(st)
        def_pol = pe.get_default_policy()
        stack_mode = st.get_setting("stack_mode", "hybrid").strip().lower() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"

        default_route = "direct" if def_pol.action == "direct" else "vpn"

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

        offload_raw = st.get_setting("routing_offload_mode", "auto").strip().lower()
        offload_mode = offload_raw if offload_raw in ("auto", "video_only", "off") else "auto"

        ai_raw = st.get_setting("routing_ai_route", "vpn_ai").strip().lower()
        if ai_raw in ("vpn_ai", "vpn_main", "smartdns", "direct"):
            ai_route = ai_raw
        else:
            ai_route = "vpn_ai" if stack_mode == "hybrid" else "smartdns"

        local_cc = engine.geo_region.get_local_country_setting(st)
        detected_cc = engine.geo_region.get_effective_country(net_key, storage=st)

        cdn_raw = st.get_setting("routing_cdn_games_direct", "1").strip().lower()
        cdn_games_direct = cdn_raw not in ("0", "false", "no", "off")

        geo_raw = st.get_setting("routing_geo_services_mode", "auto_region").strip().lower()
        geo_services_mode = geo_raw if geo_raw in ("auto_region", "always_vpn", "direct") else "auto_region"

        tg_raw = st.get_setting("routing_telegram_route", "").strip().lower()
        if tg_raw in ("ws_proxy", "vpn", "dpi", "direct"):
            telegram_route = tg_raw
        else:
            tg_mode = engine.get_telegram_mode(st)
            telegram_route = "ws_proxy" if tg_mode == "mtproto" else ("vpn" if stack_mode == "hybrid" else "dpi")

        quic_raw = st.get_setting("routing_quic_policy", "reject").strip().lower()
        quic_policy = quic_raw if quic_raw in ("reject", "allow") else "reject"
    finally:
        st.close()

    return RoutingConfigResponse(
        default_route=default_route,  # type: ignore[arg-type]
        stack_mode=stack_mode,  # type: ignore[arg-type]
        auto_escalate=auto_escalate,  # type: ignore[arg-type]
        offload_mode=offload_mode,  # type: ignore[arg-type]
        ai_route=ai_route,  # type: ignore[arg-type]
        local_country=local_cc,
        detected_country=detected_cc.upper() if detected_cc else None,
        cdn_games_direct=cdn_games_direct,
        geo_services_mode=geo_services_mode,  # type: ignore[arg-type]
        telegram_route=telegram_route,  # type: ignore[arg-type]
        quic_policy=quic_policy,  # type: ignore[arg-type]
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

        if body.default_route == "vpn" and stack_mode == "dpi_only":
            raise ValueError("Нельзя выбрать маршрут по умолчанию VPN в режиме Без VPN (dpi_only)")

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

        if body.offload_mode is not None:
            st.set_setting("routing_offload_mode", body.offload_mode)

        if body.ai_route is not None:
            st.set_setting("routing_ai_route", body.ai_route)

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


def _list_monitor_sites(engine: Any, q: str, layer: str, limit: int) -> MonitorSitesResponse:
    rows = engine.get_domain_rows()
    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        pols = pe.list_policies(scope="domain", enabled_only=True)
    finally:
        st.close()

    by_domain: dict[str, MonitorSiteItem] = {}
    for r in rows:
        dom = str(r.get("domain") or "").strip().lower()
        if not dom:
            continue
        eff_layer = str(r.get("effective_layer") or r.get("layer") or "direct").strip().lower()
        ttfb = r.get("ttfb_ms")
        by_domain[dom] = MonitorSiteItem(
            domain=dom,
            effective_layer=eff_layer,
            strategy_id=str(r["strategy_id"]) if r.get("strategy_id") else None,
            status=str(r.get("status") or "active"),
            pinned=bool(r.get("pinned")),
            ttfb_ms=round(float(ttfb), 1) if isinstance(ttfb, (int, float)) else None,
            consecutive_fails=int(r.get("consecutive_fails") or 0),
            updated_at=str(r.get("updated_at") or ""),
        )

    for p in pols:
        dom = str(p.target or "").strip().lower()
        if not dom:
            continue
        existing = by_domain.get(dom)
        if existing is None:
            by_domain[dom] = MonitorSiteItem(
                domain=dom,
                effective_layer=str(p.action or "direct").strip().lower(),
                strategy_id=str(p.meta["strategy_id"]) if p.meta.get("strategy_id") else None,
                status="pinned" if p.source == "user" else "active",
                pinned=(p.source == "user"),
                ttfb_ms=None,
                consecutive_fails=0,
                updated_at=str(p.updated_at or ""),
            )
        elif p.source == "user":
            by_domain[dom] = existing.model_copy(
                update={
                    "effective_layer": str(p.action or existing.effective_layer).strip().lower(),
                    "pinned": True,
                    "strategy_id": (
                        str(p.meta["strategy_id"]) if p.meta.get("strategy_id") else existing.strategy_id
                    ),
                }
            )

    clean_q = q.strip().lower()
    clean_layer = layer.strip().lower()
    items = list(by_domain.values())
    if clean_q:
        items = [it for it in items if clean_q in it.domain or clean_q in (it.strategy_id or "").lower()]
    if clean_layer and clean_layer != "all":
        items = [it for it in items if it.effective_layer == clean_layer]

    items.sort(key=lambda it: (0 if it.pinned else 1, it.domain))
    total = len(items)
    items = items[:limit]

    try:
        catalog = engine.get_strategies_catalog(protocol="tls")
        avail_strats = [str(s["id"]) for s in catalog if isinstance(s, dict) and s.get("id")]
    except Exception:  # noqa: BLE001
        avail_strats = []

    return MonitorSitesResponse(items=items, total=total, available_strategies=avail_strats)


def _list_monitor_connections(engine: Any, q: str, layer: str) -> list[MonitorConnectionItem]:
    snap = engine.get_connections_snapshot(include_live=True)
    raw_conns = snap.get("active_connections") or []
    clean_q = q.strip().lower()
    clean_layer = layer.strip().lower()
    out: list[MonitorConnectionItem] = []
    for idx, c in enumerate(raw_conns):
        if not isinstance(c, dict):
            continue
        eff_layer = str(c.get("effective_layer") or c.get("layer") or "direct").strip().lower()
        host = str(c.get("domain") or c.get("host") or c.get("matched_domain") or "").strip()
        proc = str(c.get("process") or c.get("process_name") or "").strip()
        dst_ip = str(c.get("dst_ip") or c.get("remote_ip") or c.get("ip") or "").strip()
        raw_port = c.get("dst_port") if c.get("dst_port") is not None else c.get("remote_port")
        try:
            dst_port = int(raw_port or 0)
        except (TypeError, ValueError):
            dst_port = 0
        strat = str(c.get("strategy_id") or c.get("node") or c.get("route_display") or "").strip()
        rule = str(c.get("rule") or c.get("reason") or "").strip()

        if clean_layer and clean_layer != "all" and eff_layer != clean_layer:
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
                network=str(c.get("network") or c.get("proto") or "tcp").lower(),
                effective_layer=eff_layer,
                strategy_id=strat,
                rule=rule,
                upload_bytes=up_b,
                download_bytes=dn_b,
                health=str(c.get("health") or ""),
            )
        )
    return out


def _read_monitor_logs(engine: Any, source: str, tail: int, level: str) -> MonitorLogsResponse:
    clean_src = source.strip().lower()
    filename = _LOG_WHITELIST.get(clean_src)
    if not filename:
        raise ValueError(f"Недопустимый источник логов: {source!r}")

    logs_root = Path(engine.logs_dir).resolve()
    target = (logs_root / filename).resolve()
    if not str(target).startswith(str(logs_root)) or not target.is_file():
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


def _to_dns_provider(srv: dict[str, Any]) -> DnsProviderItem:
    ping_raw = srv.get("ping_ms")
    return DnsProviderItem(
        id=str(srv.get("id") or ""),
        name=str(srv.get("name") or srv.get("id") or ""),
        ip=str(srv.get("ip") or ""),
        doh_url=str(srv.get("doh_url") or ""),
        description=str(srv.get("description") or ""),
        category=str(srv.get("category") or ""),
        filtered=bool(is_filtered_dns_server(srv)),
        ping_ms=round(float(ping_raw), 1) if isinstance(ping_raw, (int, float)) else None,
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
    active_name = str(active_dns.get("name") or active_id)
    active_ping_raw = active_dns.get("ping_ms")
    active_ping = round(float(active_ping_raw), 1) if isinstance(active_ping_raw, (int, float)) else None

    top_ids = list(_TOP_DNS_IDS)
    if active_id == "controld_adblock" and "controld_free" in top_ids:
        top_ids[top_ids.index("controld_free")] = "controld_adblock"

    top_providers = [_to_dns_provider(by_id[tid]) for tid in top_ids if tid in by_id]
    top_set = {p.id for p in top_providers}
    other_providers = [_to_dns_provider(s) for s in standard_servers if str(s.get("id") or "") not in top_set]

    if not custom_doh_url and str(active_dns.get("category") or "") == "custom":
        custom_doh_url = str(active_dns.get("doh_url") or "")

    mode_raw = str(cat.get("dns_selection_mode") or "auto").strip().lower()
    mode = "manual" if mode_raw == "manual" else "auto"
    adblock_enabled = bool(is_filtered_dns_server(active_dns))

    return DnsOverviewResponse(
        active_dns_id=active_id,
        active_dns_name=active_name,
        active_dns_ping_ms=active_ping,
        mode=mode,  # type: ignore[arg-type]
        adblock_enabled=adblock_enabled,
        dns_vpn_status="ok" if (sb_running and stack_mode == "hybrid") else "inactive",
        dns_local_status="ok" if sb_running else "inactive",
        top_providers=top_providers,
        other_providers=other_providers,
        custom_doh_url=custom_doh_url,
        smartdns_enabled=bool(cat.get("smartdns_enabled", True)),
        active_smartdns_id=active_smartdns_id or (str(smartdns_servers[0]["id"]) if smartdns_servers else ""),
        smartdns_providers=[_to_dns_provider(s) for s in smartdns_servers],
        stack_mode=stack_mode,  # type: ignore[arg-type]
    )


def _apply_dns_config(engine: Any, body: DnsConfigPatchRequest) -> DnsOverviewResponse:
    if body.custom_doh_url is not None and body.custom_doh_url.strip():
        raw_url = body.custom_doh_url.strip()
        if not raw_url.startswith("https://"):
            raise ValueError("DoH URL должен начинаться с https://")
        parsed = urllib.parse.urlsplit(raw_url)
        host = (parsed.hostname or "").strip()
        if not host:
            raise ValueError("Некорректный DoH URL")
        dns_id = "custom_doh_" + re.sub(r"[^a-z0-9]+", "_", host.lower()).strip("_")[:24]
        st = Storage(engine.db_path)
        try:
            st.save_custom_dns(
                {
                    "id": dns_id,
                    "name": host,
                    "ip": "1.1.1.1",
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
        if body.adblock:
            st = Storage(engine.db_path)
            try:
                cur_id = st.get_setting("active_dns_id", "").strip()
            finally:
                st.close()
            target_id = "controld_adblock" if "controld" in cur_id else "adguard"
            engine.select_dns_server(target_id, _selection_mode="manual")
        else:
            st = Storage(engine.db_path)
            try:
                cur_id = st.get_setting("active_dns_id", "").strip()
            finally:
                st.close()
            target_id = "controld_free" if "controld" in cur_id else "cloudflare"
            engine.select_dns_server(target_id, _selection_mode="manual")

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
        await ctx.push_status_now()
        return res

    @router.get("/monitor/sites", response_model=MonitorSitesResponse)
    async def get_monitor_sites(
        request: Request,
        q: str = Query(default=""),
        layer: str = Query(default="all"),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> MonitorSitesResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_list_monitor_sites, ctx.engine, q, layer, limit)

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
                    ctx.engine.flush_windows_dns_cache()
                except Exception:  # noqa: BLE001
                    pass
                return {"domain": clean, "mode": "auto"}
            res = ctx.engine.pin_domain_strategy(clean, "tls", body.mode, body.strategy_id, True)
            return {"domain": clean, "mode": body.mode, "strategy_id": body.strategy_id, "raw": res}

        try:
            data = await asyncio.to_thread(_do)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return ActionResult(ok=True, message=f"Маршрут для {clean} обновлён", data=data)

    @router.get("/monitor/connections", response_model=list[MonitorConnectionItem])
    async def get_monitor_connections(
        request: Request,
        q: str = Query(default=""),
        layer: str = Query(default="all"),
    ) -> list[MonitorConnectionItem]:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_list_monitor_connections, ctx.engine, q, layer)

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

    @router.patch("/dns/config", response_model=DnsOverviewResponse)
    async def patch_dns_config(body: DnsConfigPatchRequest, request: Request) -> DnsOverviewResponse:
        ctx = request.app.state.ctx
        try:
            res = await asyncio.to_thread(_apply_dns_config, ctx.engine, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return res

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
                with st._lock, st.conn:
                    cur = st.conn.execute("DELETE FROM strategy_stats WHERE network_key = ?", (nk,))
                    deleted = int(cur.rowcount or 0)
            finally:
                st.close()
            return nk, deleted

        nk, deleted = await asyncio.to_thread(_do)
        await ctx.push_status_now()
        msg = f"Статистика DPI сброшена ({deleted})"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"network_key": nk, "deleted": deleted})

    return router
