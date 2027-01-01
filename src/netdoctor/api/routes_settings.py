"""Settings, routing policies, and DPI strategy stats routes."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request

from netdoctor.api.schemas import (
    ActionResult,
    DpiStatItem,
    DpiStatsResponse,
    PolicyDeleteRequest,
    PolicyItem,
    PolicyUpsertRequest,
    ProcessState,
    SettingsPatchRequest,
    SettingsResponse,
)
from netdoctor.core.geo_region import normalize_country_code
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.core.services import get_strategy_family, load_service_catalog
from netdoctor.models import Decision, Protocol
from netdoctor.orchestrators import is_filtered_dns_server
from netdoctor.storage import Storage


def _read_settings(engine) -> SettingsResponse:
    st = Storage(engine.db_path)
    try:
        net_key, _, _, _ = engine._resolve_network_info(st)
        expert = engine.get_expert_mode(st)
        auto_start_prot = st.get_setting("auto_start_protection", "0") == "1"
        start_minimized = st.get_setting("start_minimized", "0") == "1"
        minimize_to_tray = st.get_setting("minimize_to_tray", "1") != "0"
        auto_heal = engine.get_auto_heal_enabled(st)
        local_cc = engine.geo_region.get_local_country_setting(st)
        direct_cc = engine.geo_region.get_effective_country(net_key, storage=st)
        sub_auto = st.get_vpn_sub_auto_update_settings()
        stack_mode = st.get_setting("stack_mode", "hybrid").strip() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"
        tun_stack = st.get_setting("tun_stack", "mixed").strip().lower() or "mixed"
        if tun_stack not in ("mixed", "gvisor", "system"):
            tun_stack = "mixed"
        game_filter = st.get_setting("game_filter", "1") == "1"
        winws2_debug_log = st.get_setting("winws2_debug_log", "0") == "1"
        unlocker_guard = st.get_setting("unlocker_guard", "1") != "0"
        unlocker_exclusions = st.get_setting("unlocker_exclusions", "") or ""
        try:
            tg_ws_port = int(st.get_setting("tg_ws_port", "10808") or 10808)
        except ValueError:
            tg_ws_port = 10808
        if not (1024 <= tg_ws_port <= 65535):
            tg_ws_port = 10808
        dns_mode = st.get_setting("dns_selection_mode", "auto_fast").strip().lower() or "auto_fast"
        active_dns = engine.orchestrator.dns.get_active_dns(st)
        adblock_dns_enabled = (dns_mode == "auto_adblock") or bool(is_filtered_dns_server(active_dns))
    finally:
        st.close()
    autostart_status = engine.get_autostart_status()
    autostart_enabled = bool(autostart_status.get("enabled"))
    return SettingsResponse(
        expert_mode=bool(expert),
        auto_start_protection=bool(auto_start_prot),
        autostart_enabled=autostart_enabled,
        windows_autostart=autostart_enabled,
        start_minimized=bool(start_minimized),
        minimize_to_tray=bool(minimize_to_tray),
        local_country=local_cc,
        direct_country=direct_cc.upper() if direct_cc else None,
        vpn_sub_auto_update_enabled=bool(sub_auto.get("enabled", True)),
        vpn_sub_auto_update_hours=float(sub_auto.get("interval_hours") or 6.0),
        auto_heal_enabled=bool(auto_heal),
        adblock_dns_enabled=adblock_dns_enabled,
        stack_mode=stack_mode,  # type: ignore[arg-type]
        tun_stack=tun_stack,  # type: ignore[arg-type]
        game_filter=bool(game_filter),
        winws2_debug_log=bool(winws2_debug_log),
        unlocker_guard=bool(unlocker_guard),
        unlocker_exclusions=str(unlocker_exclusions),
        tg_ws_port=tg_ws_port,
        configs_dir=str(Path(engine.configs_dir).resolve()),
        logs_dir=str(Path(engine.logs_dir).resolve()),
    )


def _apply_settings_patch(engine, body: SettingsPatchRequest) -> tuple[SettingsResponse, bool]:
    needs_restart = False
    if body.expert_mode is not None:
        engine.set_expert_mode(body.expert_mode)
    if body.auto_start_protection is not None:
        engine.set_auto_start_protection(body.auto_start_protection)
    win_autostart = body.windows_autostart if body.windows_autostart is not None else body.autostart_enabled
    if win_autostart is not None:
        engine.set_autostart(
            win_autostart,
            auto_start_protection=body.auto_start_protection,
        )
    if body.start_minimized is not None or body.minimize_to_tray is not None:
        st = Storage(engine.db_path)
        try:
            if body.start_minimized is not None:
                st.set_setting("start_minimized", "1" if body.start_minimized else "0")
            if body.minimize_to_tray is not None:
                st.set_setting("minimize_to_tray", "1" if body.minimize_to_tray else "0")
        finally:
            st.close()
    if body.auto_heal_enabled is not None:
        engine.set_auto_heal_enabled(body.auto_heal_enabled)
    if body.local_country is not None:
        raw_cc = body.local_country.strip().lower()
        if raw_cc in ("auto", "off"):
            val = raw_cc
        else:
            norm = normalize_country_code(raw_cc)
            if not norm:
                raise ValueError(f"Некорректный код страны: {body.local_country!r}")
            val = norm
        st = Storage(engine.db_path)
        try:
            st.set_setting("local_country", val)
        finally:
            st.close()
        engine.trigger_apply_configs()
        needs_restart = True
    if body.adblock_dns_enabled is not None:
        engine.auto_pick_dns_profile("adblock" if body.adblock_dns_enabled else "fast")
        needs_restart = True
    if body.tun_stack is not None:
        engine.set_tun_stack(body.tun_stack)
        needs_restart = True
    if body.game_filter is not None:
        engine.set_game_filter(body.game_filter)
        needs_restart = True
    if body.winws2_debug_log is not None:
        engine.set_winws2_debug_log(body.winws2_debug_log)
        needs_restart = True
    if body.unlocker_guard is not None or body.unlocker_exclusions is not None:
        st = Storage(engine.db_path)
        try:
            cur_guard = st.get_setting("unlocker_guard", "1") != "0"
            cur_excl = st.get_setting("unlocker_exclusions", "") or ""
        finally:
            st.close()
        eff_guard = cur_guard if body.unlocker_guard is None else bool(body.unlocker_guard)
        eff_excl = cur_excl if body.unlocker_exclusions is None else body.unlocker_exclusions
        engine.set_unlocker_exclusions(eff_excl, enabled=eff_guard)
        needs_restart = True
    if body.tg_ws_port is not None:
        port = int(body.tg_ws_port)
        if not (1024 <= port <= 65535):
            raise ValueError("Порт MTProto-прокси должен быть в диапазоне 1024..65535")
        st = Storage(engine.db_path)
        try:
            st.set_setting("tg_ws_port", str(port))
        finally:
            st.close()
        engine.trigger_apply_configs()
        needs_restart = True
    if body.vpn_sub_auto_update_enabled is not None or body.vpn_sub_auto_update_hours is not None:
        cur = engine.get_vpn_sub_auto_update_settings()
        eff_en = bool(cur.get("enabled", True)) if body.vpn_sub_auto_update_enabled is None else body.vpn_sub_auto_update_enabled
        eff_h = float(cur.get("interval_hours") or 6.0) if body.vpn_sub_auto_update_hours is None else max(0.5, float(body.vpn_sub_auto_update_hours))
        engine.set_vpn_sub_auto_update_settings(eff_en, eff_h)
    return _read_settings(engine), needs_restart


def _list_policies(engine, scope: str | None, source: str | None, enabled_only: bool) -> list[PolicyItem]:
    st = Storage(engine.db_path)
    try:
        pe = PolicyEngine(st)
        pols = pe.list_policies(scope=scope, source=source, enabled_only=enabled_only)
    finally:
        st.close()
    return [
        PolicyItem(
            id=p.id,
            scope=p.scope,
            target=p.target,
            action=p.action,
            source=p.source,
            priority=p.priority,
            enabled=p.enabled,
            meta=p.meta,
            updated_at=p.updated_at,
        )
        for p in pols
    ]


def _list_dpi_stats(engine, network_key: str | None) -> DpiStatsResponse:
    now = time.time()
    st = Storage(engine.db_path)
    try:
        if hasattr(engine, "_seed_default_strategies"):
            try:
                engine._seed_default_strategies(st)
            except Exception:  # noqa: BLE001
                pass
        resolved_key = engine._resolve_network_info(st)[0]
        target_key = network_key.strip() if network_key and network_key.strip() else resolved_key
        rows = st.list_strategy_stats(target_key)
        all_strats = [s for s in st.get_strategies() if getattr(s, "args_template", None)]
        tcp_strats = [
            s
            for s in all_strats
            if s.protocol == Protocol.TLS
            and str(s.id) not in ("direct", "vpn-select", "vpn-ai", "quic_fallback_tcp")
        ]
        total_pool_size = len(all_strats)
        tcp_pool_size = len(tcp_strats)
    finally:
        st.close()

    items: list[DpiStatItem] = []
    for r in rows:
        w = float(r["ewma_wins"] or 0.0)
        f = float(r["ewma_fails"] or 0.0)
        total = w + f
        cd_until = float(r["cooldown_until"] or 0.0)
        in_cd = cd_until > now
        rem_sec = max(0, int(cd_until - now)) if in_cd else 0
        items.append(
            DpiStatItem(
                network_key=str(r["network_key"]),
                strategy_family=str(r["strategy_family"]),
                strategy_id=str(r["strategy_id"]),
                ewma_wins=round(w, 3),
                ewma_fails=round(f, 3),
                win_rate=round((w / total) * 100.0, 1) if total > 0 else 0.0,
                consecutive_fails=int(r["consecutive_fails"] or 0),
                ewma_ttfb_ms=round(float(r["ewma_ttfb_ms"]), 1) if r["ewma_ttfb_ms"] is not None else None,
                cooldown_until=cd_until,
                in_cooldown=in_cd,
                cooldown_remaining_sec=rem_sec,
                updated_at=str(r["updated_at"] or ""),
            )
        )

    raw_procs = engine._collect_processes_state() or {}
    procs: dict[str, ProcessState] = {}
    for pname in ("winws2-tcp", "winws2-udp"):
        p = raw_procs.get(pname) or {}
        if isinstance(p, dict):
            procs[pname] = ProcessState(
                running=bool(p.get("running")),
                pid=int(p["pid"]) if isinstance(p.get("pid"), int) else None,
                memory_mb=float(p["memory_mb"]) if isinstance(p.get("memory_mb"), (int, float)) else None,
                uptime_sec=float(p["uptime_sec"]) if isinstance(p.get("uptime_sec"), (int, float)) else None,
                detail=str(p.get("detail") or ""),
            )
        else:
            procs[pname] = ProcessState(running=False)

    tested_count = len({it.strategy_id for it in items})
    return DpiStatsResponse(
        network_key=target_key,
        total_pool_size=total_pool_size,
        tcp_pool_size=tcp_pool_size,
        tested_count=tested_count,
        processes=procs,
        items=items,
    )


def create_settings_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["settings"])

    @router.get("/settings", response_model=SettingsResponse)
    async def get_settings(request: Request) -> SettingsResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_read_settings, ctx.engine)

    @router.patch("/settings", response_model=SettingsResponse)
    async def patch_settings(body: SettingsPatchRequest, request: Request) -> SettingsResponse:
        ctx = request.app.state.ctx
        try:
            res, needs_restart = await asyncio.to_thread(_apply_settings_patch, ctx.engine, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if needs_restart:
            await asyncio.to_thread(ctx.mark_restart_required_if_running, "Изменены сетевые настройки")
        await ctx.push_status_now()
        return res

    @router.get("/policies", response_model=list[PolicyItem])
    async def get_policies(
        request: Request,
        scope: str | None = Query(default=None),
        source: str | None = Query(default=None),
        enabled_only: bool = Query(default=True),
    ) -> list[PolicyItem]:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_list_policies, ctx.engine, scope, source, enabled_only)

    def _sync_policy_to_runtime(
        st: Storage,
        engine,
        scope: str,
        target: str,
        action: str,
        *,
        meta: dict[str, Any] | None = None,
        enabled: bool = True,
        deleted: bool = False,
    ) -> None:
        """Materialize `routing_policies` mutations into `decisions`/`apps` so sing-box & winws2 stay in sync."""
        sc = (scope or "").strip().lower()
        tgt = (target or "").strip().lower()
        act = (action or "").strip().lower()
        if not tgt or sc not in ("domain", "service", "app"):
            return
        net_key = engine._resolve_network_info(st)[0]
        if sc == "app":
            app_action_map = {
                "direct": "direct",
                "vpn": "vpn",
                "dpi": "direct_dpi",
                "direct_dpi": "direct_dpi",
                "tcp_vpn": "tcp_vpn_udp_direct",
                "tcp_vpn_udp_direct": "tcp_vpn_udp_direct",
            }
            if deleted or not enabled:
                mode = "auto"
            else:
                mode = app_action_map.get(act, "auto")
            raw_meta_exe = str((meta or {}).get("exe_path") or "").strip()
            raw_target = str(target or "").strip()
            exe_target = raw_meta_exe
            if not exe_target:
                if "\\" in raw_target or "/" in raw_target:
                    exe_target = raw_target
                elif hasattr(st, "list_apps"):
                    for row in st.list_apps() or ():
                        row_exe = str(row.get("exe_path") or "").strip()
                        if row_exe and Path(row_exe.replace("\\", "/")).name.strip().lower() == tgt:
                            exe_target = row_exe
                            break
            if not exe_target:
                exe_target = raw_target or tgt
            if hasattr(engine, "app_graph") and hasattr(engine.app_graph, "set_route_mode"):
                engine.app_graph.set_route_mode(st, exe_target, mode, include_group=True)
            elif hasattr(st, "set_app_route_mode"):
                st.set_app_route_mode(exe_target, mode)
            if hasattr(engine, "sync_rulesets_live"):
                engine.sync_rulesets_live(storage=st)
            return

        doms: list[str] = [tgt]
        if sc == "service":
            doms = []
            for cl in load_service_catalog().get("clusters") or ():
                if str(cl.get("id") or "").strip().lower() == tgt:
                    doms = [
                        str(d).strip().lower()
                        for d in (*cl.get("domains", ()), *cl.get("companion_domains", ()))
                        if str(d).strip()
                    ]
                    break
        if not doms:
            return
        if deleted or not enabled:
            st.delete_decisions(net_key, [(d, Protocol.TLS.value) for d in doms])
            return
        layer_map = {"direct": ("direct", "direct"), "vpn": ("vpn", "vpn-select"), "dns": ("dns", "smartdns")}
        for d in doms:
            if act == "dpi":
                fam = get_strategy_family(d)
                sid = st.get_best_tls_for_family(net_key, fam) if hasattr(st, "get_best_tls_for_family") else ""
                if not sid:
                    tls_strats = [s.id for s in st.get_strategies(protocol=Protocol.TLS)]
                    sid = tls_strats[0] if tls_strats else "dpi"
                layer, strategy_id = "dpi", sid
            elif act in layer_map:
                layer, strategy_id = layer_map[act]
            else:
                continue
            st.save_decision(
                Decision(
                    network_key=net_key,
                    domain=d,
                    protocol=Protocol.TLS,
                    layer=layer,
                    strategy_id=strategy_id,
                    status="active",
                    consecutive_fails=0,
                    pinned=True,
                    source="user",
                ),
                preserve_subdomain=True,
                source="user",
            )

    @router.put("/policies", response_model=PolicyItem)
    async def upsert_policy(body: PolicyUpsertRequest, request: Request) -> PolicyItem:
        ctx = request.app.state.ctx

        def _do():
            st = Storage(ctx.engine.db_path)
            try:
                pe = PolicyEngine(st)
                p = pe.upsert_policy(
                    body.scope,
                    body.target,
                    body.action,
                    source=body.source,
                    meta=body.meta,
                    priority=body.priority,
                    enabled=body.enabled,
                )
                _sync_policy_to_runtime(
                    st,
                    ctx.engine,
                    p.scope,
                    p.target,
                    p.action,
                    meta=p.meta,
                    enabled=p.enabled,
                )
            finally:
                st.close()
            ctx.engine.trigger_apply_configs()
            return PolicyItem(
                id=p.id,
                scope=p.scope,
                target=p.target,
                action=p.action,
                source=p.source,
                priority=p.priority,
                enabled=p.enabled,
                meta=p.meta,
                updated_at=p.updated_at,
            )

        try:
            item = await asyncio.to_thread(_do)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        return item

    @router.delete("/policies", response_model=ActionResult)
    async def delete_policy(body: PolicyDeleteRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx

        def _do() -> bool:
            st = Storage(ctx.engine.db_path)
            try:
                pe = PolicyEngine(st)
                existing_meta: dict[str, Any] | None = None
                if (body.scope or "").strip().lower() == "app":
                    tgt_low = (body.target or "").strip().lower()
                    for pol in pe.list_policies(scope="app", source=body.source, enabled_only=False):
                        if pol.target.strip().lower() == tgt_low:
                            existing_meta = pol.meta
                            break
                deleted = pe.delete_policy(body.scope, body.target, source=body.source)
                if deleted:
                    _sync_policy_to_runtime(
                        st,
                        ctx.engine,
                        body.scope,
                        body.target,
                        "",
                        meta=existing_meta,
                        deleted=True,
                    )
            finally:
                st.close()
            if deleted:
                ctx.engine.trigger_apply_configs()
            return deleted

        deleted = await asyncio.to_thread(_do)
        await ctx.push_status_now()
        return ActionResult(ok=True, message="Удалено" if deleted else "Не найдено", data={"deleted": deleted})

    @router.get("/dpi/stats", response_model=DpiStatsResponse)
    async def get_dpi_stats(
        request: Request,
        network_key: str | None = Query(default=None),
    ) -> DpiStatsResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_list_dpi_stats, ctx.engine, network_key)

    return router
