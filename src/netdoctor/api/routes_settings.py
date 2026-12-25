"""Settings, routing policies, and DPI strategy stats routes."""

from __future__ import annotations

import asyncio
import time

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
from netdoctor.orchestrators import is_filtered_dns_server
from netdoctor.storage import Storage


def _read_settings(engine) -> SettingsResponse:
    st = Storage(engine.db_path)
    try:
        net_key, _, _, _ = engine._resolve_network_info(st)
        expert = engine.get_expert_mode(st)
        auto_start_prot = st.get_setting("auto_start_protection", "0") == "1"
        auto_heal = engine.get_auto_heal_enabled(st)
        local_cc = engine.geo_region.get_local_country_setting(st)
        direct_cc = engine.geo_region.get_effective_country(net_key, storage=st)
        sub_auto = st.get_vpn_sub_auto_update_settings()
        stack_mode = st.get_setting("stack_mode", "hybrid").strip() or "hybrid"
        if stack_mode not in ("hybrid", "dpi_only"):
            stack_mode = "hybrid"
        dns_mode = st.get_setting("dns_selection_mode", "auto_fast").strip().lower() or "auto_fast"
        active_dns = engine.orchestrator.dns.get_active_dns(st)
        adblock_dns_enabled = (dns_mode == "auto_adblock") or bool(is_filtered_dns_server(active_dns))
    finally:
        st.close()
    autostart_status = engine.get_autostart_status()
    return SettingsResponse(
        expert_mode=bool(expert),
        auto_start_protection=bool(auto_start_prot),
        autostart_enabled=bool(autostart_status.get("enabled")),
        local_country=local_cc,
        direct_country=direct_cc.upper() if direct_cc else None,
        vpn_sub_auto_update_enabled=bool(sub_auto.get("enabled", True)),
        vpn_sub_auto_update_hours=float(sub_auto.get("interval_hours") or 6.0),
        auto_heal_enabled=bool(auto_heal),
        adblock_dns_enabled=adblock_dns_enabled,
        stack_mode=stack_mode,  # type: ignore[arg-type]
    )


def _apply_settings_patch(engine, body: SettingsPatchRequest) -> SettingsResponse:
    if body.expert_mode is not None:
        engine.set_expert_mode(body.expert_mode)
    if body.auto_start_protection is not None:
        engine.set_auto_start_protection(body.auto_start_protection)
    if body.autostart_enabled is not None:
        engine.set_autostart(
            body.autostart_enabled,
            auto_start_protection=body.auto_start_protection,
        )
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
    if body.adblock_dns_enabled is not None:
        engine.auto_pick_dns_profile("adblock" if body.adblock_dns_enabled else "fast")
    if body.vpn_sub_auto_update_enabled is not None or body.vpn_sub_auto_update_hours is not None:
        cur = engine.get_vpn_sub_auto_update_settings()
        eff_en = bool(cur.get("enabled", True)) if body.vpn_sub_auto_update_enabled is None else body.vpn_sub_auto_update_enabled
        eff_h = float(cur.get("interval_hours") or 6.0) if body.vpn_sub_auto_update_hours is None else max(0.5, float(body.vpn_sub_auto_update_hours))
        engine.set_vpn_sub_auto_update_settings(eff_en, eff_h)
    return _read_settings(engine)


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
        resolved_key = engine._resolve_network_info(st)[0]
        target_key = network_key.strip() if network_key and network_key.strip() else resolved_key
        rows = st.conn.execute(
            """
            SELECT network_key, strategy_family, strategy_id, ewma_wins, ewma_fails,
                   consecutive_fails, ewma_ttfb_ms, cooldown_until, updated_at
            FROM strategy_stats
            WHERE network_key = ?
            ORDER BY (ewma_wins / MAX(ewma_wins + ewma_fails, 0.0001)) DESC, ewma_wins DESC
            """,
            (target_key,),
        ).fetchall()
        if not rows and not network_key:
            rows = st.conn.execute(
                """
                SELECT network_key, strategy_family, strategy_id, ewma_wins, ewma_fails,
                       consecutive_fails, ewma_ttfb_ms, cooldown_until, updated_at
                FROM strategy_stats
                ORDER BY (ewma_wins / MAX(ewma_wins + ewma_fails, 0.0001)) DESC, ewma_wins DESC
                """
            ).fetchall()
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

    return DpiStatsResponse(network_key=target_key, processes=procs, items=items)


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
            res = await asyncio.to_thread(_apply_settings_patch, ctx.engine, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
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
                deleted = pe.delete_policy(body.scope, body.target, source=body.source)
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
