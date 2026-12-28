"""VPN subscriptions, node selection, quarantine reset, and latency probing routes (`/api/v1/vpn`)."""

from __future__ import annotations

import asyncio
from typing import Literal

from fastapi import APIRouter, HTTPException, Request

from netdoctor.api.schemas import (
    ActionResult,
    VpnAutoPickRequest,
    VpnNodeItem,
    VpnOverviewResponse,
    VpnQuarantineResetRequest,
    VpnSelectRequest,
    VpnStickyIpRequest,
    VpnSubscriptionCreateRequest,
    VpnSubscriptionItem,
    VpnTestRequest,
)
from netdoctor.orchestrators import select_best_ai_node
from netdoctor.storage import Storage
from netdoctor.vpn import is_ai_ru_tainted, is_placeholder_node


def _to_float_or_none(val: object) -> float | None:
    return float(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else None


def _node_sort_key(node: VpnNodeItem) -> tuple[int, int, int, float, int, str]:
    if node.is_placeholder:
        return (3, 0, 1, 1e9, node.priority, node.tag.lower())
    if node.status == "alive" and not node.quarantined:
        verified_rank = 0 if (node.https_verified and not node.ru_egress) else (2 if node.ru_egress else 1)
        return (
            0,
            verified_rank,
            0 if node.ping_ms is not None else 1,
            node.ping_ms if node.ping_ms is not None else 1e9,
            node.priority,
            node.tag.lower(),
        )
    if node.status == "unknown":
        return (1, 1, 0, 0.0, node.priority, node.tag.lower())
    if node.status == "dead":
        return (2, 1, 0, 0.0, node.priority, node.tag.lower())
    return (2, 2, 1, 0.0, node.priority, node.tag.lower())


def _build_vpn_overview(engine) -> VpnOverviewResponse:
    snap = engine.get_status_snapshot()
    orch_vpn = (snap.get("orchestrators") or {}).get("vpn") or {}
    active_main = str(orch_vpn.get("best_node") or "").strip()
    active_ai = str(orch_vpn.get("ai_node") or "").strip()
    best_ping_fb = _to_float_or_none(orch_vpn.get("best_ping_ms"))
    policy = snap.get("vpn_policy") or {}
    sub_auto = snap.get("vpn_sub_auto_update") or {}

    mode = str(policy.get("mode") or "auto").strip().lower()
    priority_node = str(policy.get("priority_node") or "").strip()
    ai_policy_node = str(policy.get("ai_node") or "").strip()
    main_is_auto = mode != "priority" or not priority_node
    ai_is_auto = not ai_policy_node

    subs = [
        VpnSubscriptionItem(
            id=str(s.get("id") or ""),
            name=str(s.get("name") or s.get("id") or ""),
            url_or_uri=str(s.get("url_or_uri") or ""),
            updated_at=str(s.get("updated_at") or ""),
            last_status=str(s.get("last_status") or ""),
            nodes_count=int(s.get("nodes_count") or 0),
        )
        for s in (snap.get("subscriptions_meta") or [])
    ]

    nodes: list[VpnNodeItem] = []
    for n in snap.get("vpn_nodes") or []:
        tag = str(n.get("tag") or "").strip()
        if not tag:
            continue
        ewma_rtt_ms = _to_float_or_none(n.get("ewma_rtt_ms"))
        tcp_ping_ms = _to_float_or_none(n.get("tcp_ping_ms"))
        ping_ms = _to_float_or_none(n.get("ping_ms"))
        if ping_ms is None:
            ping_ms = _to_float_or_none(n.get("latency_ms"))
        if ping_ms is None:
            ping_ms = ewma_rtt_ms
        if ping_ms is None:
            ping_ms = tcp_ping_ms
        if ping_ms is None and active_main and tag == active_main:
            ping_ms = best_ping_fb

        cb_state = str(n.get("cb_state") or "closed").strip().lower()
        protocol_ok = bool(n.get("protocol_ok", True))
        consecutive_fails = int(n.get("consecutive_fails") or 0)
        last_error = str(n.get("last_error") or n.get("probe_result") or "").strip()
        if last_error.lower() == "ok":
            last_error = ""
        quarantined = cb_state == "open"
        tunnel_verified = bool(n.get("tunnel_verified", False))

        is_active_main_role = bool(active_main and tag == active_main)
        is_active_ai_role = bool(active_ai and tag == active_ai)
        alive_raw = n.get("alive")
        ok_raw = n.get("ok")

        https_verified = bool(n.get("https_verified"))
        has_probe_evidence = (ping_ms is not None) or https_verified or tunnel_verified
        alive = bool(
            not quarantined
            and (alive_raw is True or ok_raw is True)
            and has_probe_evidence
        )
        status: Literal["alive", "unknown", "quarantined", "dead"]
        if quarantined:
            status = "quarantined"
        elif alive:
            status = "alive"
        elif alive_raw is False or consecutive_fails > 0 or bool(last_error):
            status = "dead"
        else:
            status = "unknown"

        is_main_selected = (not main_is_auto and priority_node == tag) or (main_is_auto and is_active_main_role)
        is_ai_selected = (not ai_is_auto and ai_policy_node == tag) or (ai_is_auto and is_active_ai_role)

        ru_tainted = (
            bool(n.get("ru_egress"))
            or bool(is_ai_ru_tainted(n))
            or str(n.get("region") or "").strip().lower() == "ru"
        )
        verified_country = str(n.get("verified_country") or "").strip().upper()
        raw_ttfb = n.get("http_ttfb_ms")
        http_ttfb_ms = (
            int(round(raw_ttfb))
            if isinstance(raw_ttfb, (int, float)) and not isinstance(raw_ttfb, bool)
            else None
        )
        ru_egress = bool(n.get("ru_egress")) or verified_country == "RU"
        raw_clean_egress = n.get("clean_egress")
        if ru_tainted or ru_egress or not alive or quarantined:
            eff_clean_egress = False
        elif isinstance(raw_clean_egress, bool):
            eff_clean_egress = raw_clean_egress
        else:
            # Live non-RU node that has not yet failed a clean-egress probe stays eligible.
            eff_clean_egress = True
        nodes.append(
            VpnNodeItem(
                tag=tag,
                display_name=str(n.get("display_name") or tag),
                protocol=str(n.get("protocol") or ""),
                region=str(n.get("region") or "other"),
                ping_ms=ping_ms,
                ewma_rtt_ms=ewma_rtt_ms,
                tcp_ping_ms=tcp_ping_ms,
                alive=alive,
                status=status,
                cb_state=cb_state,
                protocol_ok=protocol_ok,
                consecutive_fails=consecutive_fails,
                last_error=last_error,
                quarantined=quarantined,
                tunnel_verified=tunnel_verified,
                clean_egress=eff_clean_egress,
                https_verified=https_verified,
                verified_country=verified_country,
                http_ttfb_ms=http_ttfb_ms,
                ru_egress=ru_egress,
                active_main=is_active_main_role,
                active_ai=is_active_ai_role,
                is_main_selected=is_main_selected,
                is_ai_selected=is_ai_selected,
                subscription_id=str(n.get("subscription_id") or "default"),
                priority=int(n.get("priority") if n.get("priority") is not None else 100),
                is_placeholder=bool(is_placeholder_node(n)),
                ru_tainted=ru_tainted,
            )
        )

    nodes.sort(key=_node_sort_key)

    top5_cands = [
        n
        for n in nodes
        if n.alive
        and not n.quarantined
        and not n.is_placeholder
        and n.https_verified
        and not n.ru_egress
        and not n.ru_tainted
    ]
    top5_cands.sort(
        key=lambda n: (
            float(
                n.ewma_rtt_ms
                if n.ewma_rtt_ms is not None
                else (
                    n.ping_ms
                    if n.ping_ms is not None
                    else (n.http_ttfb_ms if n.http_ttfb_ms is not None else 99999.0)
                )
            ),
            n.tag,
        )
    )
    top5_pool: list[str] = []
    for rank, cand in enumerate(top5_cands[:5], start=1):
        cand.top5_rank = rank
        top5_pool.append(cand.tag)

    return VpnOverviewResponse(
        subscriptions=subs,
        nodes=nodes,
        top5_pool=top5_pool,
        mode=mode,
        priority_node=priority_node,
        ai_node=ai_policy_node,
        active_main=active_main,
        active_ai=active_ai,
        main_is_auto=main_is_auto,
        ai_is_auto=ai_is_auto,
        effective_main_node=active_main or (priority_node if not main_is_auto else ""),
        effective_ai_node=active_ai or (ai_policy_node if not ai_is_auto else ""),
        sticky_ip=bool(policy.get("sticky_ip", True)),
        sub_auto_update_enabled=bool(sub_auto.get("enabled", True)),
        sub_auto_update_hours=float(sub_auto.get("interval_hours") or 6.0),
    )


def create_vpn_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1/vpn", tags=["vpn"])

    @router.get("/overview", response_model=VpnOverviewResponse)
    async def vpn_overview(request: Request) -> VpnOverviewResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(_build_vpn_overview, ctx.engine)

    @router.post("/subscriptions", response_model=ActionResult)
    async def add_subscription(body: VpnSubscriptionCreateRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        try:
            count = await asyncio.to_thread(
                ctx.engine.add_vpn_subscription,
                body.url.strip(),
                name=body.name.strip(),
            )
        except Exception as exc:  # noqa: BLE001
            detail = str(exc).strip() or f"Ошибка загрузки подписки ({type(exc).__name__})"
            raise HTTPException(status_code=400, detail=detail) from exc
        if count <= 0:
            raise HTTPException(status_code=400, detail="Не найдено ни одной валидной VPN-ноды по этой ссылке")
        await ctx.push_status_now()
        msg = f"Добавлено нод: {count}"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"nodes_added": count, "nodes_count": count})

    @router.post("/subscriptions/{sub_id}/refresh", response_model=ActionResult)
    async def refresh_subscription(sub_id: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        counts = await asyncio.to_thread(ctx.engine.refresh_vpn_subscriptions, sub_id=sub_id)
        await ctx.push_status_now()
        msg = f"Подписка обновлена ({counts.get(sub_id, sum(counts.values()))} нод)"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"counts": counts})

    @router.delete("/subscriptions/{sub_id}", response_model=ActionResult)
    async def delete_subscription(sub_id: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        deleted = await asyncio.to_thread(ctx.engine.delete_vpn_subscription, sub_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Подписка не найдена: {sub_id}")
        await ctx.push_status_now()
        await ctx.broadcast_toast("info", "Подписка удалена")
        return ActionResult(ok=True, message="Подписка удалена", data={"deleted": True})

    @router.post("/sticky-ip", response_model=ActionResult)
    async def set_sticky_ip(body: VpnStickyIpRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        res = await asyncio.to_thread(ctx.engine.set_vpn_sticky_ip, body.sticky_ip)
        await ctx.push_status_now()
        msg = (
            "Фиксированный сервер (Sticky IP) включён"
            if body.sticky_ip
            else "Автопереключение по Top-5 включено"
        )
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=bool(res.get("ok", True)), message=msg, data=res if isinstance(res, dict) else {})

    @router.post("/select", response_model=ActionResult)
    async def select_vpn_node(body: VpnSelectRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        raw_tag = (body.node_tag or "").strip()
        try:
            if body.target == "main":
                if not raw_tag or raw_tag in ("auto", "vpn-auto"):
                    res = await asyncio.to_thread(ctx.engine.set_vpn_selection_mode, "auto")
                    msg = "Включён автовыбор быстрейшей ноды"
                else:
                    res = await asyncio.to_thread(ctx.engine.set_vpn_priority_node, raw_tag)
                    msg = f"Выбрана основная нода: {raw_tag}"
            else:
                target_tag = None if (not raw_tag or raw_tag in ("auto", "vpn-auto")) else raw_tag
                res = await asyncio.to_thread(ctx.engine.set_vpn_ai_node, target_tag)
                msg = f"AI-нода: {target_tag}" if target_tag else "AI-нода: автовыбор"
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=bool(res.get("ok", True)), message=msg, data=res if isinstance(res, dict) else {})

    @router.post("/auto-pick", response_model=ActionResult)
    async def auto_pick_vpn_node(body: VpnAutoPickRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        selected_node = ""
        if body.target == "main":
            res = await asyncio.to_thread(ctx.engine.set_vpn_selection_mode, "auto")
            reconcile = res.get("reconcile") if isinstance(res, dict) else None
            selected_node = str((reconcile or {}).get("selected") or "").strip()
            if not selected_node:
                ov = await asyncio.to_thread(_build_vpn_overview, ctx.engine)
                selected_node = ov.effective_main_node or next(
                    (n.tag for n in ov.nodes if n.status == "alive" and not n.is_placeholder),
                    "",
                )
            msg = (
                f"Подобран основной VPN: {selected_node}"
                if selected_node
                else "Включён автоподбор основного VPN"
            )
        else:
            res = await asyncio.to_thread(ctx.engine.set_vpn_ai_node, None)

            def _resolve_ai_node() -> str:
                st = Storage(ctx.engine.db_path)
                try:
                    nodes = st.get_all_subscription_nodes()
                    health_map = st.get_vpn_node_health_map()
                finally:
                    st.close()
                tag, _mode = select_best_ai_node(nodes, health_map)
                return str(tag or "").strip()

            try:
                selected_node = await asyncio.to_thread(_resolve_ai_node)
            except Exception:  # noqa: BLE001
                ov = await asyncio.to_thread(_build_vpn_overview, ctx.engine)
                selected_node = ov.effective_ai_node
            msg = (
                f"Подобран AI VPN: {selected_node}"
                if selected_node
                else "Включён автоподбор AI VPN"
            )

        await ctx.push_status_now()
        await ctx.broadcast_toast("info", msg)
        data = dict(res) if isinstance(res, dict) else {}
        data.update({"target": body.target, "selected_node": selected_node, "mode": "auto"})
        return ActionResult(ok=bool(res.get("ok", True)) if isinstance(res, dict) else True, message=msg, data=data)

    @router.post("/test", response_model=ActionResult)
    async def test_vpn_nodes(request: Request, body: VpnTestRequest | None = None) -> ActionResult:
        ctx = request.app.state.ctx
        target_tag = (body.node_tag or "").strip() if body else ""
        if target_tag:
            try:
                res = await asyncio.to_thread(ctx.engine.probe_vpn_node, target_tag, reset_quarantine=True)
            except ValueError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            await ctx.push_status_now()
            alive = bool(res.get("alive") or res.get("ok"))
            msg = f"Нода {target_tag}: {'доступна' if alive else 'недоступна'}"
            await ctx.broadcast_toast("info" if alive else "warn", msg)
            return ActionResult(
                ok=True,
                message=msg,
                data={"total": 1, "alive": 1 if alive else 0, "results": [res]},
            )

        if body and body.reset_quarantine:
            await asyncio.to_thread(ctx.engine.reset_vpn_quarantine)
        results = await asyncio.to_thread(ctx.engine.probe_all_vpn_nodes)
        await ctx.push_status_now()
        real_results = [
            r
            for r in (results or [])
            if not is_placeholder_node(r) and bool(r.get("enabled", True))
        ]
        alive_count = sum(1 for r in real_results if r.get("alive") or r.get("ok"))
        msg = f"Проверено нод: {len(real_results)}, живых: {alive_count}"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(
            ok=True,
            message=msg,
            data={"total": len(real_results), "alive": alive_count, "results": results or []},
        )

    return router
