"""VPN subscriptions, node selection, and latency probing routes (`/api/v1/vpn`)."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request

from netdoctor.api.schemas import (
    ActionResult,
    VpnNodeItem,
    VpnOverviewResponse,
    VpnSelectRequest,
    VpnSubscriptionCreateRequest,
    VpnSubscriptionItem,
)
from netdoctor.vpn import is_egress_ru_tainted, is_placeholder_node


def _build_vpn_overview(engine) -> VpnOverviewResponse:
    snap = engine.get_status_snapshot()
    orch_vpn = (snap.get("orchestrators") or {}).get("vpn") or {}
    active_main = str(orch_vpn.get("best_node") or "")
    active_ai = str(orch_vpn.get("ai_node") or "")
    policy = snap.get("vpn_policy") or {}
    sub_auto = snap.get("vpn_sub_auto_update") or {}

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
        ping_raw = n.get("ping_ms")
        if ping_raw is None:
            ping_raw = n.get("latency_ms")
        ping_ms = float(ping_raw) if isinstance(ping_raw, (int, float)) else None
        alive = bool(n.get("alive", n.get("ok", ping_ms is not None)))
        ru_tainted = bool(is_egress_ru_tainted(n))
        nodes.append(
            VpnNodeItem(
                tag=tag,
                display_name=str(n.get("display_name") or tag),
                protocol=str(n.get("protocol") or ""),
                region=str(n.get("region") or "other"),
                ping_ms=ping_ms,
                alive=alive,
                clean_egress=bool(n.get("clean_egress", not ru_tainted)),
                active_main=bool(active_main and tag == active_main),
                active_ai=bool(active_ai and tag == active_ai),
                subscription_id=str(n.get("subscription_id") or "default"),
                priority=int(n.get("priority") if n.get("priority") is not None else 100),
                is_placeholder=bool(is_placeholder_node(n)),
                ru_tainted=ru_tainted,
            )
        )

    return VpnOverviewResponse(
        subscriptions=subs,
        nodes=nodes,
        mode=str(policy.get("mode") or "auto"),
        priority_node=str(policy.get("priority_node") or ""),
        active_main=active_main,
        active_ai=active_ai,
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
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if count <= 0:
            raise HTTPException(status_code=400, detail="Не найдено ни одной валидной VPN-ноды по этой ссылке")
        ctx.notify_status_changed()
        msg = f"Добавлено нод: {count}"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"nodes_added": count})

    @router.post("/subscriptions/{sub_id}/refresh", response_model=ActionResult)
    async def refresh_subscription(sub_id: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        counts = await asyncio.to_thread(ctx.engine.refresh_vpn_subscriptions, sub_id=sub_id)
        ctx.notify_status_changed()
        msg = f"Подписка обновлена ({counts.get(sub_id, sum(counts.values()))} нод)"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"counts": counts})

    @router.delete("/subscriptions/{sub_id}", response_model=ActionResult)
    async def delete_subscription(sub_id: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        deleted = await asyncio.to_thread(ctx.engine.delete_vpn_subscription, sub_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Подписка не найдена: {sub_id}")
        ctx.notify_status_changed()
        await ctx.broadcast_toast("info", "Подписка удалена")
        return ActionResult(ok=True, message="Подписка удалена", data={"deleted": True})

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
        ctx.notify_status_changed()
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=bool(res.get("ok", True)), message=msg, data=res if isinstance(res, dict) else {})

    @router.post("/test", response_model=ActionResult)
    async def test_vpn_nodes(request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        results = await asyncio.to_thread(ctx.engine.probe_all_vpn_nodes)
        ctx.notify_status_changed()
        alive_count = sum(1 for r in (results or []) if r.get("alive") or r.get("ok"))
        msg = f"Проверено нод: {len(results or [])}, живых: {alive_count}"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(
            ok=True,
            message=msg,
            data={"total": len(results or []), "alive": alive_count, "results": results or []},
        )

    return router
