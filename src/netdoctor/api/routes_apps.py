"""Application routing routes (`/api/v1/apps`)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response

from netdoctor.api.app_icons import (
    extract_exe_icon_png,
    get_exe_display_name,
    has_exe_icon_fast,
    is_system_app,
)
from netdoctor.api.schemas import (
    ActionResult,
    ApiAppRouteMode,
    AppCustomAddRequest,
    AppGroupItem,
    AppRouteUpdateRequest,
)

_ENGINE_TO_API_MODE: dict[str, ApiAppRouteMode] = {
    "auto": "auto",
    "direct": "direct",
    "direct_dpi": "dpi",
    "tcp_vpn_udp_direct": "tcp_vpn",
    "vpn": "vpn",
}

_API_TO_ENGINE_MODE: dict[str, str] = {
    "auto": "auto",
    "direct": "direct",
    "dpi": "direct_dpi",
    "direct_dpi": "direct_dpi",
    "tcp_vpn": "tcp_vpn_udp_direct",
    "tcp_vpn_udp_direct": "tcp_vpn_udp_direct",
    "vpn": "vpn",
}


def _to_app_item(group: dict) -> AppGroupItem:
    root_exe = str(group.get("root_exe") or "")
    root_name = str(group.get("root_name") or Path(root_exe).name or root_exe)
    raw_mode = str(group.get("route_mode") or "auto").strip().lower()
    api_mode: ApiAppRouteMode = _ENGINE_TO_API_MODE.get(raw_mode, "auto")
    publisher = str(group.get("publisher") or "")
    display_name = get_exe_display_name(root_exe, root_name)
    has_icon = bool(root_exe and has_exe_icon_fast(root_exe))
    return AppGroupItem(
        app_key=root_name.lower(),
        name=str(group.get("name") or Path(root_name).stem or root_name),
        display_name=display_name,
        root_name=root_name,
        root_exe=root_exe,
        running=bool(group.get("running")),
        route_mode=api_mode,
        publisher=publisher,
        has_raw_sockets=bool(group.get("has_raw_sockets")),
        has_icon=has_icon,
        is_system=is_system_app(root_name, root_exe, publisher),
        domains=[str(d) for d in (group.get("domains") or [])],
        processes=[str(p) for p in (group.get("processes") or [])],
    )


def create_apps_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1/apps", tags=["apps"])
    exe_by_key: dict[str, str] = {}

    def _populate_exe_map(groups: list[dict]) -> None:
        for g in groups:
            rn = str(g.get("root_name") or "").strip().lower()
            rexe = str(g.get("root_exe") or "").strip()
            if rn and rexe:
                exe_by_key[rn] = rexe

    @router.get("", response_model=list[AppGroupItem])
    async def list_apps(request: Request) -> list[AppGroupItem]:
        ctx = request.app.state.ctx
        groups = await asyncio.to_thread(ctx.engine.get_app_groups_snapshot)
        _populate_exe_map(groups)
        return await asyncio.to_thread(lambda: [_to_app_item(g) for g in groups])

    @router.get("/icon")
    async def get_app_icon(request: Request, app_key: str = Query(..., min_length=1)) -> Response:
        needle = app_key.strip().lower()
        if not needle or "/" in needle or "\\" in needle or ".." in needle:
            raise HTTPException(status_code=404, detail="Icon not found")
        ctx = request.app.state.ctx
        exe_path = exe_by_key.get(needle)
        if exe_path is None:
            groups = await asyncio.to_thread(ctx.engine.get_app_groups_snapshot)
            _populate_exe_map(groups)
            exe_path = exe_by_key.get(needle)
        if not exe_path:
            raise HTTPException(status_code=404, detail="Icon not found")
        png = await asyncio.to_thread(extract_exe_icon_png, exe_path)
        if not png:
            raise HTTPException(status_code=404, detail="Icon not found")
        return Response(
            content=png,
            media_type="image/png",
            headers={"Cache-Control": "max-age=3600"},
        )

    @router.put("/{app_key}/route", response_model=ActionResult)
    async def update_app_route(app_key: str, body: AppRouteUpdateRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        engine_mode = _API_TO_ENGINE_MODE.get(body.mode)
        if engine_mode is None:
            raise HTTPException(status_code=400, detail=f"Неподдерживаемый режим: {body.mode}")
        groups = await asyncio.to_thread(ctx.engine.get_app_groups_snapshot)
        needle = app_key.strip().lower()
        match = next(
            (
                g
                for g in groups
                if str(g.get("root_name") or "").strip().lower() == needle
                or str(g.get("root_exe") or "").strip().lower() == needle
            ),
            None,
        )
        if match is None:
            raise HTTPException(status_code=404, detail=f"Программа не найдена: {app_key}")
        target_exe = str(match["root_exe"])
        res = await asyncio.to_thread(ctx.engine.set_app_route_mode, target_exe, engine_mode)
        await ctx.push_status_now()
        return ActionResult(
            ok=bool(res.get("ok", True)),
            message=f"{match.get('name') or app_key}: {_ENGINE_TO_API_MODE.get(engine_mode, engine_mode)}",
            data=res if isinstance(res, dict) else {},
        )

    @router.post("/custom", response_model=ActionResult)
    async def add_custom_app(body: AppCustomAddRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        exe_path = body.exe_path.strip().strip('"')
        if not exe_path:
            raise HTTPException(status_code=400, detail="Путь к .exe не может быть пустым")
        engine_mode = _API_TO_ENGINE_MODE.get(body.mode, "vpn")
        res = await asyncio.to_thread(ctx.engine.set_app_route_mode, exe_path, engine_mode)
        name = Path(exe_path).name or exe_path
        if name:
            exe_by_key[name.strip().lower()] = exe_path
        await ctx.push_status_now()
        await ctx.broadcast_toast("info", f"Добавлена программа: {name}")
        return ActionResult(ok=bool(res.get("ok", True)), message=f"Добавлено: {name}", data=res)

    return router
