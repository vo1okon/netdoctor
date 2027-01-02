"""Core status, stack lifecycle, diagnostics, domain fix, DNS and updates routes."""

from __future__ import annotations

import asyncio
import logging
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from netdoctor import __version__
from netdoctor.core.domain_utils import LAYER_RU_MAP
from netdoctor.api.schemas import (
    ActionResult,
    DefaultPolicyInfo,
    DiagnosticBundleRequest,
    DiagnosticBundleResponse,
    DiagnosticCheckItem,
    DiagnosticCheckResponse,
    DomainFixRequest,
    DomainFixResponse,
    DpiCalibrateResponse,
    DpiCalibrateTargetResult,
    DpiHealthCheckResponse,
    DpiHealthItem,
    OpenFolderRequest,
    PreflightIssue,
    ProcessState,
    StackModeRequest,
    StatusCounts,
    StatusResponse,
    TelegramProxyInfo,
    TrafficHistoryPoint,
    TrafficLayers,
    TrafficTelemetry,
    UpdateApplyRequest,
    UserDomainRuleItem,
    VpnNodeBrief,
)
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.diagnostics_bundle import (
    build_diagnostics_bundle,
    open_path_in_explorer,
    validate_explorer_path,
)
from netdoctor.storage import Storage
from netdoctor.vpn import is_egress_ru_tainted

logger = logging.getLogger(__name__)

TRACKED_PROCESSES: tuple[str, ...] = ("sing-box", "xray", "winws2-tcp", "winws2-udp", "tg-ws-proxy")


def _clean_domain_input(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return ""
    if "://" in s:
        parsed = urllib.parse.urlsplit(s)
        if parsed.username is not None or parsed.password is not None:
            return ""
        s = parsed.hostname or ""
    else:
        if "@" in s:
            return ""
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in s and not s.startswith("["):
            s = s.rsplit(":", 1)[0]
    cleaned = s.strip().lower().strip(".")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or "@" in ch for ch in cleaned):
        return ""
    return cleaned


def _extract_vpn_brief(
    nodes: list[dict[str, Any]],
    tag: str | None,
    *,
    fallback_ping_ms: float | int | None = None,
) -> VpnNodeBrief | None:
    clean_tag = str(tag or "").strip()
    if not clean_tag:
        return None
    fb_ping = float(fallback_ping_ms) if isinstance(fallback_ping_ms, (int, float)) else None
    match = next((n for n in nodes if str(n.get("tag") or "").strip() == clean_tag), None)
    if match is None:
        return VpnNodeBrief(tag=clean_tag, display_name=clean_tag, ping_ms=fb_ping, alive=False)
    ping_raw = match.get("ping_ms")
    if ping_raw is None:
        ping_raw = match.get("latency_ms")
    if ping_raw is None:
        ping_raw = match.get("ewma_rtt_ms")
    ping_ms = float(ping_raw) if isinstance(ping_raw, (int, float)) else fb_ping
    cb_state = str(match.get("cb_state") or "closed")
    alive = bool(
        cb_state != "open"
        and (
            match.get("alive") is True
            or match.get("ok") is True
            or (match.get("alive") is not False and ping_ms is not None)
        )
    )
    clean_egress = bool(match.get("clean_egress", not is_egress_ru_tainted(match)))
    return VpnNodeBrief(
        tag=clean_tag,
        display_name=str(match.get("display_name") or clean_tag),
        region=str(match.get("region") or "other"),
        ping_ms=ping_ms,
        clean_egress=clean_egress,
        alive=alive,
    )


def _safe_dpi_strategies(engine: Any, net_key: str) -> Any:
    try:
        from netdoctor.api.routes_expert import build_dpi_strategies_info

        return build_dpi_strategies_info(engine, net_key=net_key)
    except Exception:  # noqa: BLE001
        return None


def build_status_response(engine: Any, *, ctx: Any | None = None) -> StatusResponse:
    from netdoctor.core.engine import NetdoctorEngine

    use_fast = (
        getattr(getattr(engine, "get_status_snapshot", None), "__func__", None)
        is NetdoctorEngine.get_status_snapshot
        and callable(getattr(engine, "get_fast_status_snapshot", None))
    )
    snap = engine.get_fast_status_snapshot() if use_fast else engine.get_status_snapshot()
    net_key = str(snap.get("network_key") or "")

    snap_def_pol = snap.get("default_policy")
    if isinstance(snap_def_pol, dict) and "local_country_setting" in snap and "direct_country" in snap:
        raw_def_act = str(snap_def_pol.get("action") or "vpn").strip().lower()
        def_action = raw_def_act if raw_def_act in ("vpn", "dpi", "direct") else "vpn"
        def_auto_escalate = bool(snap_def_pol.get("auto_escalate"))
        local_cc_setting = str(snap.get("local_country_setting") or "auto")
        direct_cc = snap.get("direct_country")
    else:
        st = Storage(engine.db_path)
        try:
            pe = PolicyEngine(st)
            def_pol = pe.get_default_policy()
            raw_def_act = str(def_pol.action or "vpn").strip().lower()
            def_action = raw_def_act if raw_def_act in ("vpn", "dpi", "direct") else "vpn"
            def_auto_escalate = bool(def_pol.auto_escalate)
            local_cc_setting = engine.geo_region.get_local_country_setting(st)
            direct_cc = engine.geo_region.get_effective_country(net_key, storage=st)
        finally:
            st.close()

    raw_procs = snap.get("processes") or {}
    procs: dict[str, ProcessState] = {}
    for pname in TRACKED_PROCESSES:
        p = raw_procs.get(pname) or {}
        if not isinstance(p, dict):
            procs[pname] = ProcessState(running=False)
            continue
        procs[pname] = ProcessState(
            running=bool(p.get("running")),
            pid=int(p["pid"]) if isinstance(p.get("pid"), int) else None,
            memory_mb=float(p["memory_mb"]) if isinstance(p.get("memory_mb"), (int, float)) else None,
            uptime_sec=float(p["uptime_sec"]) if isinstance(p.get("uptime_sec"), (int, float)) else None,
            detail=str(p.get("detail") or ""),
        )

    orch_vpn = (snap.get("orchestrators") or {}).get("vpn") or {}
    nodes = list(snap.get("vpn_nodes") or [])
    active_main = _extract_vpn_brief(
        nodes,
        orch_vpn.get("best_node"),
        fallback_ping_ms=orch_vpn.get("best_ping_ms"),
    )
    active_ai = _extract_vpn_brief(nodes, orch_vpn.get("ai_node"))

    stack_mode = str(snap.get("stack_mode") or "hybrid")
    if stack_mode not in ("hybrid", "dpi_only"):
        stack_mode = "hybrid"
    if stack_mode == "dpi_only":
        st_dpi_def = Storage(engine.db_path)
        try:
            dpi_def_raw = (st_dpi_def.get_setting("dpi_only_default_route", "") or "").strip().lower()
        finally:
            st_dpi_def.close()
        def_action = "direct" if dpi_def_raw == "direct" else "dpi"

    pending = snap.get("pending_changes") or {}
    running = bool(snap.get("running"))
    restart_req = bool(running and getattr(ctx, "restart_required", False))
    restart_reason = getattr(ctx, "restart_reason", None) if restart_req else None
    t_sample = (
        ctx.sample_traffic(running=running, snap=snap)
        if ctx is not None and callable(getattr(ctx, "sample_traffic", None))
        else {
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
    )
    snap_sockets = int(snap.get("live_connections_count") or 0)
    live_sockets = snap_sockets if snap_sockets > 0 else int(t_sample.get("live_sockets") or 0)
    t_layers = t_sample.get("layers") or {}
    t_layer_bytes = t_sample.get("layer_bytes") or {}
    t_layer_bps = t_sample.get("layer_bps") or {}
    t_history = t_sample.get("traffic_history") or []
    bypass_pct = t_sample.get("bypass_vpn_percent")
    started_at_val = t_sample.get("started_at")

    demoted_count = 0
    try:
        _st_dm = Storage(engine.db_path)
        try:
            demoted_count = int(_st_dm.count_demoted_hosts())
        finally:
            _st_dm.close()
    except Exception:  # noqa: BLE001
        demoted_count = 0

    tg_proxy_info: TelegramProxyInfo | None = None
    get_tg_fn = getattr(engine, "get_telegram_proxy_info", None)
    if callable(get_tg_fn):
        try:
            raw_tg = get_tg_fn(processes=raw_procs)
            if isinstance(raw_tg, dict):
                tg_url = str(raw_tg.get("tg_link") or raw_tg.get("url") or "")
                tg_port = int(raw_tg.get("port") or 10808)
                dd_sec = str(raw_tg.get("dd_secret") or "")
                if not tg_url and dd_sec:
                    tg_url = f"tg://proxy?server=127.0.0.1&port={tg_port}&secret={dd_sec}"
                https_url = str(raw_tg.get("https_link") or "")
                if not https_url and dd_sec:
                    https_url = f"https://t.me/proxy?server=127.0.0.1&port={tg_port}&secret={dd_sec}"
                tg_proxy_info = TelegramProxyInfo(
                    enabled=bool(raw_tg.get("enabled", str(raw_tg.get("mode") or "mtproto").lower() == "mtproto")),
                    running=bool(raw_tg.get("running", (raw_procs.get("tg-ws-proxy") or {}).get("running"))),
                    port=tg_port,
                    tg_link=tg_url,
                    https_link=https_url,
                )
        except Exception:  # noqa: BLE001
            tg_proxy_info = None

    raw_preflight = snap.get("preflight")
    if isinstance(raw_preflight, dict):
        raw_issues = raw_preflight.get("issues") or []
    elif callable(getattr(engine, "run_preflight_checks", None)):
        try:
            raw_issues = (engine.run_preflight_checks(stack_mode=stack_mode) or {}).get("issues") or []
        except Exception:  # noqa: BLE001
            raw_issues = []
    else:
        raw_issues = []
    preflight_issues = [
        PreflightIssue(
            id=str(it.get("id") or ""),
            severity=str(it.get("severity") or "warning"),
            title=str(it.get("title") or ""),
            detail=str(it.get("detail") or ""),
        )
        for it in raw_issues
        if isinstance(it, dict) and str(it.get("id") or "").strip()
    ]

    return StatusResponse(
        version=__version__,
        admin=bool(snap.get("is_admin")),
        running=running,
        stack_mode=stack_mode,  # type: ignore[arg-type]
        default_policy=DefaultPolicyInfo(
            action=def_action,  # type: ignore[arg-type]
            auto_escalate=def_auto_escalate,
        ),
        expert_mode=bool(snap.get("expert_mode")),
        direct_country=direct_cc.upper() if direct_cc else None,
        local_country_setting=local_cc_setting,
        network_key=net_key,
        network_isp=str(snap.get("network_isp") or ""),
        network_asn=int(snap.get("network_asn") or 0),
        processes=procs,
        active_main_node=active_main,
        active_ai_node=active_ai,
        counts=StatusCounts(
            domains=int(snap["domains_count"]) if "domains_count" in snap else len(snap.get("domain_rows") or []),
            apps=int(snap["apps_count"]) if "apps_count" in snap else len(snap.get("app_groups") or []),
            live_sockets=live_sockets,
            vpn_nodes=int(snap.get("vpn_nodes_count") or len(nodes)),
            subscriptions=int(snap["subscriptions_count"])
            if "subscriptions_count" in snap
            else len(snap.get("subscriptions_meta") or []),
        ),
        traffic=TrafficTelemetry(
            up_bps=int(t_sample.get("up_bps") or 0),
            down_bps=int(t_sample.get("down_bps") or 0),
            session_up_bytes=int(t_sample.get("session_up_bytes") or 0),
            session_down_bytes=int(t_sample.get("session_down_bytes") or 0),
            uptime_sec=int(t_sample.get("uptime_sec") or 0),
            started_at=float(started_at_val) if isinstance(started_at_val, (int, float)) else None,
            bypass_vpn_percent=float(bypass_pct) if isinstance(bypass_pct, (int, float)) else None,
            demoted_count=demoted_count,
            layers=TrafficLayers(
                dpi=int(t_layers.get("dpi") or 0),
                dns=int(t_layers.get("dns") or 0),
                vpn=int(t_layers.get("vpn") or 0) + int(t_layers.get("ai") or 0),
                ai=0,
                direct=int(t_layers.get("direct") or 0),
            ),
            layer_bytes=TrafficLayers(
                dpi=int(t_layer_bytes.get("dpi") or 0),
                dns=int(t_layer_bytes.get("dns") or 0),
                vpn=int(t_layer_bytes.get("vpn") or 0) + int(t_layer_bytes.get("ai") or 0),
                ai=0,
                direct=int(t_layer_bytes.get("direct") or 0),
            ),
            layer_bps=TrafficLayers(
                dpi=int(t_layer_bps.get("dpi") or 0),
                dns=int(t_layer_bps.get("dns") or 0),
                vpn=int(t_layer_bps.get("vpn") or 0) + int(t_layer_bps.get("ai") or 0),
                ai=0,
                direct=int(t_layer_bps.get("direct") or 0),
            ),
            traffic_history=[
                TrafficHistoryPoint(
                    ts=float(pt.get("ts") or 0.0),
                    vpn_bps=int(pt.get("vpn_bps") or 0),
                    dpi_bps=int(pt.get("dpi_bps") or 0),
                    direct_bps=int(pt.get("direct_bps") or 0),
                    dns_bps=int(pt.get("dns_bps") or 0),
                )
                for pt in t_history
                if isinstance(pt, dict)
            ],
        ),
        vpn_degraded=bool(snap.get("vpn_degraded")),
        vpn_degraded_reason=str(snap.get("vpn_degraded_reason") or ""),
        vpn_refresh_phase=str(snap.get("vpn_refresh_phase") or "idle"),
        dns_alert=snap.get("dns_alert"),
        preflight_issues=preflight_issues,
        pending_changes_count=int(pending.get("count") or 0),
        restart_required=restart_req,
        restart_reason=restart_reason,
        active_dpi_strategy=str(snap.get("active_dpi_strategy") or ""),
        dpi_strategies=_safe_dpi_strategies(engine, net_key),
        telegram_proxy=tg_proxy_info,
    )


def create_core_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["core"])
    stack_lifecycle_lock = asyncio.Lock()

    @router.get("/status", response_model=StatusResponse)
    async def get_status(request: Request) -> StatusResponse:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(build_status_response, ctx.engine, ctx=ctx)

    @router.post("/stack/start", response_model=ActionResult)
    async def start_stack(request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        async with stack_lifecycle_lock:
            if callable(getattr(ctx, "reset_session_traffic", None)):
                ctx.reset_session_traffic()
            res = await asyncio.to_thread(ctx.engine.start_autopilot, force=True)
            ctx.clear_restart_required()
            await ctx.push_status_now()
            ok = bool(res.get("ok", True)) if isinstance(res, dict) else True
            msg = "Защита запущена" if ok else str((res or {}).get("error") or "Не удалось запустить защиту")
            if not ok:
                logger.error("POST /api/v1/stack/start failed: %s", msg)
            await ctx.broadcast_toast("info" if ok else "error", msg)
            return ActionResult(ok=ok, message=msg, data=res if isinstance(res, dict) else {})

    @router.post("/stack/stop", response_model=ActionResult)
    async def stop_stack(request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        async with stack_lifecycle_lock:
            stopped = await asyncio.to_thread(ctx.engine.stop_services)
            if callable(getattr(ctx, "reset_session_traffic", None)):
                ctx.reset_session_traffic()
            ctx.clear_restart_required()
            await ctx.push_status_now()
            msg = "Защита остановлена"
            await ctx.broadcast_toast("info", msg)
            return ActionResult(ok=True, message=msg, data={"stopped": list(stopped or [])})

    @router.post("/stack/restart", response_model=ActionResult)
    async def restart_stack(request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        async with stack_lifecycle_lock:
            if callable(getattr(ctx, "reset_session_traffic", None)):
                ctx.reset_session_traffic()

            def _do_restart() -> dict[str, Any]:
                stopped = ctx.engine.stop_services()
                res = ctx.engine.start_autopilot(force=True)
                out = dict(res) if isinstance(res, dict) else {}
                out["stopped"] = list(stopped or [])
                return out

            res = await asyncio.to_thread(_do_restart)
            ctx.clear_restart_required()
            await ctx.push_status_now()
            ok = bool(res.get("ok", True))
            msg = "Защита перезапущена" if ok else str(res.get("error") or "Не удалось перезапустить защиту")
            if not ok:
                logger.error("POST /api/v1/stack/restart failed: %s", msg)
            await ctx.broadcast_toast("info" if ok else "error", msg)
            return ActionResult(ok=ok, message=msg, data=res)

    @router.post("/stack/mode", response_model=ActionResult)
    async def set_stack_mode(body: StackModeRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        async with stack_lifecycle_lock:
            res = await asyncio.to_thread(ctx.engine.set_stack_mode, body.mode)
            await ctx.push_status_now()
            ok = bool(res.get("ok", True)) if isinstance(res, dict) else True
            label = "С VPN" if body.mode == "hybrid" else "Без VPN (только DPI)"
            if ok:
                msg = label
                await ctx.broadcast_toast("info", f"Режим изменён: {label}")
            else:
                err = str((res or {}).get("error") or "Ошибка переключения режима")
                msg = err
                await ctx.broadcast_toast("error", err)
            return ActionResult(ok=ok, message=msg, data=res if isinstance(res, dict) else {})

    @router.get("/diagnostics/last", response_model=DiagnosticCheckResponse | None)
    async def diagnostics_last(request: Request) -> DiagnosticCheckResponse | None:
        ctx = request.app.state.ctx
        return ctx.last_diagnostics_check

    @router.post("/diagnostics/check", response_model=DiagnosticCheckResponse)
    async def diagnostics_check(request: Request) -> DiagnosticCheckResponse:
        ctx = request.app.state.ctx
        raw = await asyncio.to_thread(ctx.engine.run_connectivity_tests, include_key_services=True)
        items: list[DiagnosticCheckItem] = []
        for r in raw.get("results") or []:
            lat = r.get("latency_ms")
            if lat is None:
                lat = r.get("ttfb_ms")
            items.append(
                DiagnosticCheckItem(
                    domain=str(r.get("domain") or ""),
                    label=str(r.get("label") or r.get("service_group") or r.get("domain") or ""),
                    service_group=str(r.get("service_group") or ""),
                    ok=bool(r.get("ok")),
                    layer=str(r.get("layer") or ""),
                    strategy_id=str(r.get("strategy_id") or ""),
                    latency_ms=float(lat) if isinstance(lat, (int, float)) else None,
                    error=str(r.get("error") or ""),
                    status_code=int(r["status_code"]) if isinstance(r.get("status_code"), int) else None,
                )
            )
        resp = DiagnosticCheckResponse(
            ok=bool(raw.get("ok", True)),
            passed=int(raw.get("passed") or 0),
            total=int(raw.get("total") or len(items)),
            success_rate=float(raw.get("success_rate") or 0.0),
            checked_at=datetime.now(timezone.utc).isoformat(),
            results=items,
        )
        ctx.last_diagnostics_check = resp
        return resp

    @router.post("/diagnostics/bundle", response_model=DiagnosticBundleResponse)
    async def diagnostics_bundle(body: DiagnosticBundleRequest, request: Request) -> DiagnosticBundleResponse:
        ctx = request.app.state.ctx
        eng = ctx.engine
        base_dir = Path(eng.db_path).resolve().parent
        snap = await asyncio.to_thread(eng.get_status_snapshot)
        zip_path = await asyncio.to_thread(
            build_diagnostics_bundle,
            base_dir,
            user_comment=body.comment,
            db_path=eng.db_path,
            configs_dir=eng.configs_dir,
            logs_dir=eng.logs_dir,
            engine_state={"stack_mode": snap.get("stack_mode"), "running": snap.get("running")},
            extra_secrets=(ctx.api_token,),
        )
        p = Path(zip_path).resolve()
        await ctx.broadcast_toast("info", f"Баг-репорт сохранён: {p.name}")
        return DiagnosticBundleResponse(ok=True, path=str(p), filename=p.name, folder=str(p.parent))

    @router.post("/diagnostics/open-folder", response_model=ActionResult)
    async def diagnostics_open_folder(body: OpenFolderRequest, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        eng = ctx.engine
        base_dir = Path(eng.db_path).resolve().parent
        logs_dir = Path(eng.logs_dir).resolve()
        configs_dir = Path(eng.configs_dir).resolve()
        allowed_roots = (base_dir, logs_dir, configs_dir)
        try:
            target = validate_explorer_path(body.path, allowed_roots, default_dir=base_dir / "reports")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = await asyncio.to_thread(open_path_in_explorer, target)
        ok = bool(res.get("ok"))
        msg = "Папка открыта" if ok else str(res.get("error") or "Не удалось открыть папку")
        return ActionResult(ok=ok, message=msg, data=res)

    @router.post("/dpi/calibrate", response_model=DpiCalibrateResponse)
    async def dpi_calibrate(request: Request) -> DpiCalibrateResponse:
        ctx = request.app.state.ctx
        raw = await asyncio.to_thread(ctx.engine.calibrate_dpi_only, force=True)
        await ctx.push_status_now()
        targets = [
            DpiCalibrateTargetResult(
                id=str(t.get("id") or ""),
                label=str(t.get("label") or ""),
                host=str(t.get("host") or ""),
                ok=bool(t.get("ok")),
                latency_ms=float(t["latency_ms"]) if isinstance(t.get("latency_ms"), (int, float)) else None,
                status_code=int(t["status_code"]) if isinstance(t.get("status_code"), int) else None,
                error=str(t.get("error") or ""),
            )
            for t in (raw.get("targets") or [])
            if isinstance(t, dict)
        ]
        msg = str(raw.get("message") or "")
        if msg:
            await ctx.broadcast_toast("info" if raw.get("ok") else "warn", msg)
        return DpiCalibrateResponse(
            ok=bool(raw.get("ok")),
            network_key=str(raw.get("network_key") or ""),
            strategy_id=str(raw.get("strategy_id") or ""),
            strategy_name=str(raw.get("strategy_name") or ""),
            passed=int(raw.get("passed") or 0),
            total=int(raw.get("total") or 0),
            elapsed_ms=float(raw.get("elapsed_ms") or 0.0),
            cached=bool(raw.get("cached")),
            targets=targets,
            message=msg,
        )

    @router.post("/dpi/health-check", response_model=DpiHealthCheckResponse)
    async def dpi_health_check(request: Request) -> DpiHealthCheckResponse:
        ctx = request.app.state.ctx
        raw = await asyncio.to_thread(ctx.engine.run_dpi_health_check)

        def _item(key: str) -> DpiHealthItem:
            entry = raw.get(key) if isinstance(raw, dict) else None
            if not isinstance(entry, dict):
                return DpiHealthItem(status="fail", detail="Нет данных")
            st_val = str(entry.get("status") or "fail")
            if st_val not in ("ok", "warn", "fail"):
                st_val = "fail"
            lat = entry.get("latency_ms")
            return DpiHealthItem(
                status=st_val,  # type: ignore[arg-type]
                latency_ms=float(lat) if isinstance(lat, (int, float)) else None,
                detail=str(entry.get("detail") or ""),
            )

        return DpiHealthCheckResponse(
            ok=bool(raw.get("ok")) if isinstance(raw, dict) else False,
            elapsed_ms=float(raw.get("elapsed_ms") or 0.0) if isinstance(raw, dict) else 0.0,
            youtube=_item("youtube"),
            discord=_item("discord"),
            telegram=_item("telegram"),
            smartdns=_item("smartdns"),
        )

    async def _handle_fix_domain(body: DomainFixRequest, request: Request) -> DomainFixResponse:
        ctx = request.app.state.ctx
        domain = _clean_domain_input(body.domain)
        if not domain:
            raise HTTPException(status_code=400, detail="Домен не может быть пустым")
        layer_ru_map = LAYER_RU_MAP
        if body.mode in ("dpi", "dns", "vpn", "direct"):
            try:
                strat_override = "smartdns" if body.mode == "dns" else None
                raw = await asyncio.to_thread(
                    ctx.engine.pin_domain_strategy,
                    domain,
                    "tls",
                    body.mode,
                    strat_override,
                    True,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            await ctx.push_status_now()
            strategy_id = (
                str(raw.get("strategy_id")) if isinstance(raw, dict) and raw.get("strategy_id") else None
            )
            detail = f"Закреплён режим: {layer_ru_map.get(body.mode, body.mode)}"
            await ctx.broadcast_toast("info", f"{domain}: {detail}")
            return DomainFixResponse(
                ok=True,
                domain=domain,
                layer=body.mode,
                strategy_id=strategy_id,
                latency_ms=None,
                detail=detail,
                needs_vpn=False,
                verdict_reason="",
                requires_admin=bool(raw.get("requires_admin")) if isinstance(raw, dict) else False,
                raw=raw if isinstance(raw, dict) else {},
            )

        try:
            raw = await asyncio.to_thread(ctx.engine.find_best_bypass_for_domain, domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.push_status_now()
        winner = raw.get("winner") if isinstance(raw, dict) else None
        ok = bool(raw.get("ok"))
        layer = str(winner.get("layer")) if isinstance(winner, dict) and winner.get("layer") else None
        strategy_id = str(winner.get("strategy_id")) if isinstance(winner, dict) and winner.get("strategy_id") else None
        latency_ms = (
            float(winner["latency_ms"])
            if isinstance(winner, dict) and isinstance(winner.get("latency_ms"), (int, float))
            else None
        )
        needs_vpn = bool(raw.get("needs_vpn")) if isinstance(raw, dict) else False
        verdict_reason = str(raw.get("verdict_reason") or "") if isinstance(raw, dict) else ""
        if ok and layer:
            layer_ru = layer_ru_map.get(layer, layer)
            detail = f"Применён слой: {layer_ru}" + (f" ({strategy_id})" if strategy_id else "")
        elif needs_vpn and verdict_reason:
            detail = verdict_reason
        else:
            detail = str(raw.get("failure_reason") or "Не удалось подобрать рабочий обход")
        return DomainFixResponse(
            ok=ok,
            domain=str(raw.get("domain") or domain),
            layer=layer,
            strategy_id=strategy_id,
            latency_ms=latency_ms,
            detail=detail,
            needs_vpn=needs_vpn,
            verdict_reason=verdict_reason,
            requires_admin=bool(raw.get("requires_admin")),
            raw={k: v for k, v in raw.items() if k != "rows"} if isinstance(raw, dict) else {},
        )

    @router.post("/domains/fix", response_model=DomainFixResponse)
    async def fix_domain(body: DomainFixRequest, request: Request) -> DomainFixResponse:
        return await _handle_fix_domain(body, request)

    @router.get("/domains/user-rules", response_model=list[UserDomainRuleItem])
    async def list_user_domain_rules(request: Request) -> list[UserDomainRuleItem]:
        ctx = request.app.state.ctx

        def _read() -> list[UserDomainRuleItem]:
            st = Storage(ctx.engine.db_path)
            try:
                pe = PolicyEngine(st)
                policies = pe.list_policies(scope="domain", source="user", enabled_only=True)
                return [
                    UserDomainRuleItem(
                        domain=p.target,
                        action=p.action,
                        updated_at=p.updated_at,
                        meta=dict(p.meta or {}),
                    )
                    for p in policies
                ]
            finally:
                st.close()

        return await asyncio.to_thread(_read)

    @router.delete("/domains/user-rules/{domain:path}", response_model=ActionResult)
    async def delete_user_domain_rule(domain: str, request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        clean = _clean_domain_input(domain)
        if not clean:
            raise HTTPException(status_code=400, detail="Домен не может быть пустым")

        def _delete() -> bool:
            st = Storage(ctx.engine.db_path)
            try:
                pe = PolicyEngine(st)
                deleted = pe.delete_policy("domain", clean, source="user")
            finally:
                st.close()
            if deleted:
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
            return deleted

        deleted = await asyncio.to_thread(_delete)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Правило для домена не найдено: {clean}")
        await ctx.push_status_now()
        msg = f"Правило для {clean} удалено"
        await ctx.broadcast_toast("info", msg)
        return ActionResult(ok=True, message=msg, data={"deleted": True, "domain": clean})

    @router.get("/updates/check")
    async def check_updates(request: Request, force: bool = Query(default=False)) -> dict[str, Any]:
        ctx = request.app.state.ctx
        return await asyncio.to_thread(ctx.engine.check_updates, force=force)

    @router.post("/updates/apply", response_model=ActionResult)
    async def apply_update(
        request: Request,
        body: UpdateApplyRequest | None = None,
    ) -> ActionResult:
        ctx = request.app.state.ctx
        req = body or UpdateApplyRequest()
        try:
            res = await asyncio.to_thread(
                ctx.engine.apply_update,
                download_url=req.download_url,
                expected_sha256=req.expected_sha256,
                target_version=req.target_version,
            )
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        ok = bool(res.get("ok", True)) if isinstance(res, dict) else bool(res)
        msg = (
            str(res.get("message") or "Обновление установлено. Перезапустите приложение.")
            if ok and isinstance(res, dict)
            else str((res or {}).get("error") or "Не удалось установить обновление")
            if isinstance(res, dict)
            else "Не удалось установить обновление"
        )
        await ctx.broadcast_toast("info" if ok else "error", msg)
        return ActionResult(ok=ok, message=msg, data=res if isinstance(res, dict) else {})

    @router.get("/telegram/proxy", response_model=TelegramProxyInfo)
    async def get_telegram_proxy(request: Request) -> TelegramProxyInfo:
        ctx = request.app.state.ctx

        def _read() -> TelegramProxyInfo:
            raw = ctx.engine.get_telegram_proxy_info()
            tg_url = str(raw.get("tg_link") or raw.get("url") or "")
            tg_port = int(raw.get("port") or 10808)
            dd_sec = str(raw.get("dd_secret") or "")
            if not tg_url and dd_sec:
                tg_url = f"tg://proxy?server=127.0.0.1&port={tg_port}&secret={dd_sec}"
            https_url = str(raw.get("https_link") or "")
            if not https_url and dd_sec:
                https_url = f"https://t.me/proxy?server=127.0.0.1&port={tg_port}&secret={dd_sec}"
            return TelegramProxyInfo(
                enabled=bool(raw.get("enabled", str(raw.get("mode") or "mtproto").lower() == "mtproto")),
                running=bool(raw.get("running", False)),
                port=tg_port,
                tg_link=tg_url,
                https_link=https_url,
            )

        return await asyncio.to_thread(_read)

    @router.post("/telegram/open-proxy", response_model=ActionResult)
    async def open_telegram_proxy(request: Request) -> ActionResult:
        import os
        import sys

        ctx = request.app.state.ctx
        raw = await asyncio.to_thread(ctx.engine.get_telegram_proxy_info)
        tg_url = str(raw.get("tg_link") or raw.get("url") or "").strip()
        if not tg_url.startswith("tg://proxy?"):
            raise HTTPException(status_code=400, detail="Ссылка tg://proxy не сформирована")
        if sys.platform == "win32":
            try:
                os.startfile(tg_url)  # type: ignore[attr-defined]
            except OSError as exc:
                raise HTTPException(status_code=500, detail=f"Не удалось открыть Telegram: {exc}") from exc
        return ActionResult(ok=True, message="Открываем Telegram...", data={"tg_link": tg_url})

    @router.post("/dns/flush", response_model=ActionResult)
    async def flush_dns(request: Request) -> ActionResult:
        ctx = request.app.state.ctx
        res = await asyncio.to_thread(ctx.engine.flush_windows_dns_cache)
        ok = bool(res.get("ok", True)) if isinstance(res, dict) else bool(res)
        msg = "DNS-кэш Windows очищен" if ok else "Не удалось очистить DNS-кэш"
        await ctx.broadcast_toast("info" if ok else "warn", msg)
        return ActionResult(ok=ok, message=msg, data=res if isinstance(res, dict) else {})

    return router
