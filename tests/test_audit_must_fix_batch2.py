"""Targeted regression tests for pre-release audit must-fix items #5, #7, #8, #9, #13."""

from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from netdoctor.api.routes_core import create_core_router
from netdoctor.api.routes_settings import create_settings_router
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.orchestrators import (
    OffloadTarget,
    VpnLayerOrchestrator,
    VpnToDpiOffloadManager,
)
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=str(tmp_path / "test.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
    )


def test_reload_if_changed_skips_when_stopped_or_epoch_changed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = _make_engine(tmp_path)
    try:
        winws_calls = 0
        sb_calls = 0
        monkeypatch.setattr(
            eng,
            "reload_winws2",
            lambda **_kw: (_ for _ in ()).throw(AssertionError("winws2 must not resurrect")),
        )
        monkeypatch.setattr(
            eng,
            "reload_singbox",
            lambda **_kw: (_ for _ in ()).throw(AssertionError("sing-box must not resurrect")),
        )
        monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": False}, "sing-box": {"running": False}})

        # 1. Early skip when _stopping=True
        eng._stopping = True
        assert eng.reload_winws2_if_changed()["skipped"] == "stopped"
        assert eng.reload_singbox_if_changed()["skipped"] == "stopped"

        # 2. Epoch bump mid-apply (inside trigger_apply_configs) skips reload
        eng._stopping = False
        eng._desired_running = True

        def _apply_and_stop(*_a: Any, **_kw: Any) -> dict[str, Any]:
            eng._stop_epoch += 1
            eng._desired_running = False
            sb_file = tmp_path / "configs" / "sing-box.json"
            sb_file.parent.mkdir(parents=True, exist_ok=True)
            sb_file.write_text("{}", encoding="utf-8")
            return {"singbox_config": str(sb_file), "winws2_tcp_args": [], "winws2_udp_args": []}

        monkeypatch.setattr(eng, "trigger_apply_configs", _apply_and_stop)
        assert eng.reload_winws2_if_changed()["skipped"] == "stopped"
        assert eng.reload_singbox_if_changed()["skipped"] == "stopped"
        assert winws_calls == 0 and sb_calls == 0
    finally:
        eng._shutting_down = True
        eng.close_storage()


@pytest.mark.asyncio
async def test_routes_core_serializes_stack_lifecycle_endpoints() -> None:
    import httpx

    active = 0
    max_active = 0
    guard = threading.Lock()

    def _slow_op(*_a: Any, **_kw: Any) -> dict[str, Any]:
        nonlocal active, max_active
        with guard:
            active += 1
            max_active = max(max_active, active)
        try:
            time.sleep(0.08)
            return {"ok": True}
        finally:
            with guard:
                active -= 1

    fake_engine = SimpleNamespace(
        start_autopilot=_slow_op,
        stop_services=lambda: (_slow_op(), ["sing-box"])[1],
        set_stack_mode=_slow_op,
    )

    async def _noop(*_a: Any, **_kw: Any) -> None:
        return None

    fake_ctx = SimpleNamespace(
        engine=fake_engine,
        reset_session_traffic=lambda: None,
        clear_restart_required=lambda: None,
        push_status_now=_noop,
        broadcast_toast=_noop,
    )
    app = FastAPI()
    app.state.ctx = fake_ctx
    app.include_router(create_core_router())

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        results = await asyncio.gather(
            client.post("/api/v1/stack/start"),
            client.post("/api/v1/stack/stop"),
            client.post("/api/v1/stack/restart"),
            client.post("/api/v1/stack/mode", json={"mode": "dpi_only"}),
        )
    assert all(r.status_code == 200 for r in results)
    assert max_active == 1


@pytest.mark.asyncio
async def test_execute_atomic_offload_rolls_back_on_cancel_and_error(tmp_path: Path) -> None:
    st = Storage(tmp_path / "offload.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=123, kind=NetworkKind.HOME, isp="ISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0)
        target = OffloadTarget(
            key="demo",
            domains=("demo.example",),
            policy="single",
            strategy_family="general",
        )
        restored_snapshots: list[dict[str, Any]] = []

        class _FakeBackend:
            configs_dir = tmp_path / "configs"

            def stage_dpi_routes_temporary(self, domains, sid, **_kw):
                return {"ok": True, "prev_routes": {"keep.example": 2}, "domains": list(domains), "slot": 3}

            def restore_dpi_routes_snapshot(self, snap):
                restored_snapshots.append(snap)
                return True

        async def _raising_probe(*_a: Any, **_kw: Any) -> dict[str, Any]:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            await mgr.execute_atomic_offload(
                target,
                DEFAULT_STRATEGIES[0].id,
                _FakeBackend(),
                st,
                nk,
                probe_fn=_raising_probe,
            )
        assert len(restored_snapshots) == 1

        restored_snapshots.clear()

        async def _cancelling_probe(*_a: Any, **_kw: Any) -> dict[str, Any]:
            raise asyncio.CancelledError()

        with pytest.raises(asyncio.CancelledError):
            await mgr.execute_atomic_offload(
                target,
                DEFAULT_STRATEGIES[0].id,
                _FakeBackend(),
                st,
                nk,
                probe_fn=_cancelling_probe,
            )
        assert len(restored_snapshots) == 1
    finally:
        st.close()


@pytest.mark.asyncio
async def test_auto_heal_gather_survives_single_domain_exception_and_uses_save_false(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket as sock_mod
    import psutil
    import netdoctor.orchestrators as orch_mod

    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="ISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="bad.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=DEFAULT_STRATEGIES[0].id,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="good.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=DEFAULT_STRATEGIES[0].id,
                fallback_strategies=[DEFAULT_STRATEGIES[1].id],
            )
        )

        (eng.logs_dir / "sing-box.log").write_text(
            "INFO outbound connected to bad.example:203.0.113.20\n"
            "INFO outbound connected to good.example:203.0.113.21\n",
            encoding="utf-8",
        )
        fake_conns = [
            SimpleNamespace(
                fd=1, family=sock_mod.AF_INET, type=sock_mod.SOCK_STREAM,
                laddr=SimpleNamespace(ip="192.168.1.10", port=50001),
                raddr=SimpleNamespace(ip="203.0.113.20", port=443),
                status="SYN_SENT", pid=101,
            ),
            SimpleNamespace(
                fd=2, family=sock_mod.AF_INET, type=sock_mod.SOCK_STREAM,
                laddr=SimpleNamespace(ip="192.168.1.10", port=50002),
                raddr=SimpleNamespace(ip="203.0.113.21", port=443),
                status="SYN_SENT", pid=102,
            ),
        ]
        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": fake_conns)
        monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
        monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(
            orch_mod,
            "detect_network_fingerprint",
            lambda **_kw: asyncio.sleep(0, result=NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="ISP")),
        )
        monkeypatch.setattr(
            orch_mod,
            "check_tls_certificate_and_dns_stub",
            lambda *_a, **_kw: asyncio.sleep(0, result={"ok": True, "stage": "ok"}),
        )

        async def _probes(domain: str, timeout: float = 2.0) -> ProbesSummary:
            if "bad.example" in domain:
                raise RuntimeError("probe exploded")
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["203.0.113.21"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=10.0, target_ip="203.0.113.21"),
                tls=TlsProbeResult(real_sni="reset", neutral_sni="ok", ttfb_ms=25.0),
                stall=StallProbeResult(result="ok", bytes_read=4096, throughput_kbps=1500.0),
                quic=QuicProbeResult(result="ok"),
            )

        monkeypatch.setattr(orch_mod, "run_domain_probes", _probes)
        monkeypatch.setattr(eng.orchestrator.monitor, "_resolve_pid_name", lambda _pid: "app.exe")
        monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": True}})

        direct_calls: list[dict[str, Any]] = []
        orig_hr = eng.apply_dpi_route_hot_reload

        def _spy_hr(domain: str, strategy_id: str | None, **kw: Any) -> dict[str, Any]:
            if kw.get("layer") == "direct":
                direct_calls.append({"domain": domain, **kw})
            return orig_hr(domain, strategy_id, **kw)

        monkeypatch.setattr(eng, "apply_dpi_route_hot_reload", _spy_hr)
        monkeypatch.setattr(eng.orchestrator.monitor, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))

        eng.orchestrator.monitor.unanswered_watch.threshold_sec = 999.0
        fake_now = [1000.0]
        eng.orchestrator.monitor._clock_fn = lambda: fake_now[0]
        await eng.orchestrator.monitor.auto_heal_connections(eng, max_domains_per_tick=2)
        fake_now[0] += 20.0
        eng.orchestrator.monitor.cooldown_until.clear()
        res = await eng.orchestrator.monitor.auto_heal_connections(eng, max_domains_per_tick=2)
        assert len(res["healed"]) == 1
        assert res["healed"][0]["domain"] == "good.example"
        assert direct_calls, "expected trial direct hot-reload call"
        assert all(c.get("save") is False for c in direct_calls)
    finally:
        eng._shutting_down = True
        eng.close_storage()


def test_vpn_orchestrator_isolates_selector_state(tmp_path: Path) -> None:
    orch = VpnLayerOrchestrator()
    st = Storage(tmp_path / "vpn.db")
    try:
        nodes = [
            {"tag": "DE-1", "protocol": "vless", "server": "203.0.113.10", "server_port": 443, "region": "de", "enabled": True},
            {"tag": "US-1", "protocol": "vless", "server": "203.0.113.20", "server_port": 443, "region": "us", "enabled": True},
        ]
        res_sel = orch.rotate_vpn_node(st, nodes, target_tag="DE-1", selector_tag="vpn-select")
        res_ai = orch.rotate_vpn_node(st, nodes, target_tag="US-1", selector_tag="vpn-ai")
        assert res_sel["ok"] and res_ai["ok"]
        assert orch._active_node_tags["vpn-select"] == "DE-1"
        assert orch._active_node_tags["vpn-ai"] == "US-1"
        assert orch._active_node_tag == "DE-1"
        assert orch.should_switch_active_node(
            {"tag": "DE-1", "alive": True, "cb_state": "closed", "ewma_rtt_ms": 500.0},
            {"tag": "US-1", "alive": True, "cb_state": "closed", "ewma_rtt_ms": 50.0},
            selector_tag="vpn-select",
            now_ts=orch._last_switch_ts_by_selector["vpn-select"] + 10.0,
        ) is False
        assert orch.should_switch_active_node(
            {"tag": "DE-1", "alive": True, "cb_state": "closed", "ewma_rtt_ms": 500.0},
            {"tag": "US-1", "alive": True, "cb_state": "closed", "ewma_rtt_ms": 50.0},
            selector_tag="vpn-other",
            now_ts=orch._last_switch_ts_by_selector["vpn-select"] + 10.0,
        ) is True
    finally:
        st.close()


def test_set_stack_mode_and_force_apply_handle_failures_honestly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import netdoctor.core.engine as eng_mod

    eng = _make_engine(tmp_path)
    try:
        smhnr_calls: list[str] = []
        demo_calls: list[str] = []
        monkeypatch.setattr(eng_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(eng_mod, "enable_windows_smhnr_guard", lambda *_a: smhnr_calls.append("enable"))
        monkeypatch.setattr(eng_mod, "restore_windows_smhnr_guard", lambda *_a: smhnr_calls.append("restore"))
        monkeypatch.setattr(eng, "_start_demotion_loop", lambda: demo_calls.append("start"))
        monkeypatch.setattr(eng, "_stop_demotion_loop", lambda: demo_calls.append("stop"))
        monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: None)
        monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}, "sing-box": {"running": True}})
        monkeypatch.setattr(eng, "trigger_apply_configs", lambda **_kw: {"singbox_config": str(tmp_path / "configs" / "sing-box.json")})
        monkeypatch.setattr(eng, "reload_winws2", lambda **_kw: {"ok": False, "error": "winws2 boom"})
        monkeypatch.setattr(eng, "reload_singbox", lambda **_kw: {"ok": True})

        res_dpi = eng.set_stack_mode("dpi_only")
        assert res_dpi["ok"] is False
        assert "winws2 boom" in res_dpi["error"]
        assert "restore" in smhnr_calls and "stop" in demo_calls

        monkeypatch.setattr(eng, "reload_winws2", lambda **_kw: {"ok": True})
        res_hyb = eng.set_stack_mode("hybrid")
        assert res_hyb["ok"] is True
        assert "enable" in smhnr_calls and "start" in demo_calls

        # force_apply_pending_changes must NOT clear pending flags when not admin or reload fails.
        eng._pending_winws2_reload = True
        eng._pending_singbox_reload = True
        monkeypatch.setattr(eng_mod, "_is_admin", lambda: False)
        res_no_adm = eng.force_apply_pending_changes()
        assert res_no_adm["ok"] is False
        assert res_no_adm.get("requires_admin") is True
        assert eng._pending_winws2_reload is True
        assert eng._pending_singbox_reload is True

        monkeypatch.setattr(eng_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(eng, "reload_winws2_if_changed", lambda **_kw: {"ok": False, "error": "fail"})
        monkeypatch.setattr(eng, "reload_singbox_if_changed", lambda **_kw: {"ok": True, "reloaded": True})
        res_partial = eng.force_apply_pending_changes()
        assert res_partial["ok"] is False
        assert eng._pending_winws2_reload is True
        assert eng._pending_singbox_reload is False
    finally:
        eng._shutting_down = True
        eng.close_storage()


def test_app_policy_mapping_and_smartdns_dpi_only_no_vpn_decision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.upsert_app(r"C:\Apps\Game.exe", route_mode="auto")

        synced_modes: list[tuple[str, str]] = []
        rulesets_synced = {"n": 0}
        monkeypatch.setattr(
            eng.app_graph,
            "set_route_mode",
            lambda _st, exe, mode, include_group=True: synced_modes.append((exe, mode)) or [exe],
        )
        monkeypatch.setattr(
            eng,
            "sync_rulesets_live",
            lambda **_kw: (rulesets_synced.__setitem__("n", rulesets_synced["n"] + 1), {"ok": True})[1],
        )

        async def _noop(*_a: Any, **_kw: Any) -> None:
            return None

        app = FastAPI()
        app.state.ctx = SimpleNamespace(engine=eng, push_status_now=_noop)
        app.include_router(create_settings_router())
        client = TestClient(app)

        r1 = client.put("/api/v1/policies", json={"scope": "app", "target": "game.exe", "action": "dpi"})
        assert r1.status_code == 200
        r2 = client.put("/api/v1/policies", json={"scope": "app", "target": "game.exe", "action": "tcp_vpn"})
        assert r2.status_code == 200
        assert (r"c:\apps\game.exe", "direct_dpi") in synced_modes
        assert (r"c:\apps\game.exe", "tcp_vpn_udp_direct") in synced_modes
        assert rulesets_synced["n"] >= 2

        # SmartDNS failover in dpi_only mode must never write layer='vpn' / strategy_id='vpn-select'.
        st.set_setting("stack_mode", "dpi_only")
        st.save_subscription(
            "sub1",
            "https://example.com/sub",
            [
                VpnNode(
                    tag="DE-1",
                    protocol="vless",
                    server="203.0.113.10",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "DE-1", "server": "203.0.113.10", "server_port": 443, "uuid": "u"},
                ).model_dump()
            ],
        )
        nk = eng._resolve_network_info(st)[0]
        monkeypatch.setattr(
            eng.orchestrator.dns,
            "validate_and_select_smartdns",
            lambda **_kw: asyncio.sleep(
                0,
                result={
                    "ok": False,
                    "active_id": None,
                    "failed_domains": ["chatgpt.com"],
                    "passed_domains": [],
                },
            ),
        )
        eng.check_and_failover_smartdns_sync(force=True)
        decs = st.get_decisions(nk, active_only=False)
        assert not any(d.domain == "chatgpt.com" and d.layer == "vpn" for d in decs)
    finally:
        eng._shutting_down = True
        eng.close_storage()
