"""Regression tests for protecting live active connections from unnecessary resets, strategy cycling, or reloads."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import socket as sock_mod
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import psutil
import pytest

import netdoctor.core.engine as backend_mod
import netdoctor.orchestrators as orch_mod
from netdoctor.config_gen import (
    DEFAULT_GAME_PROCESSES,
    generate_singbox_config,
    generate_winws2_tcp_config,
    generate_winws2_udp_config,
    generate_xray_bridge_config,
    needs_xray_bridge,
)
from netdoctor.presets import compile_zapret_preset
from netdoctor.core.engine import NetdoctorEngine as GuiBackend
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.orchestrators import RealtimeConnectionMonitor, VpnLayerOrchestrator
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage
from netdoctor.supervisor import fetch_xray_binary, validate_singbox_config, validate_xray_config


def _seed_storage(db_path: Path, decisions: list[Decision] | None = None) -> tuple[Storage, str]:
    st = Storage(db_path)
    net_key = st.upsert_network(
        NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:ff")
    )
    for d in decisions or []:
        st.save_decision(d)
    return st, net_key


def _rfc3339_ago(seconds: float, *, seven_digits: bool = False) -> str:
    dt = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).astimezone()
    iso = dt.isoformat()
    if seven_digits and "." in iso:
        head, tail = iso.split(".", 1)
        frac = tail[:6]
        rest = tail[6:]
        return f"{head}.{frac}4{rest}"
    return iso


def test_healthy_connections_not_flagged_or_cycled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "live_guard.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    # Simulate stale circular rotation lines in winws2.log for domains that are actually healthy now
    (logs_dir / "winws2.log").write_text(
        "LUA: automate: host record key 'autostate.circular_8_1.edge.microsoft.com'\n"
        "LUA: circular: rotate strategy to 2\n"
        "LUA: automate: host record key 'autostate.circular_8_1.mc.hypixel.net'\n"
        "LUA: circular: rotate strategy to 2\n",
        encoding="utf-8",
    )

    st, net_key = _seed_storage(db_path)
    try:
        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])

        class _FakeClash:
            def get_connections_sync(self) -> dict[str, Any]:
                return {
                    "connections": [
                        # Active Minecraft game connection (stateful TCP:25565) with bidirectional traffic
                        {
                            "id": "c-mc",
                            "start": _rfc3339_ago(95.0, seven_digits=True),
                            "upload": 20480,
                            "download": 98304,
                            "chains": ["direct"],
                            "metadata": {
                                "network": "tcp",
                                "destinationIP": "172.65.236.31",
                                "destinationPort": 25565,
                                "host": "mc.hypixel.net",
                                "processPath": r"E:\mc\javaw.exe",
                            },
                        },
                        # Healthy HTTPS flow even with no explicit decision and older circular log rotation
                        {
                            "id": "c-edge",
                            "start": _rfc3339_ago(40.0),
                            "upload": 600,
                            "download": 2400,
                            "chains": ["direct"],
                            "metadata": {
                                "network": "tcp",
                                "destinationIP": "150.171.28.11",
                                "destinationPort": 443,
                                "host": "edge.microsoft.com",
                                "processPath": r"C:\Program Files\Microsoft\Edge\msedge.exe",
                            },
                        },
                        # Brand-new 0.5s TLS flow with upload>0, download=0 -> not yet stalled
                        {
                            "id": "c-fresh",
                            "start": _rfc3339_ago(0.5),
                            "upload": 120,
                            "download": 0,
                            "chains": ["direct"],
                            "metadata": {
                                "network": "tcp",
                                "destinationIP": "198.51.100.40",
                                "destinationPort": 443,
                                "host": "fresh.example",
                                "processPath": r"C:\Apps\browser.exe",
                            },
                        },
                        # Non-443 UDP (STUN 3478) -> never marked STALLED just because download == 0
                        {
                            "id": "c-stun",
                            "start": _rfc3339_ago(30.0),
                            "upload": 420,
                            "download": 0,
                            "chains": ["direct"],
                            "metadata": {
                                "network": "udp",
                                "destinationIP": "20.202.0.81",
                                "destinationPort": 3478,
                                "host": "",
                                "processPath": r"C:\Windows\CrossDeviceService.exe",
                            },
                        },
                        # Genuine stalled HTTPS connection (>3s old, upload>0, download=0)
                        {
                            "id": "c-stalled",
                            "start": _rfc3339_ago(6.0),
                            "upload": 512,
                            "download": 0,
                            "chains": ["direct"],
                            "metadata": {
                                "network": "tcp",
                                "destinationIP": "198.51.100.99",
                                "destinationPort": 443,
                                "host": "stalled-tcp.example",
                                "processPath": r"C:\Apps\browser.exe",
                            },
                        },
                    ]
                }

        mon = RealtimeConnectionMonitor()
        rows = mon.scan_active_connections(
            st,
            logs_dir,
            net_key=net_key,
            targets_file=tmp_path / "no_targets.yaml",
            clash_client=_FakeClash(),  # type: ignore[arg-type]
        )
        by_dom = {r["domain"]: r for r in rows}

        assert by_dom["mc.hypixel.net"]["health"] == "direct"
        assert by_dom["mc.hypixel.net"]["active_healthy"] is True
        assert by_dom["edge.microsoft.com"]["health"] == "direct"
        assert by_dom["edge.microsoft.com"]["active_healthy"] is True
        assert by_dom["fresh.example"]["socket_status"] == "ESTABLISHED"
        assert by_dom["fresh.example"]["health"] == "direct"
        stun_row = next(r for r in rows if r["remote_port"] == 3478)
        assert stun_row["socket_status"] == "ESTABLISHED"
        assert stun_row["health"] == "direct"
        assert by_dom["stalled-tcp.example"]["socket_status"] == "STALLED"
        assert by_dom["stalled-tcp.example"]["health"] == "needs_fix"

        cands = mon._collect_fix_candidates(rows, logs_dir, max_domains=5)
        cand_doms = [c[0] for c in cands]
        assert cand_doms == ["stalled-tcp.example"]
    finally:
        st.close()


def test_defer_reloads_while_active_connections_live_and_flush_on_idle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "defer.db"
    configs_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    logs_dir = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    st, _nk = _seed_storage(db_path)
    st.set_setting("stack_desired_running", "1")
    st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=configs_dir,
        lists_dir=lists_dir,
        logs_dir=logs_dir,
        bin_dir=bin_dir,
    )
    backend._desired_running = True
    backend._last_singbox_hash = "old-sb-hash"
    backend._last_winws2_hash = "old-winws-hash"
    backend._last_singbox_reload_ts = 0.0
    backend._last_winws2_reload_ts = 0.0

    monkeypatch.setattr(backend_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {
            "winws2": {"running": True, "pid": 111},
            "sing-box": {"running": True, "pid": 222},
            "tg-ws-proxy": {"running": True, "pid": 333},
        },
    )
    monkeypatch.setattr(backend, "_detect_local_gateway_ip", lambda: "")
    monkeypatch.setattr(backend, "_running_game_processes", lambda: [])

    sb_reloads = 0
    winws_reloads = 0

    def fake_reload_singbox(iface: int | None = None, *, pre_applied: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal sb_reloads
        sb_reloads += 1
        applied = pre_applied or backend.trigger_apply_configs(iface=iface)
        sb_path = Path(applied["singbox_config"])
        import hashlib

        backend._last_singbox_hash = hashlib.sha256(sb_path.read_bytes()).hexdigest()
        backend._last_singbox_reload_ts = 1e12
        backend._pending_singbox_reload = False
        return {"ok": True, "reloaded": True}

    def fake_reload_winws2(iface: int | None = None, *, applied: dict[str, Any] | None = None) -> dict[str, Any]:
        nonlocal winws_reloads
        winws_reloads += 1
        app = applied or backend.trigger_apply_configs(iface=iface)
        backend._last_winws2_hash = backend._winws2_args_hash(app["winws2_args"])
        backend._last_winws2_reload_ts = 1e12
        backend._pending_winws2_reload = False
        return {"ok": True, "reloaded": True}

    monkeypatch.setattr(backend, "reload_singbox", fake_reload_singbox)
    monkeypatch.setattr(backend, "reload_winws2", fake_reload_winws2)

    live_conns: list[dict[str, Any]] = [
        {
            "id": "mc-live",
            "start": _rfc3339_ago(120.0),
            "upload": 5000,
            "download": 25000,
            "chains": ["direct"],
            "metadata": {
                "network": "tcp",
                "destinationIP": "172.65.236.31",
                "destinationPort": 25565,
                "processPath": r"E:\mc\javaw.exe",
            },
        }
    ]
    monkeypatch.setattr(backend.clash_api, "get_connections_sync", lambda: {"connections": live_conns})

    # Active Hypixel session defers background reloads
    res_sb = backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=True)
    res_w = backend.reload_winws2_if_changed(min_interval_sec=0.0, defer_if_active=True)
    assert res_sb["deferred"] is True and res_sb["reloaded"] is False
    assert res_w["deferred"] is True and res_w["reloaded"] is False
    assert backend._pending_singbox_reload is True
    assert backend._pending_winws2_reload is True
    assert sb_reloads == 0
    assert winws_reloads == 0

    # Manual explicit reload (defer_if_active=False) still applies immediately
    res_manual = backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=False)
    assert res_manual["reloaded"] is True
    assert sb_reloads == 1

    # Actively flowing web transfer (fresh 443 socket) also defers, while old idle keep-alive flushes via watchdog
    backend._last_singbox_hash = "old-sb-hash"
    backend._last_singbox_reload_ts = 0.0
    backend._last_winws2_hash = "old-winws-hash"
    backend._last_winws2_reload_ts = 0.0
    backend._clash_conn_traffic.clear()
    live_conns[:] = [
        {
            "id": "web-active",
            "start": _rfc3339_ago(2.0),
            "upload": 800,
            "download": 16000,
            "chains": ["direct"],
            "metadata": {
                "network": "tcp",
                "destinationIP": "150.171.28.11",
                "destinationPort": 443,
                "processPath": r"C:\Apps\chrome.exe",
            },
        }
    ]
    assert backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=True)["deferred"] is True
    assert backend.reload_winws2_if_changed(min_interval_sec=0.0, defer_if_active=True)["deferred"] is True
    assert sb_reloads == 1 and winws_reloads == 0

    # Simulate past session grace expiry with only an old idle keep-alive remaining
    backend._clash_conn_traffic.clear()
    backend._last_stateful_session_ts = 0.0
    live_conns[:] = [
        {
            "id": "web-idle",
            "start": _rfc3339_ago(30.0),
            "upload": 800,
            "download": 16000,
            "chains": ["direct"],
            "metadata": {
                "network": "tcp",
                "destinationIP": "150.171.28.11",
                "destinationPort": 443,
                "processPath": r"C:\Apps\chrome.exe",
            },
        }
    ]
    wd = backend.ensure_services_healthy()
    assert "sing-box" in wd["restarted"]
    assert "winws2" in wd["restarted"]
    assert sb_reloads == 2
    assert winws_reloads == 1
    assert backend._pending_singbox_reload is False
    assert backend._pending_winws2_reload is False


def test_vpn_reconciler_preserves_active_session_on_glitch_and_defers_failback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    st, _nk = _seed_storage(tmp_path / "vpn_guard.db")
    try:
        st.set_vpn_selection_policy(
            mode="priority",
            priority_node="Priority1",
            priorities={"Priority1": 1, "Fallback2": 10},
        )
        nodes = [
            {
                "tag": "Priority1",
                "display_name": "Priority 1",
                "protocol": "vless",
                "server": "198.51.100.1",
                "server_port": 443,
                "priority": 1,
                "enabled": True,
                "region": "eu",
            },
            {
                "tag": "Fallback2",
                "display_name": "Fallback 2",
                "protocol": "vless",
                "server": "198.51.100.2",
                "server_port": 443,
                "priority": 10,
                "enabled": True,
                "region": "eu",
            },
        ]

        class _FakeClash:
            def __init__(self) -> None:
                self.sel_now = "Fallback2"
                self.select_calls: list[tuple[str, str]] = []
                self.closed_nodes: list[str] = []
                self.conns: list[dict[str, Any]] = [
                    {
                        "id": "v-1",
                        "upload": 4096,
                        "download": 16384,
                        "chains": ["Fallback2", "vpn-select"],
                    }
                ]
                self.delay_plan: dict[str, list[dict[str, Any]]] = {}

            async def get_proxies(self) -> dict[str, Any]:
                return {
                    "vpn-select": {"type": "Selector", "now": self.sel_now, "all": ["vpn-auto", "Priority1", "Fallback2"]},
                    "vpn-auto": {"type": "URLTest", "now": "Priority1", "all": ["Priority1", "Fallback2"]},
                    "Priority1": {"type": "VLESS", "history": []},
                    "Fallback2": {"type": "VLESS", "history": []},
                }

            async def get_connections(self) -> dict[str, Any]:
                return {"connections": self.conns}

            async def measure_node_delay(self, tag: str, **_kw: Any) -> dict[str, Any]:
                q = self.delay_plan.get(tag)
                if q:
                    return q.pop(0) if len(q) > 1 else q[0]
                return {"ok": True, "delay_ms": 50.0, "error": None}

            async def select_outbound(self, sel: str, target: str) -> bool:
                self.sel_now = target
                self.select_calls.append((sel, target))
                return True

            async def close_connections_by_node(self, tag: str) -> int:
                self.closed_nodes.append(tag)
                return 1

        from netdoctor.models import TcpProbeResult

        async def _no_sleep(_sec: float) -> None:
            return None

        async def _fast_tcp_timeout(ip: str, port: int = 443, timeout: float = 1.0) -> TcpProbeResult:
            return TcpProbeResult(result="timeout", target_ip=ip)

        monkeypatch.setattr(orch_mod.asyncio, "sleep", _no_sleep)
        monkeypatch.setattr(orch_mod, "probe_tcp", _fast_tcp_timeout)
        orch = VpnLayerOrchestrator()
        clash = _FakeClash()

        # 1. Single transient timeout on active Fallback2 with live traffic -> retry succeeds -> stay put!
        clash.delay_plan = {
            "Fallback2": [{"ok": False, "delay_ms": None, "error": "timeout"}, {"ok": True, "delay_ms": 80.0, "error": None}],
            "Priority1": [{"ok": True, "delay_ms": 40.0, "error": None}],
        }
        res_glitch = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res_glitch["ok"] is True
        assert res_glitch["action"] == "keep_active_session"
        assert res_glitch["selected"] == "Fallback2"
        assert clash.select_calls == []
        assert clash.closed_nodes == []

        # 2. Defers failback_priority while live traffic flows; force=True switches immediately
        clash.delay_plan = {
            "Fallback2": [{"ok": True, "delay_ms": 75.0, "error": None}],
            "Priority1": [{"ok": True, "delay_ms": 35.0, "error": None}],
        }
        res_defer = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res_defer["action"] == "keep_active_session"
        assert clash.select_calls == []

        res_force = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=True))  # type: ignore[arg-type]
        assert res_force["action"] == "failback_priority"
        assert res_force["selected"] == "Priority1"

        # 3. Auto mode (sticky_ip=False) with sel_now != vpn-auto defers return_to_auto while traffic runs on Fallback2
        st.set_vpn_selection_policy(mode="auto", priority_node="", priorities={"Priority1": 100, "Fallback2": 100}, sticky_ip=False)
        clash.sel_now = "Fallback2"
        clash.select_calls.clear()
        res_auto_keep = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res_auto_keep["action"] == "keep_active_session"
        assert res_auto_keep["selected"] == "Fallback2"
        assert clash.select_calls == []

        # 4. Double failure on active Fallback2 -> genuinely fail over & close dead connections
        clash.delay_plan = {
            "Fallback2": [
                {"ok": False, "delay_ms": None, "error": "timeout"},
                {"ok": False, "delay_ms": None, "error": "timeout"},
                {"ok": False, "delay_ms": None, "error": "timeout"},
            ],
            "Priority1": [{"ok": True, "delay_ms": 35.0, "error": None}],
        }
        res_fail = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res_fail["action"] in ("failover", "return_to_auto")
        assert res_fail["selected"] == "Priority1"
        assert clash.closed_nodes == ["Fallback2"]
    finally:
        st.close()


def test_winws2_tcp_filter_excludes_game_ports_and_active_direct_domains(tmp_path: Path) -> None:
    lists_dir = tmp_path / "lists"
    decisions = [
        Decision(
            network_key="AS12389:home:test",
            domain="api.hypixel.net",
            protocol=Protocol.TLS,
            layer="direct",
            status="active",
        ),
        Decision(
            network_key="AS12389:home:test",
            domain="stale.example",
            protocol=Protocol.TLS,
            layer="direct",
            status="degraded",
        ),
    ]
    strat_map: dict[str, Strategy] = {s.id: s for s in DEFAULT_STRATEGIES}
    (lists_dir / "zapret2").mkdir(parents=True, exist_ok=True)
    (lists_dir / "zapret2" / "ipset-amazon.txt").write_text("54.0.0.0/8\n", encoding="utf-8")
    cfg_dir = tmp_path / "configs"
    tcp_args, _, routes = generate_winws2_tcp_config(
        decisions,
        strat_map,
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
    )
    udp_args = generate_winws2_udp_config(
        decisions,
        strat_map,
        lists_dir=lists_dir,
    )

    tcp_filter = (cfg_dir / "windivert_main_tcp.txt").read_text(encoding="utf-8")
    udp_out = next(a for a in udp_args if a.startswith("--wf-udp-out="))
    assert "1024-65535" not in tcp_filter
    assert "1024-65535" not in udp_out
    assert "--filter-udp=1024-65535" not in udp_args
    assert any("--wf-raw-part=" in a for a in tcp_args)

    assert routes.get("api.hypixel.net") == 0
    assert "stale.example" not in routes


def test_xray_bridge_config_and_singbox_mtu_and_scoped_sniff(tmp_path: Path) -> None:
    reality_node = VpnNode(
        tag="NL-Reality",
        protocol="vless",
        server="203.0.113.10",
        server_port=9443,
        region="eu",
        raw_outbound={
            "type": "vless",
            "tag": "NL-Reality",
            "server": "203.0.113.10",
            "server_port": 9443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "yahoo.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "abcd"},
            },
        },
    )
    xhttp_node = VpnNode(
        tag="DE-xhttp",
        protocol="vless",
        server="203.0.113.11",
        server_port=443,
        region="eu",
        raw_outbound={
            "type": "vless",
            "tag": "DE-xhttp",
            "server": "203.0.113.11",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555556",
            "transport": {"type": "xhttp", "path": "/xh"},
            "tls": {"enabled": True, "server_name": "cdn.example.com"},
        },
    )
    tls_node = VpnNode(
        tag="PL-TLS",
        protocol="vless",
        server="203.0.113.12",
        server_port=8443,
        region="eu",
        raw_outbound={
            "type": "vless",
            "tag": "PL-TLS",
            "server": "203.0.113.12",
            "server_port": 8443,
            "uuid": "11111111-2222-3333-4444-555555555557",
            "tls": {"enabled": True, "server_name": "cdn.example.net"},
        },
    )
    hy2_node = VpnNode(
        tag="FI-Hy2",
        protocol="hysteria2",
        server="203.0.113.13",
        server_port=443,
        region="eu",
        raw_outbound={
            "type": "hysteria2",
            "tag": "FI-Hy2",
            "server": "203.0.113.13",
            "server_port": 443,
            "password": "pw",
            "tls": {"enabled": True, "server_name": "cdn.hy2.example"},
        },
    )
    placeholder = VpnNode(
        tag="Автовыбор ⬇",
        protocol="vless",
        server="obid.obed",
        server_port=994,
        region="eu",
        raw_outbound={
            "type": "vless",
            "tag": "Автовыбор ⬇",
            "server": "obid.obed",
            "server_port": 994,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "tls": {
                "enabled": True,
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            },
        },
    )
    nodes = [reality_node, xhttp_node, tls_node, hy2_node, placeholder]

    assert needs_xray_bridge(reality_node) is True
    assert needs_xray_bridge(xhttp_node) is True
    assert needs_xray_bridge(tls_node) is False
    assert needs_xray_bridge(hy2_node) is False
    assert needs_xray_bridge(placeholder) is False

    xray_path = tmp_path / "xray.json"
    xcfg, bridge_ports = generate_xray_bridge_config(nodes, output_path=xray_path)
    assert set(bridge_ports.keys()) == {"NL-Reality", "DE-xhttp"}
    assert all(18100 <= p < 19000 for p in bridge_ports.values())
    assert len(set(bridge_ports.values())) == 2
    assert xray_path.is_file()
    assert {ib["port"] for ib in xcfg["inbounds"]} == set(bridge_ports.values())
    assert xcfg["outbounds"][0] == {"protocol": "freedom", "tag": "direct"}
    assert xcfg["dns"]["servers"][0] == "localhost"
    assert xcfg["outbounds"][1]["streamSettings"]["security"] == "reality"
    assert xcfg["outbounds"][2]["streamSettings"]["network"] == "xhttp"

    sb_path = tmp_path / "sing-box.json"
    sb_cfg = generate_singbox_config([], vpn_nodes=nodes, output_path=sb_path, xray_bridge_ports=bridge_ports)
    obs = {o["tag"]: o for o in sb_cfg["outbounds"] if isinstance(o, dict) and o.get("tag")}
    assert obs["NL-Reality"] == {"type": "socks", "tag": "NL-Reality", "server": "127.0.0.1", "server_port": bridge_ports["NL-Reality"], "version": "5"}
    assert obs["DE-xhttp"] == {"type": "socks", "tag": "DE-xhttp", "server": "127.0.0.1", "server_port": bridge_ports["DE-xhttp"], "version": "5"}
    assert obs["PL-TLS"]["type"] == "vless"
    assert obs["FI-Hy2"]["type"] == "hysteria2"

    # TUN MTU, endpoint_independent_nat & proc_bypass_rule strictly before sniff
    tun_in = next(i for i in sb_cfg["inbounds"] if i.get("type") == "tun")
    assert tun_in["mtu"] == 1380
    assert tun_in["endpoint_independent_nat"] is True
    rules = sb_cfg["route"]["rules"]
    assert rules[0]["outbound"] == "direct" and "winws2.exe" in rules[0].get("process_name", [])
    sniff_idx = next(i for i, r in enumerate(rules) if r.get("action") == "sniff")
    assert sniff_idx > 0
    assert rules[sniff_idx] == {
        "port": [53, 80, 443, 2053, 2083, 2087, 2096, 8080, 8443],
        "action": "sniff",
        "timeout": "300ms",
    }

    sb_exe = Path("bin") / "sing-box.exe"
    if sb_exe.is_file():
        ok, err = validate_singbox_config(Path("bin"), sb_path)
        assert ok, err

    # Without xray_bridge_ports, native VLESS-Reality outbound is preserved
    sb_native = generate_singbox_config([], vpn_nodes=[reality_node])
    native_ob = next(o for o in sb_native["outbounds"] if o.get("tag") == "NL-Reality")
    assert native_ob["type"] == "vless"
    assert native_ob["tls"]["reality"]["enabled"] is True


def test_storage_reinfer_other_regions(tmp_path: Path) -> None:
    st, _nk = _seed_storage(tmp_path / "regions.db")
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example.com/1",
            [
                {
                    "tag": "bg-srv",
                    "display_name": "🇧🇬Болгария | WIFI",
                    "protocol": "vless",
                    "server": "198.51.100.20",
                    "server_port": 8443,
                    "region": "other",
                },
                {
                    "tag": "ca-srv",
                    "display_name": "🇨🇦Канада | WIFI",
                    "protocol": "vless",
                    "server": "198.51.100.21",
                    "server_port": 8443,
                    "region": "other",
                },
            ],
        )
        nodes = {n["tag"]: n for n in st.get_all_subscription_nodes()}
        assert nodes["bg-srv"]["region"] == "eu"
        assert nodes["ca-srv"]["region"] == "us"
    finally:
        st.close()


def test_active_working_connections_failsafe_and_grace_period(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = GuiBackend(
        db_path=tmp_path / "grace.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(backend, "_collect_processes_state", lambda: {"sing-box": {"running": True}, "winws2": {"running": True}})
    monkeypatch.setattr(backend, "_running_game_processes", lambda: [])
    monkeypatch.setattr(backend.clash_api, "get_connections_sync", lambda: {})
    monkeypatch.setattr(
        backend.orchestrator.monitor,
        "_resolve_pid_name",
        lambda pid: {101: "xray.exe", 202: "javaw.exe", 303: "Discord.exe"}.get(pid, "other.exe"),
    )
    ps_conns = [
        # Internal xray bridge on 9443 must NOT trigger false lock
        SimpleNamespace(
            type=sock_mod.SOCK_STREAM,
            status="ESTABLISHED",
            raddr=SimpleNamespace(ip="203.0.113.10", port=9443),
            pid=101,
        ),
        # Active Minecraft javaw.exe TCP session even when Clash API returns {}
        SimpleNamespace(
            type=sock_mod.SOCK_STREAM,
            status="ESTABLISHED",
            raddr=SimpleNamespace(ip="172.65.236.31", port=25565),
            pid=202,
        ),
        # Connected UDP voice socket
        SimpleNamespace(
            type=sock_mod.SOCK_DGRAM,
            status="NONE",
            raddr=SimpleNamespace(ip="198.51.100.55", port=50005),
            pid=303,
        ),
    ]
    monkeypatch.setattr(RealtimeConnectionMonitor, "_read_inet_connections", staticmethod(lambda: ps_conns))

    active = backend._active_working_connections(service="sing-box")
    assert {c["process"] for c in active} == {"javaw.exe", "discord.exe"}

    # After sockets briefly drop during server warp/lobby change, 60s grace period protects reloads
    ps_conns.clear()
    grace = backend._active_working_connections(service="sing-box")
    assert len(grace) == 1
    assert grace[0]["process"] == "active_session_grace"

    # Once grace window (>60s) expires, reloads can proceed
    backend._last_stateful_session_ts = time.monotonic() - 65.0
    assert backend._active_working_connections(service="sing-box") == []


def test_watchdog_gateway_change_two_tick_debounce(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    st, _nk = _seed_storage(tmp_path / "gw.db")
    st.set_setting("stack_desired_running", "1")
    st.close()

    backend = GuiBackend(
        db_path=tmp_path / "gw.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    backend._desired_running = True
    backend._last_gateway_ip = "10:192.168.1.1"
    monkeypatch.setattr(backend_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}, "tg-ws-proxy": {"running": True}},
    )
    reloads: list[str] = []
    monkeypatch.setattr(backend, "reload_singbox_if_changed", lambda iface=None, **_kw: (reloads.append("sing-box"), {"ok": True, "reloaded": True})[1])
    monkeypatch.setattr(backend, "reload_winws2", lambda iface=None, **_kw: (reloads.append("winws2"), {"ok": True})[1])

    cur_gw = "11:10.0.0.1"
    monkeypatch.setattr(backend, "_detect_local_gateway_ip", lambda: cur_gw)

    # Tick 1 sees transient new gateway -> records pending, does NOT restart
    r1 = backend.ensure_services_healthy()
    assert r1["network_changed"] is False
    assert r1["restarted"] == []
    assert reloads == []

    # Reverting back to original gateway clears pending without restart
    cur_gw = "10:192.168.1.1"
    r_revert = backend.ensure_services_healthy()
    assert r_revert["network_changed"] is False
    assert reloads == []

    # Two consecutive ticks on genuine new gateway trigger restart
    cur_gw = "11:10.0.0.1"
    r2 = backend.ensure_services_healthy()
    assert r2["network_changed"] is False
    assert reloads == []
    r3 = backend.ensure_services_healthy()
    assert r3["network_changed"] is True
    assert reloads == ["sing-box", "winws2"]


def test_auto_heal_noop_decision_does_not_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "noop_heal.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    st, net_key = _seed_storage(db_path)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.save_subscription(
        "sub1",
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.20:443?security=tls#PL-Node",
        [
            {
                "tag": "PL-Node",
                "protocol": "vless",
                "server": "203.0.113.20",
                "server_port": 443,
                "raw_outbound": {"type": "vless", "tag": "PL-Node", "server": "203.0.113.20", "server_port": 443},
            }
        ],
    )
    st.save_decision(
        Decision(
            network_key=net_key,
            domain="telegram.org",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        )
    )
    st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=logs_dir,
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}},
    )
    monkeypatch.setattr(
        backend.orchestrator.monitor,
        "scan_active_connections",
        lambda *a, **kw: [
            {
                "process": "Telegram.exe",
                "pid": 1001,
                "remote_ip": "149.154.167.220",
                "remote_port": 443,
                "remote": "149.154.167.220:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "telegram.org",
                "layer": "vpn",
                "strategy_id": "vpn-select",
                "health": "needs_fix",
            }
        ],
    )

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:ff")

    async def fake_probes(domain: str, timeout: float = 2.0) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["149.154.167.220"], doh_ips=["149.154.167.220"]),
            tcp=TcpProbeResult(result="timeout", target_ip="149.154.167.220"),
            tls=TlsProbeResult(real_sni="timeout", neutral_sni="timeout"),
            stall=StallProbeResult(result="ok"),
            quic=QuicProbeResult(result="ok"),
        )

    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", fake_net)
    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_probes)

    reloads: list[str] = []
    monkeypatch.setattr(backend, "reload_winws2_if_changed", lambda **_kw: (reloads.append("winws2"), {"ok": True})[1])
    monkeypatch.setattr(backend, "reload_singbox_if_changed", lambda **_kw: (reloads.append("sing-box"), {"ok": True})[1])
    monkeypatch.setattr(backend, "reload_winws2", lambda *_a, **_kw: (reloads.append("winws2"), {"ok": True})[1])
    monkeypatch.setattr(backend, "reload_singbox", lambda *_a, **_kw: (reloads.append("sing-box"), {"ok": True})[1])

    mon = backend.orchestrator.monitor
    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))

    res1 = asyncio.run(mon.auto_heal_connections(backend, max_domains_per_tick=2))
    assert res1["healed"] == []
    fake_now[0] += 20.0
    mon.cooldown_until.clear()
    res = asyncio.run(mon.auto_heal_connections(backend, max_domains_per_tick=2))
    assert res["healed"] == []
    assert mon.cooldown_until["telegram.org"] > 0
    assert reloads == []


def test_fetch_xray_binary_and_validate_xray_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin_dir = tmp_path / "bin"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("xray.exe", b"MZ" + b"\x00" * 64)
    zip_bytes = buf.getvalue()

    def handler(request: httpx.Request) -> httpx.Response:
        if "api.github.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "assets": [
                        {"name": "Xray-windows-64.zip.dgst", "browser_download_url": "https://dl.example/xray.zip.dgst"},
                        {"name": "Xray-windows-64.zip", "browser_download_url": "https://dl.example/Xray-windows-64.zip"},
                    ]
                },
            )
        return httpx.Response(200, content=zip_bytes)

    async def _run_fetch() -> Path:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await fetch_xray_binary(bin_dir, force=True, client=client)

    exe_path = asyncio.run(_run_fetch())
    assert exe_path == bin_dir / "xray.exe"
    assert exe_path.is_file() and exe_path.stat().st_size == 66

    # validate_xray_config invokes `<bin_dir>/xray.exe run -test -c <cfg>`
    cfg_path = tmp_path / "xray.json"
    cfg_path.write_text('{"inbounds": []}', encoding="utf-8")
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: Any) -> SimpleNamespace:
        seen_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="Configuration OK.", stderr="")

    monkeypatch.setattr("netdoctor.supervisor.subprocess.run", fake_run)
    ok, msg = validate_xray_config(bin_dir, cfg_path)
    assert ok is True
    assert "OK" in msg
    assert seen_cmds == [[str(exe_path), "run", "-test", "-c", str(cfg_path)]]


def test_singbox_game_bypass_rules_before_vpn_and_passes_check(tmp_path: Path) -> None:
    vpn_node = VpnNode(
        tag="PL-TLS",
        protocol="vless",
        server="203.0.113.12",
        server_port=8443,
        region="eu",
        raw_outbound={
            "type": "vless",
            "tag": "PL-TLS",
            "server": "203.0.113.12",
            "server_port": 8443,
            "uuid": "11111111-2222-3333-4444-555555555557",
            "tls": {"enabled": True, "server_name": "cdn.example.net"},
        },
    )
    decisions = [
        Decision(
            network_key="AS12389:home:test",
            domain="hypixel.net",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        ),
    ]
    sb_path = tmp_path / "sing-box-game.json"
    cfg = generate_singbox_config(
        decisions,
        vpn_nodes=[vpn_node],
        extra_bypass_processes=["javaw.exe"],
        output_path=sb_path,
    )
    rules = cfg["route"]["rules"]

    proc_idx = next(
        i
        for i, r in enumerate(rules)
        if r.get("outbound") == "direct" and "javaw.exe" in (r.get("process_name") or [])
    )
    vpn_idx = next(i for i, r in enumerate(rules) if r.get("outbound") == "vpn-select")

    assert proc_idx < vpn_idx
    assert not any("1024:65535" in str(r.get("port_range") or "") for r in rules)
    assert len(DEFAULT_GAME_PROCESSES) >= 120
    assert len(set(DEFAULT_GAME_PROCESSES)) == len(DEFAULT_GAME_PROCESSES)
    # Blanket GAME_BYPASS_PORTS rule removed in v2 (AppBundle handles per-game routing safely)
    assert not any(r.get("port") == [25565, 19132, 19133, 3074, 2099, 5223, 6667, 6672, 27900, 27901, 28910] for r in rules)

    sb_exe = Path("bin") / "sing-box.exe"
    if sb_exe.is_file():
        ok, err = validate_singbox_config(Path("bin"), sb_path)
        assert ok, err


def test_compile_zapret_preset_keeps_tcp_filter_off_game_ports(tmp_path: Path) -> None:
    compiled = compile_zapret_preset(
        "--lua-desync=fake:blob=tls_google:repeats=4",
        bin_dir="bin",
        lists_dir=tmp_path / "lists",
        game_filter=True,
    )
    tcp_out = next(tok for tok in compiled if tok.startswith("--wf-tcp-out="))
    udp_out = next(tok for tok in compiled if tok.startswith("--wf-udp-out="))
    assert "1024-65535" not in tcp_out
    assert "1024-65535" in udp_out


def test_reconcile_deferred_optimal_switch_in_priority_and_auto_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    st, _nk = _seed_storage(tmp_path / "deferred_switch.db")
    try:
        st.set_vpn_selection_policy(
            mode="priority",
            priority_node="Priority1",
            priorities={"Priority1": 1, "Fallback2": 10},
        )
        nodes = [
            {
                "tag": "Priority1",
                "display_name": "Priority 1",
                "protocol": "vless",
                "server": "198.51.100.1",
                "server_port": 443,
                "priority": 1,
                "enabled": True,
                "region": "eu",
            },
            {
                "tag": "Fallback2",
                "display_name": "Fallback 2",
                "protocol": "vless",
                "server": "198.51.100.2",
                "server_port": 443,
                "priority": 10,
                "enabled": True,
                "region": "eu",
            },
        ]

        class _FakeClash:
            def __init__(self) -> None:
                self.sel_now = "Fallback2"
                self.select_calls: list[tuple[str, str]] = []
                self.conns: list[dict[str, Any]] = [
                    {"id": "v-1", "upload": 4096, "download": 16384, "chains": ["Fallback2", "vpn-select"]}
                ]

            async def get_proxies(self) -> dict[str, Any]:
                return {
                    "vpn-select": {"type": "Selector", "now": self.sel_now, "all": ["vpn-auto", "Priority1", "Fallback2"]},
                    "vpn-auto": {"type": "URLTest", "now": "Priority1", "all": ["Priority1", "Fallback2"]},
                    "Priority1": {"type": "VLESS", "history": []},
                    "Fallback2": {"type": "VLESS", "history": []},
                }

            async def get_connections(self) -> dict[str, Any]:
                return {"connections": self.conns}

            async def measure_node_delay(self, tag: str, **_kw: Any) -> dict[str, Any]:
                return {"ok": True, "delay_ms": 30.0 if tag == "Priority1" else 90.0, "error": None}

            async def select_outbound(self, sel: str, target: str) -> bool:
                self.sel_now = target
                self.select_calls.append((sel, target))
                return True

            async def close_connections_by_node(self, tag: str) -> int:
                return 0

        orch = VpnLayerOrchestrator()
        orch._last_switch_ts = time.monotonic()  # inside failback_cooldown_sec
        clash = _FakeClash()

        # Priority mode: while traffic is active on Fallback2, probe Priority1 and record pending_node without switching
        res_active = asyncio.run(
            orch.reconcile_active_node(st, nodes, clash_client=clash, failback_cooldown_sec=300.0)  # type: ignore[arg-type]
        )
        assert res_active["action"] == "keep_active_session"
        assert res_active["selected"] == "Fallback2"
        assert res_active["pending_node"] == "Priority1"
        assert clash.select_calls == []
        assert any(p["tag"] == "Priority1" and p["alive"] for p in res_active["probed"])

        # Once active connections finish, switch immediately even if failback_cooldown_sec hasn't expired
        clash.conns = []
        res_idle = asyncio.run(
            orch.reconcile_active_node(st, nodes, clash_client=clash, failback_cooldown_sec=300.0)  # type: ignore[arg-type]
        )
        assert res_idle["action"] == "failback_priority"
        assert res_idle["selected"] == "Priority1"
        assert res_idle["pending_node"] is None
        assert clash.select_calls == [("vpn-select", "Priority1")]

        # Auto mode (sticky_ip=False): failover Fallback2 holds while active traffic flows, queues pending_node == vpn-auto
        st.set_vpn_selection_policy(mode="auto", priority_node="", priorities={"Priority1": 100, "Fallback2": 100}, sticky_ip=False)
        clash.sel_now = "Fallback2"
        clash.select_calls.clear()
        clash.conns = [{"id": "v-2", "upload": 2048, "download": 4096, "chains": ["Fallback2", "vpn-select"]}]
        orch._last_switch_ts = time.monotonic()

        res_auto_active = asyncio.run(
            orch.reconcile_active_node(st, nodes, clash_client=clash, failback_cooldown_sec=300.0)  # type: ignore[arg-type]
        )
        assert res_auto_active["action"] == "keep_active_session"
        assert res_auto_active["pending_node"] == "vpn-auto"
        assert clash.select_calls == []
        assert any(p["tag"] == "Priority1" and p["alive"] for p in res_auto_active["probed"])

        # Auto mode: when traffic ends, switch back to vpn-auto immediately
        clash.conns = []
        res_auto_idle = asyncio.run(
            orch.reconcile_active_node(st, nodes, clash_client=clash, failback_cooldown_sec=300.0)  # type: ignore[arg-type]
        )
        assert res_auto_idle["action"] == "return_to_auto"
        assert res_auto_idle["selected"] == "Priority1"
        assert res_auto_idle["pending_node"] is None
        assert clash.select_calls == [("vpn-select", "vpn-auto")]
    finally:
        st.close()


def test_force_apply_pending_changes_and_snapshot_indicator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "pending_force.db"
    st, _nk = _seed_storage(db_path)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(backend_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}},
    )
    monkeypatch.setattr(
        backend,
        "trigger_apply_configs",
        lambda **_kw: {"winws2_preset": "w.txt", "singbox_config": "s.json"},
    )

    backend._pending_winws2_reload = True
    backend._pending_singbox_reload = True
    backend.orchestrator.vpn._pending_optimal_node = "Priority1"

    snap_before = backend.get_status_snapshot()
    assert snap_before["pending_changes"] == {
        "winws2": True,
        "singbox": True,
        "vpn_node": "Priority1",
        "count": 3,
    }

    calls: list[tuple[str, Any]] = []

    def fake_w_reload(**kw: Any) -> dict[str, Any]:
        calls.append(("winws2", kw))
        backend._pending_winws2_reload = False
        return {"ok": True, "reloaded": True}

    def fake_sb_reload(**kw: Any) -> dict[str, Any]:
        calls.append(("sing-box", kw))
        backend._pending_singbox_reload = False
        return {"ok": True, "reloaded": True}

    def fake_vpn_rec(**kw: Any) -> dict[str, Any]:
        calls.append(("vpn", kw))
        backend.orchestrator.vpn._pending_optimal_node = None
        return {"ok": True, "selected": "Priority1", "pending_node": None}

    monkeypatch.setattr(backend, "reload_winws2_if_changed", fake_w_reload)
    monkeypatch.setattr(backend, "reload_singbox_if_changed", fake_sb_reload)
    monkeypatch.setattr(backend, "reconcile_vpn_health", fake_vpn_rec)

    res = backend.force_apply_pending_changes(iface=12)
    assert res["ok"] is True
    assert res["reloaded"] == ["winws2", "sing-box"]
    assert res["vpn_switched"] == "Priority1"
    assert ("winws2", {"iface": 12, "min_interval_sec": 0.0, "defer_if_active": False}) in calls
    assert ("sing-box", {"iface": 12, "min_interval_sec": 0.0, "defer_if_active": False}) in calls
    assert ("vpn", {"min_interval_sec": 0.0, "force": True}) in calls

    snap_after = backend.get_status_snapshot()
    assert snap_after["pending_changes"] == {
        "winws2": False,
        "singbox": False,
        "vpn_node": None,
        "count": 0,
    }


def test_auto_heal_immediate_on_new_domain_or_down_bypass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "urgent_heal.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    st, nk = _seed_storage(db_path)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=logs_dir,
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}},
    )

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:ff")

    async def fake_probes(domain: str, timeout: float = 2.0) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.77"], doh_ips=["198.51.100.77"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=15.0, target_ip="198.51.100.77"),
            tls=TlsProbeResult(real_sni="reset", neutral_sni="ok"),
            stall=StallProbeResult(result="ok"),
            quic=QuicProbeResult(result="ok"),
        )

    from netdoctor.selector import CandidateEvaluation

    async def fake_live_eval(domain: str, ip: str, strategy: Strategy, **_kw: Any) -> CandidateEvaluation:
        return CandidateEvaluation(strategy=strategy, success_rate=1.0, throughput_kbps=5000.0, ttfb_ms=25.0)

    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", fake_net)
    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_probes)
    monkeypatch.setattr(orch_mod, "live_winws2_strategy_evaluator", fake_live_eval)

    seen_w_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        backend,
        "reload_winws2_if_changed",
        lambda **kw: (seen_w_calls.append(kw), {"ok": True, "reloaded": True})[1],
    )
    monkeypatch.setattr(
        backend,
        "reload_singbox_if_changed",
        lambda **kw: {"ok": True, "reloaded": True},
    )

    # 1. New domain while bypass is up -> 2-strike FSM + Zero-Restart hot-reload (no winws2 restart)
    mon = backend.orchestrator.monitor
    mon.unanswered_watch.threshold_sec = 999.0
    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(
        orch_mod,
        "check_tls_certificate_and_dns_stub",
        lambda *_a, **_kw: asyncio.sleep(0, result={"ok": True, "stage": "ok"}),
    )
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *a, **kw: [
            {
                "process": "chrome.exe",
                "pid": 2001,
                "remote_ip": "198.51.100.77",
                "remote_port": 443,
                "remote": "198.51.100.77:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "brandnew.example",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )
    # H5: brand-new failing domain heals immediately without a 15s wait
    res_s1 = asyncio.run(mon.auto_heal_connections(backend, max_domains_per_tick=2))
    assert len(res_s1["healed"]) == 1
    assert seen_w_calls == []
    assert "brandnew.example\t" in (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="ascii")

    # 2. Existing domain when bypass itself is down (detect_bypass_active == False) -> 2-strike FSM + Zero-Restart hot-reload
    seen_w_calls.clear()
    mon.cooldown_until.clear()
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: False)
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *a, **kw: [
            {
                "process": "chrome.exe",
                "pid": 2002,
                "remote_ip": "198.51.100.78",
                "remote_port": 443,
                "remote": "198.51.100.78:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "fellbypass.example",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )
    st2 = Storage(db_path)
    try:
        st2.save_decision(
            Decision(
                network_key=nk,
                domain="fellbypass.example",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                status="active",
            )
        )
    finally:
        st2.close()
    asyncio.run(mon.auto_heal_connections(backend, max_domains_per_tick=2))
    fake_now[0] += 20.0
    mon.cooldown_until.clear()
    res_f2 = asyncio.run(mon.auto_heal_connections(backend, max_domains_per_tick=2))
    assert len(res_f2["healed"]) == 1
    assert seen_w_calls == []
    assert "fellbypass.example\t" in (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="ascii")


def test_generate_singbox_vpn_processes_and_smartdns_split(tmp_path: Path) -> None:
    for exe in ("RainbowSix.exe", "RainbowSix_DX12.exe", "BEService.exe", "BEService_x64.exe"):
        assert exe in DEFAULT_GAME_PROCESSES

    node = VpnNode(
        tag="FI-VLESS",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={"type": "vless", "server": "198.51.100.10", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
    )
    xcfg, _ = generate_xray_bridge_config(
        [
            VpnNode(
                tag="R-Node",
                protocol="vless",
                server="198.51.100.11",
                server_port=443,
                raw_outbound={
                    "type": "vless",
                    "server": "198.51.100.11",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "pk", "short_id": "aa"}},
                },
            )
        ]
    )
    assert xcfg["inbounds"][0]["settings"]["ip"] == "127.0.0.1"

    sb_cfg = generate_singbox_config(
        decisions=[
            Decision(network_key="AS8402:home:m", domain="gemini.google.com", protocol=Protocol.TLS, layer="dns"),
            Decision(network_key="AS8402:home:m", domain="blocked.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        ],
        vpn_nodes=[node],
        output_path=tmp_path / "sb.json",
        doh_server="141.133.184.24",
        vpn_processes=["RainbowSix.exe", "upc.exe"],
        bypass_ips=["198.51.100.55"],
        primary_is_smartdns=True,
        smartdns_domains=["gemini.google.com", "chatgpt.com"],
        base_dns={
            "id": "quad9",
            "name": "Quad9",
            "ip": "9.9.9.9",
            "category": "security",
            "badges": ["DoH"],
            "doh_url": "https://dns.quad9.net/dns-query",
        },
    )
    vless_ob = next(o for o in sb_cfg["outbounds"] if o.get("tag") == "FI-VLESS")
    assert vless_ob["packet_encoding"] == "xudp"
    assert sb_cfg["dns"]["final"] == "dns-vpn"
    assert any(s["tag"] in ("dns-base", "dns-doh") and s["server"] == "9.9.9.9" for s in sb_cfg["dns"]["servers"])
    assert any(
        s["tag"] == "dns-vpn" and s["server"] == "9.9.9.9" and s.get("detour") == "vpn-select"
        for s in sb_cfg["dns"]["servers"]
    )
    assert any(s["tag"] == "dns-doh" and s.get("server") != "141.133.184.24" for s in sb_cfg["dns"]["servers"])
    assert sb_cfg["dns"]["strategy"] == "ipv4_only"
    assert any(
        r.get("process_name") == ["RainbowSix.exe", "upc.exe"] and r.get("server") == "dns-vpn"
        for r in sb_cfg["dns"]["rules"]
    )

    # SmartDNS split is active in no_vpn mode (dns.final == dns-doh; RU/local stay dns-local)
    sb_no_vpn = generate_singbox_config(
        decisions=[
            Decision(network_key="AS8402:home:m", domain="gemini.google.com", protocol=Protocol.TLS, layer="dns"),
        ],
        vpn_nodes=[node],
        output_path=tmp_path / "sb_novpn.json",
        doh_server="141.133.184.24",
        primary_is_smartdns=True,
        smartdns_domains=["gemini.google.com", "chatgpt.com"],
        routing_mode="no_vpn",
        base_dns={
            "id": "quad9",
            "name": "Quad9",
            "ip": "9.9.9.9",
            "category": "security",
            "badges": ["DoH"],
            "doh_url": "https://dns.quad9.net/dns-query",
        },
    )
    assert sb_no_vpn["dns"]["final"] == "dns-doh"
    assert any(s["tag"] == "dns-smartdns" for s in sb_no_vpn["dns"]["servers"])
    assert any(
        r.get("server") == "dns-smartdns" and "gemini.google.com" in (r.get("domain_suffix") or [])
        for r in sb_no_vpn["dns"]["rules"]
    )

    # When base_dns is None and VPN is present, VPN DNS falls back to tunneled dns-vpn (detour: vpn-select)
    sb_fallback_dns = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node],
        doh_server="141.133.184.24",
        vpn_processes=["AnyGame.exe"],
        primary_is_smartdns=True,
        smartdns_domains=["gemini.google.com"],
        base_dns=None,
    )
    dns_vpn_srv = next(s for s in sb_fallback_dns["dns"]["servers"] if s["tag"] == "dns-vpn")
    assert dns_vpn_srv["detour"] == "vpn-select"
    assert dns_vpn_srv["server"] == "1.1.1.1"
    assert not any(s.get("server") == "141.133.184.24" for s in sb_fallback_dns["dns"]["servers"])
    assert {"process_name": ["AnyGame.exe"], "server": "dns-vpn"} in sb_fallback_dns["dns"]["rules"]

    rules = sb_cfg["route"]["rules"]
    vpn_proc_idx = next(i for i, r in enumerate(rules) if r.get("process_name") == ["RainbowSix.exe", "upc.exe"])
    assert rules[vpn_proc_idx]["outbound"] == "vpn-select"
    direct_procs_all = {
        p
        for r in rules
        if r.get("outbound") == "direct"
        for p in (r.get("process_name") or [])
    }
    assert "RainbowSix.exe" not in direct_procs_all
    assert "upc.exe" not in direct_procs_all
    assert any(
        "198.51.100.55/32" in (r.get("ip_cidr") or []) and r.get("outbound") == "direct"
        for r in rules
    )


def test_storage_as0_reuse_and_cleanup_stale_decisions(tmp_path: Path) -> None:
    st = Storage(tmp_path / "net.db")
    try:
        st.upsert_network(
            NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline", gateway_mac="aa:bb:cc:dd:ee:ff")
        )
        reused_key = st.upsert_network(
            NetworkFingerprint(asn=0, kind=NetworkKind.HOME, isp="Unknown ISP", gateway_mac="aa:bb:cc:dd:ee:ff")
        )
        assert reused_key == "AS8402:home:aa:bb:cc:dd:ee:ff"

        st.save_decision(Decision(network_key=reused_key, domain="junk.example", protocol=Protocol.TLS, layer="direct"))
        st.save_decision(Decision(network_key=reused_key, domain="1.2.3.4.in-addr.arpa", protocol=Protocol.TLS, layer="dpi", strategy_id="s1"))
        st.save_decision(Decision(network_key=reused_key, domain="pinned.example", protocol=Protocol.TLS, layer="direct", pinned=True))
        st.save_decision(Decision(network_key=reused_key, domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1"))
        deleted = st.cleanup_stale_decisions(reused_key)
        assert deleted == 2
        left = {d.domain for d in st.get_decisions(reused_key, active_only=False)}
        assert left == {"pinned.example", "youtube.com"}
    finally:
        st.close()


def test_trigger_apply_configs_preserves_pinned_and_dpi_only_vpn_rules(tmp_path: Path) -> None:
    db_path = tmp_path / "db.sqlite"
    st, nk = _seed_storage(db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example/1",
            [
                {
                    "tag": "FI-Real",
                    "protocol": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "server": "198.51.100.10", "server_port": 443, "uuid": "u"},
                }
            ],
        )
        st.set_setting("stack_mode", "dpi_only")
        st.save_decision(
            Decision(network_key=nk, domain="r6-api.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=False)
        )
        st.save_decision(
            Decision(network_key=nk, domain="antigravity.dev", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True)
        )
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )
    backend.trigger_apply_configs()

    st2 = Storage(db_path)
    try:
        decs = {d.domain: d for d in st2.get_decisions(nk, active_only=False)}
        assert decs["r6-api.example"].layer == "vpn"
        assert decs["antigravity.dev"].layer == "vpn"
        assert decs["antigravity.dev"].pinned is True
    finally:
        st2.close()


def test_auto_heal_skips_games_udp_refused_and_honors_unconnected_udp_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "ah.sqlite"
    st, _nk = _seed_storage(db_path)
    st.set_setting("vpn_processes", "CustomGame.exe")
    st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )

    conns = [
        {"domain": "match.ubi.com", "protocol": "udp", "remote_port": 3074, "process": "RainbowSix.exe", "health": "needs_fix", "layer": "direct"},
        {"domain": "api.ubi.com", "protocol": "tls", "remote_port": 443, "process": "RainbowSix_DX12.exe", "health": "needs_fix", "layer": "direct"},
        {"domain": "e1.akamaiedge.net", "protocol": "tls", "remote_port": 443, "process": "chrome.exe", "health": "needs_fix", "layer": "direct"},
        {"domain": "refused.example", "protocol": "tls", "remote_port": 443, "process": "chrome.exe", "health": "needs_fix", "layer": "direct"},
    ]
    cands = backend.orchestrator.monitor._collect_fix_candidates(
        conns, tmp_path / "logs", 5, vpn_processes=["CustomGame.exe"]
    )
    assert cands == [
        ("api.ubi.com", "RainbowSix_DX12.exe", "degraded/unprotected"),
        ("refused.example", "chrome.exe", "degraded/unprotected"),
    ]

    # Unconnected UDP socket for RainbowSix.exe must protect winws2 reload
    monkeypatch.setattr(
        orch_mod.RealtimeConnectionMonitor,
        "_read_inet_connections",
        staticmethod(
            lambda: [
                SimpleNamespace(type=sock_mod.SOCK_DGRAM, status="", raddr=(), laddr=SimpleNamespace(ip="0.0.0.0", port=6015), pid=9001),
            ]
        ),
    )
    monkeypatch.setattr(backend.orchestrator.monitor, "_resolve_pid_name", lambda pid: "RainbowSix.exe")
    ps_conns = backend._scan_psutil_stateful_connections()
    assert any(c["process"] == "rainbowsix.exe" and c["port"] == 6015 for c in ps_conns)

    # 1-way UDP upload for game process in Clash API must count as active working connection
    monkeypatch.setattr(backend, "_collect_processes_state", lambda: {"sing-box": {"running": True}, "winws2": {"running": True}})
    monkeypatch.setattr(backend, "_running_game_processes", lambda: [])
    monkeypatch.setattr(
        backend.clash_api,
        "get_connections_sync",
        lambda: {
            "connections": [
                {
                    "id": "r6-1way",
                    "upload": 2048,
                    "download": 0,
                    "metadata": {"destinationIP": "198.51.100.77", "destinationPort": "3074", "processPath": r"C:\Games\RainbowSix_DX12.exe"},
                }
            ]
        },
    )
    assert backend._active_working_connections(service="sing-box")

    # Refused TCP probe must NOT pollute decisions DB
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(backend.orchestrator.monitor, "scan_active_connections", lambda *a, **kw: conns)
    async def _fake_net(*a: Any, **kw: Any) -> NetworkFingerprint:
        return NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline", gateway_mac="aa:bb")
    async def _fake_probes(dom: str, timeout: float = 2.0) -> ProbesSummary:
        return ProbesSummary(
            domain=dom,
            dns=DnsProbeResult(domain=dom, system_ips=["198.51.100.88"], doh_ips=["198.51.100.88"]),
            tcp=TcpProbeResult(target_ip="198.51.100.88", result="refused"),
            tls=TlsProbeResult(result="timeout"),
            quic=QuicProbeResult(result="timeout"),
            stall=StallProbeResult(result="skipped"),
        )
    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", _fake_net)
    monkeypatch.setattr(orch_mod, "run_domain_probes", _fake_probes)
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: False)
    res = asyncio.run(backend.orchestrator.monitor.auto_heal_connections(backend, max_domains_per_tick=2))
    assert res["healed"] == []


def test_backend_persists_vpn_processes_and_auto_heal(tmp_path: Path) -> None:
    db_path = tmp_path / "settings.sqlite"
    st, _nk = _seed_storage(db_path)
    st.close()
    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )
    ah = backend.set_auto_heal_enabled(False)
    assert ah["auto_heal_enabled"] is False
    assert backend.get_auto_heal_enabled() is False

    vp = backend.set_vpn_processes("C:\\Games\\RainbowSix.exe, upc.exe; RainbowSix.exe")
    assert vp["vpn_processes"] == ["RainbowSix.exe", "upc.exe"]
    snap = backend.get_status_snapshot()
    assert snap["auto_heal_enabled"] is False
    assert snap["vpn_processes"] == "RainbowSix.exe, upc.exe"


def test_roll_base_dns_skips_blocked_and_smartdns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "roll_base.sqlite"
    st, _nk = _seed_storage(db_path)
    st.set_setting("active_dns_id", "comss_dns")
    st.close()

    dns_orch = orch_mod.DnsLayerOrchestrator()
    probed_ids: list[str] = []

    # 1. General roll skips *_family & SmartDNS, and prefers fast clean 50ms over slow 550ms & biased 40ms blocked
    async def _fake_probe(srv: dict[str, Any]) -> dict[str, Any]:
        sid = str(srv["id"])
        probed_ids.append(sid)
        if sid == "cloudflare":
            return {"ok": True, "doh_ok": True, "rtt_ms": 40.0}  # +35 bias -> 75.0
        if sid == "controld_free":
            return {"ok": True, "doh_ok": True, "rtt_ms": 50.0}  # +0 bias -> 50.0 (wins!)
        if sid == "quad9":
            return {"ok": True, "doh_ok": True, "rtt_ms": 550.0}
        return {"ok": False, "doh_ok": False, "rtt_ms": None}

    roll = asyncio.run(dns_orch.roll_base_dns(probe_fn=_fake_probe))
    assert "comss_dns" not in probed_ids
    assert "adguard_family" not in probed_ids
    assert "yandex_family" not in probed_ids
    assert "yandex" not in probed_ids
    assert roll["selected"] is not None and roll["selected"]["id"] == "controld_free"

    # Soft bias must NEVER push a 550ms server ahead of a fast 40ms working server when clean servers fail
    async def _fake_probe_blocked_vs_slow(srv: dict[str, Any]) -> dict[str, Any]:
        sid = str(srv["id"])
        if sid == "cloudflare":
            return {"ok": True, "doh_ok": True, "rtt_ms": 40.0}
        if sid == "quad9":
            return {"ok": True, "doh_ok": True, "rtt_ms": 550.0}
        return {"ok": False, "doh_ok": False, "rtt_ms": None}

    roll_fast = asyncio.run(dns_orch.roll_base_dns(probe_fn=_fake_probe_blocked_vs_slow))
    assert roll_fast["selected"] is not None and roll_fast["selected"]["id"] == "cloudflare"

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )
    monkeypatch.setattr(backend.orchestrator.dns, "roll_base_dns", lambda *_a, **_kw: asyncio.sleep(0, result=roll))
    monkeypatch.setattr(
        backend.orchestrator.dns,
        "select_live_doh_server",
        lambda *_a, **_kw: asyncio.sleep(0, result=dict(roll["selected"])),
    )
    monkeypatch.setattr(backend, "flush_windows_dns_cache", lambda: {"ok": True, "output": "ok"})
    res = backend.roll_base_dns_sync()
    assert res["ok"] is True
    assert res["mode"] == "smartdns_split"
    assert res["selected"]["id"] == "controld_free"
    assert backend._cached_dns_pings["controld_free"]["ping_ms"] == 50.0
    assert backend._cached_dns_pings["quad9"]["ping_ms"] == 550.0
    assert backend._cached_dns_pings["google"]["alive"] is False
    snap = backend.get_status_snapshot()
    assert snap["active_dns_id"] == "comss_dns"
    assert snap["base_dns_id"] == "controld_free"


def test_auto_heal_promotes_stalled_nonweb_process_to_vpn_per_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "autovpn.sqlite"
    st, nk1 = _seed_storage(db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example/1",
            [
                {
                    "tag": "FI-Real",
                    "protocol": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "server": "198.51.100.10", "server_port": 443, "uuid": "u"},
                }
            ],
        )
        nk2 = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="OtherISP", gateway_mac="11:22:33:44:55:66"))
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )
    old_ts = (datetime.now(timezone.utc) - timedelta(seconds=12)).isoformat().replace("+00:00", "Z")
    fake_clash_conns = [
        {
            "id": "game-u1",
            "upload": 1500,
            "download": 0,
            "start": old_ts,
            "chains": ["direct"],
            "metadata": {"network": "tcp", "destinationIP": "198.51.100.70", "destinationPort": "6015", "processPath": r"C:\Games\AnyGame.exe"},
        },
        {
            "id": "game-u2",
            "upload": 1500,
            "download": 0,
            "start": old_ts,
            "chains": ["direct"],
            "metadata": {"network": "tcp", "destinationIP": "198.51.100.71", "destinationPort": "6016", "processPath": r"C:\Games\AnyGame.exe"},
        },
        {
            "id": "br-1",
            "upload": 1500,
            "download": 0,
            "start": old_ts,
            "chains": ["direct"],
            "metadata": {"network": "udp", "destinationIP": "198.51.100.72", "destinationPort": "3478", "processPath": r"C:\Browsers\chrome.exe"},
        },
    ]
    monkeypatch.setattr(backend, "_collect_processes_state", lambda: {"winws2": {"running": True}, "sing-box": {"running": True}})
    monkeypatch.setattr(backend.clash_api, "get_connections_sync", lambda: {"connections": fake_clash_conns})
    monkeypatch.setattr(orch_mod.RealtimeConnectionMonitor, "_read_inet_connections", staticmethod(lambda: []))
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: False)

    res = asyncio.run(backend.orchestrator.monitor.auto_heal_connections(backend, max_domains_per_tick=2))
    assert any(
        ev.get("layer") == "recommend" and ev.get("process") == "AnyGame.exe"
        for ev in res["events"]
    )
    assert any(a.get("process") == "AnyGame.exe" for a in backend.get_pending_bundle_alerts())

    # Manual acceptance promotes AnyGame.exe per-network; toggling removes & opts out
    backend.add_vpn_process("AnyGame.exe", net_key=nk1)
    st2 = Storage(db_path)
    try:
        assert backend.get_vpn_processes(st2, net_key=nk1) == ["AnyGame.exe"]
        assert backend.get_vpn_processes(st2, net_key=nk2) == []
    finally:
        st2.close()

    toggled = backend.toggle_vpn_process("AnyGame.exe")
    assert toggled["enabled"] is False
    assert toggled["vpn_processes"] == []
    res2 = asyncio.run(backend.orchestrator.monitor.auto_heal_connections(backend, max_domains_per_tick=2))
    assert not any(h.get("process") == "AnyGame.exe" for h in res2["healed"])


def test_auto_tune_all_sync_cleans_broken_state_and_picks_fast_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "autotune.sqlite"
    st, nk = _seed_storage(db_path)
    try:
        st.set_setting("active_dns_id", "stormycloud")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="discord.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                consecutive_fails=3,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="discord.gg",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="pinned.example",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                pinned=True,
                consecutive_fails=5,
            )
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "NL-Test",
                "subscription_id": "sub1",
                "cb_state": "open",
                "consecutive_fails": 4,
                "quarantined_until": "2099-01-01T00:00:00Z",
                "protocol_ok": False,
                "last_error": "protocol_block",
            }
        )
        st.save_subscription(
            "sub1",
            "https://sub.example/1",
            [
                {
                    "tag": "NL-Test",
                    "protocol": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "server": "198.51.100.10", "server_port": 443, "uuid": "u"},
                }
            ],
        )
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
    )
    fake_roll = {
        "selected": {
            "id": "dnssb",
            "name": "Dns.SB",
            "ip": "185.222.222.222",
            "category": "uncommon",
            "ping_ms": 22.0,
            "alive": True,
            "doh_ok": True,
        },
        "tested": 10,
        "alive": 5,
        "results": [],
        "all_results": [
            {
                "dns_id": "dnssb",
                "server": {"id": "dnssb", "name": "Dns.SB", "ip": "185.222.222.222", "category": "uncommon"},
                "ok": True,
                "doh_ok": True,
                "rtt_ms": 22.0,
            }
        ],
    }
    monkeypatch.setattr(backend.orchestrator.dns, "roll_base_dns", lambda *_a, **_kw: asyncio.sleep(0, result=fake_roll))
    monkeypatch.setattr(backend, "probe_all_vpn_nodes", lambda: [{"tag": "NL-Test", "alive": True, "is_placeholder": False}])
    monkeypatch.setattr(backend, "run_diag_sync", lambda **_kw: [{"domain": "discord.com", "protocol": "tls"}])
    monkeypatch.setattr(backend, "_reload_running_services", lambda **_kw: {})
    monkeypatch.setattr(backend, "flush_windows_dns_cache", lambda: {"ok": True, "output": "ok"})

    res = backend.auto_tune_all_sync()
    assert res["ok"] is True
    assert res["reset"]["stale_removed"] >= 1
    assert res["reset"]["failing_removed"] >= 1
    assert res["reset"]["vpn_reset"] == 1
    assert res["base_dns"]["id"] == "dnssb"
    assert res["vpn_alive"] == 1
    assert res["vpn_best"] == "NL-Test"

    st_after = Storage(db_path)
    try:
        assert st_after.get_setting("active_dns_id") == "dnssb"
        assert st_after.get_setting(f"base_dns_id:{nk}") == "dnssb"
        decs = {(d.domain, d.protocol): d for d in st_after.get_decisions(nk, active_only=False)}
        assert ("discord.com", Protocol.TLS) not in decs
        assert ("discord.gg", Protocol.TLS) not in decs
        assert ("pinned.example", Protocol.TLS) in decs
        health = st_after.get_vpn_node_health_map()
        assert health["NL-Test"]["cb_state"] == "closed"
        assert health["NL-Test"]["consecutive_fails"] == 0
    finally:
        st_after.close()


def test_reconcile_active_node_preserves_growing_rx_game_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    st, _nk = _seed_storage(tmp_path / "rx_guard.db")
    try:
        nodes = [
            {
                "tag": "NodeA",
                "display_name": "NodeA",
                "protocol": "vless",
                "server": "198.51.100.1",
                "server_port": 443,
                "region": "eu",
                "priority": 100,
                "enabled": True,
            },
            {
                "tag": "NodeB",
                "display_name": "NodeB",
                "protocol": "vless",
                "server": "198.51.100.2",
                "server_port": 443,
                "region": "eu",
                "priority": 100,
                "enabled": True,
            },
        ]
        st.save_subscription("s1", "https://sub.example/rx", nodes)
        st.set_vpn_selection_policy(mode="auto", sticky_ip=False)

        class _GrowingRxClash:
            def __init__(self) -> None:
                self.sel_now = "NodeA"
                self.select_calls: list[tuple[str, str]] = []
                self.closed_nodes: list[str] = []
                self.rx_sequence = [5000, 9500, 14000, 18500, 18500, 18500]
                self.rx_idx = 0

            async def get_proxies(self) -> dict[str, Any]:
                return {
                    "vpn-select": {"type": "Selector", "now": self.sel_now, "all": ["vpn-auto", "NodeA", "NodeB"]},
                    "vpn-auto": {"type": "URLTest", "now": "NodeB", "all": ["NodeA", "NodeB"]},
                    "NodeA": {"type": "SOCKS"},
                    "NodeB": {"type": "SOCKS"},
                }

            async def get_connections(self) -> dict[str, Any]:
                val = self.rx_sequence[min(self.rx_idx, len(self.rx_sequence) - 1)]
                self.rx_idx += 1
                return {"connections": [{"chains": ["NodeA", "vpn-select"], "upload": 4000, "download": val, "id": "r6-udp"}]}

            async def measure_node_delay(self, tag: str, **_kw: Any) -> dict[str, Any]:
                if tag == "NodeA":
                    return {"ok": False, "delay_ms": None, "error": "timeout"}
                return {"ok": True, "delay_ms": 40.0, "error": None}

            async def select_outbound(self, selector: str, target: str) -> bool:
                self.select_calls.append((selector, target))
                self.sel_now = target
                return True

            async def close_connections_by_node(self, tag: str) -> int:
                self.closed_nodes.append(tag)
                return 1

        async def _no_sleep(_sec: float) -> None:
            return None

        async def _fast_tcp_timeout(ip: str, port: int = 443, timeout: float = 1.0) -> TcpProbeResult:
            return TcpProbeResult(result="timeout", target_ip=ip)

        monkeypatch.setattr(orch_mod.asyncio, "sleep", _no_sleep)
        monkeypatch.setattr(orch_mod, "probe_tcp", _fast_tcp_timeout)
        orch = VpnLayerOrchestrator()
        clash = _GrowingRxClash()

        # Tick 1 (fails=1, RX growing 5000 -> 9500): keep live match node untouched
        res1 = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res1["ok"] is True
        assert res1["selected"] == "NodeA"
        assert clash.select_calls == []
        assert clash.closed_nodes == []

        # Tick 2 (fails=2, RX still growing 14000 -> 18500): switch new connections away from NodeA, DO NOT kill NodeA sockets
        res2 = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=False))  # type: ignore[arg-type]
        assert res2["selected"] == "NodeB"
        assert clash.select_calls in ([("vpn-select", "vpn-auto")], [("vpn-select", "NodeB")])
        assert clash.closed_nodes == []

        # Tick 3 (NodeA frozen at 18500 -> 18500 and failing): failover closes dead NodeA sockets
        clash.sel_now = "NodeA"
        clash.select_calls.clear()
        res3 = asyncio.run(
            orch.reconcile_active_node(
                st,
                nodes,
                clash_client=clash,  # type: ignore[arg-type]
                force=False,
                failover_cooldown_sec=0.0,
                control_host_check_fn=lambda timeout=1.5: asyncio.sleep(0, result=True),
            )
        )
        assert res3["selected"] == "NodeB"
        assert clash.closed_nodes == ["NodeA"]
    finally:
        st.close()


def test_active_working_connections_detects_running_game_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running game executable (e.g. PathOfExileSteam.exe) guards reloads even with zero Clash connections."""
    db_path = tmp_path / "poe_guard.db"
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir(parents=True, exist_ok=True)
    sb_cfg = configs_dir / "sing-box.json"
    sb_cfg.write_text('{"route":{"rules":[]}}', encoding="utf-8")

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=configs_dir,
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    backend._last_singbox_hash = "old-sb-hash"
    backend._last_singbox_reload_ts = 0.0
    monkeypatch.setattr(backend, "_collect_processes_state", lambda: {"sing-box": {"running": True, "pid": 999}})
    monkeypatch.setattr(backend.clash_api, "get_connections_sync", lambda: {"connections": []})

    fake_procs = [
        SimpleNamespace(info={"name": "steam.exe"}),
        SimpleNamespace(info={"name": "PathOfExileSteam.exe"}),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda _attrs=None: fake_procs)

    active = backend._active_working_connections(service="sing-box")
    assert [c["process"] for c in active] == ["pathofexilesteam.exe"]

    reloaded = 0
    monkeypatch.setattr(backend, "reload_singbox", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not reload")))
    monkeypatch.setattr(
        backend,
        "trigger_apply_configs",
        lambda **_kw: {"singbox_config": str(sb_cfg), "singbox_valid": True, "xray_config": "", "xray_bridge_count": 0},
    )
    res = backend.reload_singbox_if_changed(min_interval_sec=0.0, defer_if_active=True, reason="auto_demotion")
    assert res["deferred"] is True
    assert res["reloaded"] is False
    assert backend._pending_singbox_reload is True
    assert reloaded == 0






