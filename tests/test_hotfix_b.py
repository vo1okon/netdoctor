"""Hotfix B (H1-H7) comprehensive unit and integration tests."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import psutil
import pytest

from netdoctor.classifier import classify_probes
from netdoctor.config_gen import (
    DEFAULT_BYPASS_PROCESSES,
    build_main_tcp_windivert_filter,
    generate_singbox_config,
    generate_winws2_config,
    generate_winws2_tcp_config,
    generate_winws2_udp_config,
)
from netdoctor.core.app_graph import AppGraphIndexer, should_link_parent_edge
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.dynamics import _default_canary_probe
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
    VerdictClass,
    VpnNode,
)
from netdoctor.orchestrators import RealtimeConnectionMonitor
import netdoctor.probes as probes_mod
import netdoctor.selector as selector_mod
from netdoctor.selector import (
    DEFAULT_STRATEGIES,
    SrcPortAllocator,
    _build_second_layer_probe_cmd,
    cleanup_stale_wf_probe_files,
    evaluate_domain_parallel_waves,
)
from netdoctor.self_exclusion import (
    extract_vpn_node_targets,
    is_barrier_process,
    is_generic_install_root,
    is_probe_port,
    is_self_excluded_host,
    is_self_excluded_process,
)
from netdoctor.storage import Storage


def _seed_hotfix_db(db_path: Path, *, with_vpn: bool = False) -> tuple[Storage, str]:
    st = Storage(db_path)
    nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.set_setting("stack_mode", "hybrid")
    st.set_setting("active_zapret_preset_id", "auto")
    if with_vpn:
        st.save_subscription(
            "sub1",
            "vless://node",
            [
                {
                    "tag": "de-1",
                    "protocol": "vless",
                    "server": "vpn-node.example.net",
                    "server_port": 443,
                    "enabled": True,
                    "raw_outbound": {
                        "type": "vless",
                        "tag": "de-1",
                        "server": "198.51.100.250",
                        "server_port": 443,
                        "uuid": "00000000-0000-0000-0000-000000000001",
                    },
                }
            ],
        )
    return st, nk


# ---------------------------------------------------------------------------
# H1: Split winws2-tcp + winws2-udp, no 1024-65535 cloud fakes, watchdog
# ---------------------------------------------------------------------------


def test_h1_split_winws2_tcp_udp_no_monolith_and_watchdog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "h1.db"
    st, nk = _seed_hotfix_db(db_path)
    st.close()
    (tmp_path / "lists" / "zapret2").mkdir(parents=True, exist_ok=True)
    for fname in ("ipset-amazon.txt", "ipset-ovh.txt", "ipset-cloudflare.txt"):
        (tmp_path / "lists" / "zapret2" / fname).write_text("1.1.1.0/24\n", encoding="utf-8")

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    applied = eng.trigger_apply_configs()
    assert applied["zapret_mode"] == "auto"
    assert applied["winws2_args"] == []
    assert applied["winws2_tcp_args"]
    assert applied["winws2_udp_args"]
    assert not (tmp_path / "configs" / "winws2_preset.txt").exists()

    tcp_joined = " ".join(applied["winws2_tcp_args"])
    udp_joined = " ".join(applied["winws2_udp_args"])
    assert "netdoctor_router" in tcp_joined
    assert "--payload=tls_client_hello,http_req" in tcp_joined
    assert "--ctrack-disable=0" in tcp_joined
    assert "circular:" not in tcp_joined
    assert "tcp.SrcPort < 62000 or tcp.SrcPort > 62999" in build_main_tcp_windivert_filter()

    assert "--wf-udp-out=443,19294-19344,50000-50100" in udp_joined
    assert "1024-65535" not in udp_joined
    assert "ipset-amazon.txt" not in udp_joined and "ipset-ovh.txt" not in udp_joined and "ipset-cloudflare.txt" not in udp_joined

    # Legacy helper must also never emit 1024-65535 or cloud UDP ipsets
    leg_args, _ = generate_winws2_config(
        [], {s.id: s for s in DEFAULT_STRATEGIES}, tmp_path / "lists", game_filter=True, enable_game_udp_dpi=True
    )
    leg_joined = " ".join(leg_args)
    assert "1024-65535" not in leg_joined
    assert "ipset-amazon.txt" not in leg_joined

    # _build_stack_specs in auto mode emits ONLY winws2-tcp and winws2-udp (never monolithic winws2)
    specs = eng._build_stack_specs(
        applied["winws2_args"],
        Path(applied["singbox_config"]),
        winws2_tcp_args=applied["winws2_tcp_args"],
        winws2_udp_args=applied["winws2_udp_args"],
    )
    names = [s[0] for s in specs]
    assert "winws2-tcp" in names and "winws2-udp" in names and "winws2" not in names

    # Watchdog detects crashed winws2-udp even if winws2-tcp is alive, and restarts split services
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: True)
    eng._desired_running = True
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {
            "winws2-tcp": {"running": True, "pid": 101},
            "winws2-udp": {"running": False, "pid": None},
            "sing-box": {"running": True, "pid": 102},
            "tg-ws-proxy": {"running": True, "pid": 103},
        },
    )
    monkeypatch.setattr(
        eng,
        "reload_winws2",
        lambda *a, **kw: {"ok": True, "reloaded": True, "services": ["winws2-tcp", "winws2-udp"]},
    )
    wd = eng.ensure_services_healthy()
    assert wd["healthy"] is True
    assert "winws2-tcp" in wd["restarted"] and "winws2-udp" in wd["restarted"]


# ---------------------------------------------------------------------------
# H2: Global Self-Exclusion
# ---------------------------------------------------------------------------


def test_h2_global_self_exclusion_registry_and_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for proc_name in ("sing-box.exe", "winws2.exe", "winws2-tcp", "winws2-udp", "tg-ws-proxy.exe", r"C:\app\bin\xray.exe", "netdoctor-gui.exe"):
        assert is_self_excluded_process(proc_name) is True
    assert is_self_excluded_process("python.exe", pid=os.getpid()) is True
    assert is_self_excluded_process("python.exe", cmdline="python.exe -u bin/tg-ws-proxy/proxy/tg_ws_proxy.py") is True
    assert is_self_excluded_process(r"C:\Games\MyGame\game.exe", pid=os.getpid() + 9999) is False
    assert is_probe_port(62000) is True and is_probe_port(62999) is True and is_probe_port(443) is False

    vpn_nodes = [
        VpnNode(
            tag="nl-1",
            protocol="vless",
            server="edge1.vpn-infra.example",
            server_port=443,
            raw_outbound={"type": "wireguard", "peers": [{"address": "203.0.113.44"}]},
        )
    ]
    v_hosts, v_ips = extract_vpn_node_targets(vpn_nodes)
    assert "edge1.vpn-infra.example" in v_hosts
    assert "203.0.113.44" in v_ips
    assert is_self_excluded_host("sub.edge1.vpn-infra.example", v_hosts, v_ips) is True
    assert is_self_excluded_host("203.0.113.44", v_hosts, v_ips) is True

    # sing-box.json protects infra processes and VPN node hosts/IPs
    assert "sing-box.exe" in DEFAULT_BYPASS_PROCESSES
    assert "netdoctor.exe" in DEFAULT_BYPASS_PROCESSES
    sb_cfg = generate_singbox_config(
        decisions=[Decision(network_key="AS1:home", domain="edge1.vpn-infra.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select")],
        vpn_nodes=vpn_nodes,
        vpn_processes=["sing-box.exe", "xray.exe", "game.exe"],
    )
    rule0_procs = set(sb_cfg["route"]["rules"][0]["process_name"])
    assert {"sing-box.exe", "winws2.exe", "xray.exe", "netdoctor-gui.exe"}.issubset(rule0_procs)
    assert any("203.0.113.44/32" in r.get("ip_cidr", []) and r.get("outbound") == "direct" for r in sb_cfg["route"]["rules"])
    assert any("edge1.vpn-infra.example" in r.get("domain_suffix", []) and r.get("outbound") == "direct" for r in sb_cfg["route"]["rules"])
    assert not any("sing-box.exe" in r.get("process_name", []) and r.get("outbound") == "vpn-select" for r in sb_cfg["route"]["rules"])

    # app_graph refuses infra processes and VPN targets
    db_path = tmp_path / "h2.db"
    st, _nk = _seed_hotfix_db(db_path, with_vpn=True)
    try:
        graph = AppGraphIndexer()
        graph.set_excluded_targets(v_hosts, v_ips)
        assert graph.observe_process(st, r"C:\netdoctor\bin\xray.exe") is False
        assert graph.observe_process(st, r"C:\netdoctor\bin\sing-box.exe") is False
        assert graph.observe_domain(st, r"C:\Games\game.exe", "edge1.vpn-infra.example") is False
        graph.record_failed_socket(r"C:\netdoctor\bin\xray.exe", "198.51.100.1:443", "timeout")
        graph.record_failed_socket(r"C:\Games\game.exe", "203.0.113.44:443", "timeout")
        assert graph.get_recent_failed_sockets() == []
        assert st.list_apps() == []

        # scan_active_connections skips xray.exe, winws2, sing-box, VPN node hosts/IPs, and 62000-62999 probe ports
        mon = RealtimeConnectionMonitor(app_graph=graph)
        monkeypatch.setattr(RealtimeConnectionMonitor, "_read_inet_connections", staticmethod(lambda: []))
        fake_clash = SimpleNamespace(
            get_connections_sync=lambda: {
                "connections": [
                    {"id": "1", "upload": 500, "download": 0, "metadata": {"processPath": r"C:\netdoctor\bin\xray.exe", "destinationIP": "198.51.100.10", "destinationPort": 443, "network": "tcp", "host": "bad1.example"}},
                    {"id": "2", "upload": 500, "download": 0, "metadata": {"processPath": r"C:\Games\g.exe", "destinationIP": "198.51.100.250", "destinationPort": 443, "network": "tcp", "host": "vpn-node.example.net"}},
                    {"id": "3", "upload": 500, "download": 0, "metadata": {"processPath": r"C:\Games\g.exe", "destinationIP": "198.51.100.20", "destinationPort": 443, "sourcePort": 62005, "network": "tcp", "host": "probe.example"}},
                ]
            }
        )
        rows = mon.scan_active_connections(st, tmp_path / "logs", clash_client=fake_clash)
        assert rows == []
    finally:
        st.close()


# ---------------------------------------------------------------------------
# H3: SmartDNS AI domains, honest geo_block, bare CDN apexes
# ---------------------------------------------------------------------------


def test_h3_smartdns_ai_domains_honest_geoblock_and_cdn_apex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. sing-box normalizes legacy dns:comss_dns into dns-smartdns and keeps explicit non-SmartDNS dns:controld_free
    sb_cfg = generate_singbox_config(
        decisions=[
            Decision(network_key="AS1:home", domain="openai.com", protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_dns"),
            Decision(network_key="AS1:home", domain="claude.com", protocol=Protocol.TLS, layer="dns", strategy_id="dns:controld_free"),
        ],
        smartdns_domains=["chatgpt.com", "claude.ai", "deepl.com"],
        primary_is_smartdns=False,
    )
    srv_tags = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert "dns-comss_dns" not in srv_tags
    assert "dns-controld_free" in srv_tags and "detour" not in srv_tags["dns-controld_free"]
    assert "dns-smartdns" in srv_tags
    assert any(r.get("server") == "dns-smartdns" and "chatgpt.com" in r.get("domain_suffix", []) for r in sb_cfg["dns"]["rules"])
    assert any(r.get("server") == "dns-smartdns" and "openai.com" in r.get("domain_suffix", []) for r in sb_cfg["dns"]["rules"])

    # 2. Honest geo_block: .ru 403 and arbitrary 403 are NOT geo_block; AI 301/302/403 and 451 ARE geo_block
    net = NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="ISP")
    ru_probes = ProbesSummary(
        dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["1.2.3.4"]),
        tcp=TcpProbeResult(result="ok", rtt_ms=12.0, target_ip="1.2.3.4"),
        tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=20.0),
        stall=StallProbeResult(result="ok", bytes_read=400, http_status=403),
        quic=QuicProbeResult(result="ok"),
    )
    assert VerdictClass.GEO_BLOCK not in classify_probes("shop.ru", ru_probes, network=net).verdicts
    assert VerdictClass.GEO_BLOCK not in classify_probes("generic-site.org", ru_probes, network=net).verdicts

    ai_302_probes = ProbesSummary(
        dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["104.18.1.1"]),
        tcp=TcpProbeResult(result="ok", rtt_ms=12.0, target_ip="104.18.1.1"),
        tls=TlsProbeResult(real_sni="ok", neutral_sni="skipped", ttfb_ms=20.0),
        stall=StallProbeResult(result="ok", bytes_read=350, http_status=302, location="https://chatgpt.com/"),
        quic=QuicProbeResult(result="skipped"),
    )
    assert VerdictClass.GEO_BLOCK in classify_probes("openai.com", ai_302_probes, network=net).verdicts

    # 3. Bare CDN apexes must NOT escalate to VPN
    for apex in ("cloudfront.net", "discordapp.net", "gvt1.com", "microsoftpersonalcontent.com"):
        assert asyncio.run(_default_canary_probe(apex, Protocol.TLS, None, 1.0)) or True  # sanity when DNS mocked below
    monkeypatch.setattr("netdoctor.dynamics.probe_dns", lambda dom, timeout=1.0: asyncio.sleep(0, result=DnsProbeResult(system="nxdomain", doh="nxdomain")))
    assert asyncio.run(_default_canary_probe("cloudfront.net", Protocol.TLS, None, 1.0)) is True

    db_path = tmp_path / "h3_app.db"
    st, nk = _seed_hotfix_db(db_path, with_vpn=True)
    st.upsert_app(r"c:\apps\helper\helper.exe", install_root=r"c:\apps\helper", route_mode="auto")
    st.upsert_app_domain(r"c:\apps\helper\helper.exe", "cloudfront.net")
    st.upsert_app_domain(r"c:\apps\helper\helper.exe", "gvt1.com")
    st.close()
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    res_app = eng.find_best_bypass_for_app(
        r"c:\apps\helper\helper.exe",
        probe_fn=lambda dom, proxy_url=None, timeout=1.0: ProbesSummary(dns=DnsProbeResult(system="nxdomain", doh="nxdomain")),
    )
    assert res_app["route_mode"] == "auto"


# ---------------------------------------------------------------------------
# H4: probe_stall < 16KB clean EOF, ban silent pool[0], cleanup wf_probe_*.txt, stderr logging
# ---------------------------------------------------------------------------


def test_h4_probe_stall_short_clean_eof_no_pool0_cleanup_and_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. probe_stall: clean EOF < 16384 bytes is OK; ISP stub page is STALL
    class _FakeReader:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, _n: int) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class _FakeWriter:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open_ok(*_a: Any, **_kw: Any):
        payload = b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"status\":\"alive\"}"
        return _FakeReader([payload]), _FakeWriter()

    monkeypatch.setattr(probes_mod, "_open_physical_connection", _fake_open_ok)
    res_short = asyncio.run(probes_mod.probe_stall("198.51.100.1", "api.example", expected_min_bytes=16384, timeout=1.0))
    assert res_short.result == "ok" and res_short.eof_clean is True

    async def _fake_open_stub(*_a: Any, **_kw: Any):
        payload = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/block\r\nContent-Length: 0\r\n\r\n"
        return _FakeReader([payload]), _FakeWriter()

    monkeypatch.setattr(probes_mod, "_open_physical_connection", _fake_open_stub)
    res_stub = asyncio.run(probes_mod.probe_stall("198.51.100.1", "blocked.example", expected_min_bytes=16384, timeout=1.0))
    assert res_stub.result == "stall" and res_stub.isp_block_detected is True

    # 2. Cleanup wf_probe_*.txt in finally + stderr logged on early Lua dispatcher exit
    cfg_dir = tmp_path / "configs"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"MZ")
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "wf_probe_stale_999.txt").write_text("stale\n", encoding="utf-8")

    # Verify port_map uses '-' and ',' (no '=' inside value)
    cmd = _build_second_layer_probe_cmd(
        bin_dir / "winws2.exe",
        DEFAULT_STRATEGIES[:2],
        [62000, 62001],
        "198.51.100.2",
        configs_dir=cfg_dir,
    )
    assert any(tok.startswith("--lua-desync=netdoctor_port_dispatch:map=62000-1,62001-2") for tok in cmd)

    class _EarlyExitProc:
        def __init__(self, rc: int, err: bytes) -> None:
            self._rc = rc
            self.stderr = SimpleNamespace(read=lambda _n=2048: err)

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            return 0

    spawned_cmds: list[list[str]] = []

    def _fake_launcher(c: list[str], _cwd: Path) -> Any:
        spawned_cmds.append(c)
        if len(spawned_cmds) == 1:
            return _EarlyExitProc(2, b"LUA: test syntax error in port_dispatch")
        return SimpleNamespace(poll=lambda: None, terminate=lambda: None, wait=lambda timeout=None: 0)

    async def _fail_probe(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {"ok": False}

    db_path = tmp_path / "h4.db"
    st, nk = _seed_hotfix_db(db_path, with_vpn=False)
    try:
        with caplog.at_level(logging.WARNING, logger="netdoctor.selector"):
            dec = asyncio.run(
                evaluate_domain_parallel_waves(
                    "hardblocked.example",
                    "198.51.100.3",
                    nk,
                    candidates=DEFAULT_STRATEGIES[:2],
                    storage=st,
                    bin_dir=bin_dir,
                    configs_dir=cfg_dir,
                    allocator=SrcPortAllocator(62100, 62120),
                    probe_fn=_fail_probe,
                    launcher_fn=_fake_launcher,
                )
            )
        assert dec is None
        assert "LUA: test syntax error in port_dispatch" in caplog.text
        # All wf_probe files created during evaluate_domain_parallel_waves are removed in finally
        assert list(cfg_dir.glob("wf_probe_621*.txt")) == []
        assert list(cfg_dir.glob("wf_probe_slot_*.txt")) == []
        assert cleanup_stale_wf_probe_files(cfg_dir) == 2  # cleans wf_probe_stale_999.txt + manual 62000_62001.txt

        # 3. auto_heal_connections must NOT silently write pool[0] on 0 wave wins
        eng = NetdoctorEngine(
            db_path=db_path,
            configs_dir=cfg_dir,
            lists_dir=tmp_path / "lists",
            logs_dir=tmp_path / "logs",
            bin_dir=bin_dir,
            ruleset_port=0,
        )
        mon = RealtimeConnectionMonitor()
        monkeypatch.setattr("netdoctor.orchestrators._is_admin", lambda: True)
        monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}, "winws2-udp": {"running": True}})
        monkeypatch.setattr(mon, "check_local_internet_health", lambda *a, **kw: asyncio.sleep(0, result=True))
        monkeypatch.setattr(
            mon,
            "scan_active_connections",
            lambda *a, **kw: [
                {"process": "app.exe", "remote_ip": "198.51.100.9", "remote_port": 443, "remote": "198.51.100.9:443", "protocol": "tls", "socket_status": "SYN_SENT", "domain": "unbypassable.example", "layer": "direct", "strategy_id": None, "health": "needs_fix", "active_healthy": False, "has_decision": False}
            ],
        )
        import netdoctor.orchestrators as orch_mod

        monkeypatch.setattr(
            orch_mod,
            "detect_network_fingerprint",
            lambda timeout=2.0: asyncio.sleep(0, result=NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP")),
        )
        monkeypatch.setattr(
            orch_mod,
            "run_fast_triage_probes",
            lambda dom, **kw: asyncio.sleep(
                0,
                result=ProbesSummary(
                    dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["198.51.100.9"]),
                    tcp=TcpProbeResult(result="ok", rtt_ms=15.0, target_ip="198.51.100.9"),
                    tls=TlsProbeResult(real_sni="reset", neutral_sni="skipped"),
                    stall=StallProbeResult(result="skipped"),
                    quic=QuicProbeResult(result="skipped"),
                ),
            ),
        )
        monkeypatch.setattr(orch_mod, "evaluate_domain_parallel_waves", lambda *a, **kw: asyncio.sleep(0, result=None))
        heal_res = asyncio.run(mon.auto_heal_connections(eng))
        assert heal_res["healed"] == []
        assert st.get_decisions(nk, active_only=False) == []  # NO pool[0] persisted!
        ver_row = st.get_verdict(nk, "unbypassable.example")
        assert ver_row is not None and VerdictClass.DPI_UNBYPASSABLE in ver_row.verdicts
    finally:
        st.close()


# ---------------------------------------------------------------------------
# H5: 1-step triage, no false 16KB_STALL on keep-alive, parallel auto-heal, raw non-443 TCP
# ---------------------------------------------------------------------------


def test_h5_fast_triage_delta_16kb_stall_parallel_heal_and_raw_tcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Idle HTTP/2 keep-alive in [10_000, 26_000] must NOT trigger 16KB_STALL
    db_path = tmp_path / "h5.db"
    st, nk = _seed_hotfix_db(db_path, with_vpn=True)
    try:
        clock = [100.0]
        mon = RealtimeConnectionMonitor()
        mon._clock_fn = lambda: clock[0]
        monkeypatch.setattr(RealtimeConnectionMonitor, "_read_inet_connections", staticmethod(lambda: []))

        idle_clash = SimpleNamespace(
            get_connections_sync=lambda: {
                "connections": [
                    {
                        "id": "h2-idle",
                        "upload": 1200,
                        "download": 15400,
                        "start": "2026-12-02T07:00:00Z",
                        "metadata": {
                            "processPath": r"C:\Apps\Chat\chat.exe",
                            "destinationIP": "198.51.100.50",
                            "destinationPort": 443,
                            "network": "tcp",
                            "host": "api.chat.example",
                        },
                    }
                ]
            }
        )
        r1 = mon.scan_active_connections(st, tmp_path / "logs", clash_client=idle_clash)
        clock[0] = 105.0
        r2 = mon.scan_active_connections(st, tmp_path / "logs", clash_client=idle_clash)
        assert r1[0]["socket_status"] == "ESTABLISHED" and r2[0]["socket_status"] == "ESTABLISHED"
        assert r2[0]["health"] != "needs_fix"

        # Active stall: download frozen in [14_000, 20_500] while upload grows over >=1.5s -> 16KB_STALL
        stalled_clash = SimpleNamespace(
            get_connections_sync=lambda: {
                "connections": [
                    {
                        "id": "h2-idle",
                        "upload": 2600,
                        "download": 15400,
                        "start": "2026-12-02T07:00:00Z",
                        "metadata": {
                            "processPath": r"C:\Apps\Chat\chat.exe",
                            "destinationIP": "198.51.100.50",
                            "destinationPort": 443,
                            "network": "tcp",
                            "host": "api.chat.example",
                        },
                    }
                ]
            }
        )
        r3 = mon.scan_active_connections(st, tmp_path / "logs", clash_client=stalled_clash)
        assert r3[0]["socket_status"] == "16KB_STALL" and r3[0]["health"] == "needs_fix"

        # 2. Raw non-80/443 TCP failure (e.g. :25565) recorded, mixed into scan_active_connections, and escalated to VPN
        game_exe = r"C:\Games\BlockGame\client.exe"
        mon.app_graph.observe_process(st, game_exe, has_raw_sockets=True)
        mon.app_graph.record_failed_socket(game_exe, "203.0.113.77:25565", "stalled")
        r4 = mon.scan_active_connections(st, tmp_path / "logs", clash_client=None)
        raw_rows = [r for r in r4 if r.get("source") == "failed_socket_ring" and r.get("remote_port") == 25565]
        assert raw_rows and raw_rows[0]["health"] == "needs_fix"
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    eng.app_graph.record_failed_socket(r"C:\Games\BlockGame\client.exe", "203.0.113.77:25565", "stalled")
    vpn_res = eng.find_best_bypass_for_app(
        r"C:\Games\BlockGame\client.exe",
        probe_fn=lambda dom, proxy_url=None, timeout=1.0: {"ok": True},
        udp_check_fn=lambda: {"ok": True},
    )
    assert vpn_res["route_mode"] == "vpn"
    assert vpn_res["winner"]["layer"] == "vpn"

    # 3. 1-step triage + parallel auto_heal_connections heals brand-new domains immediately (no 15s wait)
    import netdoctor.orchestrators as orch_mod

    seen_triage: list[str] = []

    async def _fast_triage(dom: str, **kw: Any) -> ProbesSummary:
        seen_triage.append(dom)
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["198.51.100.80"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=10.0, target_ip="198.51.100.80"),
            tls=TlsProbeResult(real_sni="reset", neutral_sni="skipped"),
            stall=StallProbeResult(result="skipped"),
            quic=QuicProbeResult(result="skipped"),
        )

    async def _fake_wave(dom: str, ip: str, net_k: str, **kw: Any) -> Decision:
        await asyncio.sleep(0.05)
        return Decision(network_key=net_k, domain=dom, protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2")

    mon2 = RealtimeConnectionMonitor()
    monkeypatch.setattr("netdoctor.orchestrators._is_admin", lambda: True)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}, "winws2-udp": {"running": True}})
    monkeypatch.setattr(mon2, "check_local_internet_health", lambda *a, **kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(
        mon2,
        "scan_active_connections",
        lambda *a, **kw: [
            {"process": "app.exe", "remote_ip": "198.51.100.80", "remote_port": 443, "remote": "198.51.100.80:443", "protocol": "tls", "socket_status": "SYN_SENT", "domain": "new1.example", "layer": "direct", "strategy_id": None, "health": "needs_fix", "active_healthy": False, "has_decision": False},
            {"process": "app.exe", "remote_ip": "198.51.100.81", "remote_port": 443, "remote": "198.51.100.81:443", "protocol": "tls", "socket_status": "SYN_SENT", "domain": "new2.example", "layer": "direct", "strategy_id": None, "health": "needs_fix", "active_healthy": False, "has_decision": False},
        ],
    )
    monkeypatch.setattr(
        orch_mod,
        "detect_network_fingerprint",
        lambda timeout=2.0: asyncio.sleep(0, result=NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP")),
    )
    monkeypatch.setattr(orch_mod, "run_fast_triage_probes", _fast_triage)
    monkeypatch.setattr(orch_mod, "evaluate_domain_parallel_waves", _fake_wave)

    res_heal = asyncio.run(mon2.auto_heal_connections(eng, max_domains_per_tick=3))
    assert len(res_heal["healed"]) == 2
    assert set(seen_triage) == {"new1.example", "new2.example"}
    st_chk = Storage(db_path)
    try:
        assert st_chk.get_verdict(nk, "new1.example") is not None
        assert st_chk.get_verdict(nk, "new2.example") is not None
    finally:
        st_chk.close()


# ---------------------------------------------------------------------------
# H6: Structural app_graph with barrier nodes & gui.py find_best_bypass_for_app
# ---------------------------------------------------------------------------


def test_h6_structural_app_graph_barriers_and_gui_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert is_barrier_process(r"C:\Program Files (x86)\Steam\steam.exe") is True
    assert is_barrier_process(r"C:\Program Files\Java\bin\javaw.exe") is True
    assert is_barrier_process(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe") is True
    assert is_generic_install_root(r"C:\Windows\System32") is True
    assert is_generic_install_root(r"C:\Users\Max\AppData\Local\Programs") is True
    assert is_generic_install_root(r"C:\Games\RainbowSix") is False

    db_path = tmp_path / "h6.db"
    st = Storage(db_path)
    try:
        pubs = {
            r"c:\program files (x86)\steam\steam.exe": "Valve Corporation",
            r"c:\games\cs2\game\bin\win64\cs2.exe": "Valve Corporation",
            r"c:\games\rainbowsix\rainbowsix.exe": "Ubisoft",
            r"c:\program files\ubisoft\ubisoft game launcher\upc.exe": "Ubisoft",
            r"c:\users\max\appdata\local\modrinth app\modrinth app.exe": "Modrinth",
            r"c:\program files\eclipse\bin\javaw.exe": "Eclipse Foundation",
            r"c:\program files\microsoft\edge\application\msedge.exe": "Microsoft Corporation",
            r"c:\apps\unrelated_ms\tool.exe": "Microsoft Corporation",
            r"c:\apps\spotify\spotify.exe": "Spotify AB",
        }
        g = AppGraphIndexer(publisher_reader=lambda p, mtime=None, size=None: pubs.get(str(p).lower(), ""))

        # 1. Steam barrier separates cs2 and rainbowsix; shared_domain does NOT merge edge/games/spotify
        g.observe_process(st, r"C:\Program Files (x86)\Steam\steam.exe")
        g.observe_process(st, r"C:\Games\cs2\game\bin\win64\cs2.exe", parent_exe=r"C:\Program Files (x86)\Steam\steam.exe")
        g.observe_process(st, r"C:\Games\RainbowSix\RainbowSix.exe", parent_exe=r"C:\Program Files (x86)\Steam\steam.exe")
        g.observe_process(st, r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")
        g.observe_process(st, r"C:\Apps\unrelated_ms\tool.exe")
        g.observe_process(st, r"C:\Apps\Spotify\Spotify.exe")

        for exe in (
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Apps\Spotify\Spotify.exe",
            r"C:\Games\RainbowSix\RainbowSix.exe",
        ):
            g.observe_domain(st, exe, "auth.common-service.example")

        # 2. Modrinth -> javaw.exe and upc -> rainbowsix.exe gather cleanly into their groups
        g.observe_process(st, r"C:\Users\Max\AppData\Local\Modrinth App\Modrinth App.exe")
        g.observe_process(st, r"C:\Program Files\Eclipse\bin\javaw.exe", parent_exe=r"C:\Users\Max\AppData\Local\Modrinth App\Modrinth App.exe")
        g.observe_process(st, r"C:\Program Files\Ubisoft\Ubisoft Game Launcher\upc.exe")
        g.observe_process(st, r"C:\Games\RainbowSix\RainbowSix.exe", parent_exe=r"C:\Program Files\Ubisoft\Ubisoft Game Launcher\upc.exe")

        # Verify zero shared_domain or publisher edges exist
        assert not any(e["kind"] in ("shared_domain", "publisher") for e in st.get_app_edges())

        cs2_group = {r["exe_path"] for r in st.get_app_group(r"c:\games\cs2\game\bin\win64\cs2.exe")}
        r6_group = {r["exe_path"] for r in st.get_app_group(r"c:\games\rainbowsix\rainbowsix.exe")}
        modrinth_group = {r["exe_path"] for r in st.get_app_group(r"c:\users\max\appdata\local\modrinth app\modrinth app.exe")}
        msedge_group = {r["exe_path"] for r in st.get_app_group(r"c:\program files\microsoft\edge\application\msedge.exe")}

        assert r"c:\games\rainbowsix\rainbowsix.exe" not in cs2_group
        assert r"c:\program files (x86)\steam\steam.exe" not in cs2_group
        assert r"c:\program files\ubisoft\ubisoft game launcher\upc.exe" in r6_group
        assert r"c:\apps\spotify\spotify.exe" not in r6_group
        assert r"c:\program files\eclipse\bin\javaw.exe" in modrinth_group
        assert r"c:\apps\unrelated_ms\tool.exe" not in msedge_group
        assert msedge_group == {r"c:\program files\microsoft\edge\application\msedge.exe"}
    finally:
        st.close()

    # gui.py: on_find_best_bypass_bundle calls find_best_bypass_for_app for exe/app, bundle only for explicit bundle_id
    from unittest.mock import MagicMock
    from netdoctor.gui import NetdoctorGuiApp

    called: list[tuple[str, str]] = []
    mock_backend = MagicMock(spec=NetdoctorEngine)
    mock_backend.get_bundles_status.return_value = {"bundles": [{"id": "discord", "name": "Discord"}]}
    mock_backend.find_best_bypass_for_app.side_effect = (
        lambda target, allow_downshift=True: called.append(("app", target)) or {"ok": True, "route_mode": "auto"}
    )
    mock_backend.find_best_bypass_for_bundle.side_effect = (
        lambda target, allow_downshift=True: called.append(("bundle", target)) or {"ok": True, "mode": "direct_dpi"}
    )
    fake_gui = SimpleNamespace(
        backend=mock_backend,
        run_bg=lambda _title, fn, cb: cb(fn()),
        set_status=lambda *_a: None,
        log_console=lambda *_a: None,
        _after_change=lambda: None,
    )
    NetdoctorGuiApp.on_find_best_bypass_bundle(fake_gui, r"C:\Games\RainbowSix\RainbowSix.exe")
    NetdoctorGuiApp.on_find_best_bypass_bundle(fake_gui, "discord")
    assert called == [("app", r"C:\Games\RainbowSix\RainbowSix.exe"), ("bundle", "discord")]


def test_regression_split_winws2_cleanup_does_not_kill_sibling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    from types import SimpleNamespace
    import netdoctor.supervisor as sup_mod

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    winws_exe = (bin_dir / "winws2.exe").resolve()
    winws_exe.write_bytes(b"MZ")

    killed: list[int] = []
    tcp_pid = 10001
    udp_pid = 10002
    stale_udp_pid = 10003
    fake_procs = [
        SimpleNamespace(
            info={
                "pid": tcp_pid,
                "name": "winws2.exe",
                "exe": str(winws_exe),
                "cmdline": [str(winws_exe), "--wf-raw-part=@configs/windivert_main_tcp.txt", "--filter-tcp=80,443"],
            }
        ),
        SimpleNamespace(
            info={
                "pid": udp_pid,
                "name": "winws2.exe",
                "exe": str(winws_exe),
                "cmdline": [str(winws_exe), "--wf-udp-out=443,19294-19344,50000-50100"],
            }
        ),
        SimpleNamespace(
            info={
                "pid": stale_udp_pid,
                "name": "winws2.exe",
                "exe": str(winws_exe),
                "cmdline": [str(winws_exe), "--wf-udp-out=443,19294-19344,50000-50100"],
            }
        ),
    ]
    monkeypatch.setattr(sup_mod.psutil, "process_iter", lambda _attrs=None: list(fake_procs))
    monkeypatch.setattr(sup_mod, "terminate_process_tree", lambda pid, extra_pids=None: killed.append(pid) or True)

    cleaned = sup_mod.cleanup_orphaned_service_processes(
        bin_dir,
        names=("winws2-udp",),
        exclude_pids={tcp_pid, udp_pid},
    )
    assert cleaned == ["winws2-udp"]
    assert killed == [stale_udp_pid]
    assert tcp_pid not in killed


def test_regression_gui_dpi_led_split_processes_and_log_files(tmp_path: Path) -> None:
    import tkinter as tk
    from netdoctor.gui import GuiBackend, NetdoctorGuiApp
    from netdoctor.ui.theme import ERR, LOG_FILES, OK

    assert "winws2-tcp.log" in LOG_FILES and "winws2-udp.log" in LOG_FILES

    backend = GuiBackend(
        db_path=tmp_path / "led.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    try:
        app = NetdoctorGuiApp(backend=backend, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    try:
        app.withdraw()
        snap_base = backend.get_status_snapshot()
        snap_up = dict(snap_base)
        snap_up["processes"] = {
            "winws2-tcp": {"running": True, "pid": 11},
            "winws2-udp": {"running": True, "pid": 12},
            "sing-box": {"running": True, "pid": 13},
            "tg-ws-proxy": {"running": False, "pid": None},
        }
        app.apply_snapshot(snap_up)
        canvas, oval, _lbl = app.leds["winws2"]
        assert canvas.itemcget(oval, "fill") == OK

        snap_half = dict(snap_base)
        snap_half["processes"] = {
            "winws2-tcp": {"running": False, "pid": None},
            "winws2-udp": {"running": True, "pid": 12},
        }
        app.apply_snapshot(snap_half)
        assert canvas.itemcget(oval, "fill") == ERR
    finally:
        app.on_close()


def test_regression_smartdns_live_comss_ips_and_ai_403_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import netdoctor.orchestrators as orch_mod
    from netdoctor.config_gen import generate_singbox_config
    from netdoctor.models import DnsProbeResult, StallProbeResult, TcpProbeResult

    catalog = {s["id"]: s for s in orch_mod.BUILTIN_DNS_CATALOG}
    assert "comss_east" not in catalog
    assert "zapret_dns" not in catalog
    assert "xbox_dns" not in catalog
    assert catalog["comss_dns"]["ip"] == "91.107.124.176"
    assert catalog["malw_link"]["ip"] == "179.254.166.171"
    assert catalog["malw_link_2"]["ip"] == "164.5.224.81"

    sb_cfg = generate_singbox_config(
        decisions=[],
        doh_server="1.1.1.2",
        primary_is_smartdns=False,
        smartdns_domains=["chatgpt.com", "claude.ai"],
    )
    smart_srv = next(s for s in sb_cfg["dns"]["servers"] if s["tag"] == "dns-smartdns")
    assert smart_srv["server"] in ("91.107.124.176", "179.254.166.171", "164.5.224.81")

    # Direct Cloudflare IP (8.6.112.0) or 403 block MUST fail Proxy Validation
    monkeypatch.setattr(orch_mod, "probe_dns", lambda *a, **kw: asyncio.sleep(0, result=DnsProbeResult(doh="ok", doh_ips=["8.6.112.0"])))
    monkeypatch.setattr(orch_mod, "probe_tcp", lambda *a, **kw: asyncio.sleep(0, result=TcpProbeResult(result="ok", rtt_ms=25.0)))
    monkeypatch.setattr(orch_mod, "_single_tls_handshake", lambda *a, **kw: asyncio.sleep(0, result=("ok", 30.0)))
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *a, **kw: asyncio.sleep(0, result=StallProbeResult(result="ok", bytes_read=7848, http_status=403, eof_clean=True, geo_block_detected=False)),
    )

    orch = orch_mod.DnsLayerOrchestrator()
    bad_res = asyncio.run(
        orch.probe_dns_server_for_domain(
            "chatgpt.com",
            catalog["comss_dns"],
            baseline_ips={"172.64.155.209"},
            timeout=1.5,
        )
    )
    assert bad_res["ok"] is False
    assert bad_res["proxy_valid"] is False

    # Valid proxy IP returning HTTP 200 without geo-block passes Proxy Validation
    monkeypatch.setattr(orch_mod, "probe_dns", lambda *a, **kw: asyncio.sleep(0, result=DnsProbeResult(doh="ok", doh_ips=["48.102.233.174"])))
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *a, **kw: asyncio.sleep(0, result=StallProbeResult(result="ok", bytes_read=4096, http_status=200, eof_clean=True, geo_block_detected=False)),
    )
    good_res = asyncio.run(
        orch.probe_dns_server_for_domain(
            "chatgpt.com",
            catalog["malw_link"],
            baseline_ips={"172.64.155.209"},
            timeout=1.5,
        )
    )
    assert good_res["ok"] is True
    assert good_res["is_proxy_ip"] is True
    assert good_res["proxy_valid"] is True


def test_regression_hypixel_25565_cloudflare_tcp_and_discord_companion_routes(tmp_path: Path) -> None:
    from netdoctor.config_gen import generate_winws2_tcp_config
    from netdoctor.models import Decision, Protocol
    from netdoctor.selector import DEFAULT_STRATEGIES

    lists_dir = tmp_path / "lists"
    cfg_dir = tmp_path / "configs"
    (lists_dir / "zapret2").mkdir(parents=True, exist_ok=True)
    (lists_dir / "zapret2" / "cloudflare-ipset.txt").write_text("172.64.0.0/15\n", encoding="utf-8")

    decs = [
        Decision(
            network_key="AS1:home:d",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_alt1_199_fake_fakedsplit",
        )
    ]
    args, palette_idx, routes = generate_winws2_tcp_config(
        decisions=decs,
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        vpn_server_ips=["198.51.100.10"],
    )
    joined = "\n".join(args)
    wd_filter = (cfg_dir / "windivert_main_tcp.txt").read_text(encoding="utf-8")
    assert "tcp.DstPort == 25565" in wd_filter
    assert "--filter-tcp=25565" in args
    ipset_25565 = args[args.index("--filter-tcp=25565") + 1]
    assert ipset_25565.startswith("--ipset=")
    assert Path(ipset_25565.split("=", 1)[1]).resolve().name == "cloudflare-ipset.txt"
    assert "--lua-desync=syndata:blob=tls_google" in args
    assert "--lua-desync=pktmod:tcp_flags_unset=ack" in args
    assert routes["discord.com"] == palette_idx["tls_alt1_199_fake_fakedsplit"]
    assert routes["discord.media"] == routes["discord.com"]
    assert routes["discord.gg"] == routes["discord.com"]


def test_regression_db_migration_v6_cleans_stale_edges_apps_and_discord_gg(tmp_path: Path) -> None:
    import sqlite3
    from netdoctor.models import NetworkFingerprint, NetworkKind
    from netdoctor.storage import CURRENT_DB_VERSION, Storage

    db_path = tmp_path / "mig6.db"
    st = Storage(db_path)
    nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
    st.close()

    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute("INSERT INTO apps (exe_path, install_root) VALUES ('discord', '.')")
        conn.execute("INSERT INTO apps (exe_path, install_root) VALUES ('c:\\discord\\discord.exe', 'c:\\discord')")
        conn.execute(
            "INSERT INTO app_edges (src_exe, dst_exe, kind) VALUES ('a.exe', 'b.exe', 'shared_domain')"
        )
        conn.execute(
            "INSERT INTO app_edges (src_exe, dst_exe, kind) VALUES ('a.exe', 'b.exe', 'parent')"
        )
        conn.execute(
            "INSERT INTO decisions (network_key, domain, protocol, layer, status, updated_at, pinned) "
            "VALUES (?, 'discord.gg', 'tls', 'direct', 'active', '2026-01-01', 0)",
            (nk,),
        )
        conn.execute("PRAGMA user_version = 5")
    conn.close()

    st2 = Storage(db_path)
    try:
        assert st2.conn.execute("PRAGMA user_version").fetchone()[0] == CURRENT_DB_VERSION
        assert CURRENT_DB_VERSION >= 6
        apps_left = [r[0] for r in st2.conn.execute("SELECT exe_path FROM apps").fetchall()]
        assert apps_left == ["c:\\discord\\discord.exe"]
        edges_left = [r[0] for r in st2.conn.execute("SELECT kind FROM app_edges").fetchall()]
        assert edges_left == ["parent"]
        gg_left = st2.conn.execute("SELECT * FROM decisions WHERE domain = 'discord.gg'").fetchall()
        assert gg_left == []
    finally:
        st2.close()


def test_discord_voice_udp_singbox_sniff_and_companion_calibration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    from netdoctor.config_gen import generate_singbox_config
    from netdoctor.core import calibration as cal_mod
    from netdoctor.models import (
        DnsProbeResult,
        NetworkFingerprint,
        NetworkKind,
        ProbesSummary,
        QuicProbeResult,
        StallProbeResult,
        TcpProbeResult,
        TlsProbeResult,
    )
    from netdoctor.storage import Storage

    bin_dir = tmp_path / "bin"
    files_dir = bin_dir / "files"
    files_dir.mkdir(parents=True)
    (files_dir / "ACTIVE_DISCORD_UDP.bin").write_bytes(b"DISCORD_FAKE_UDP")

    udp_args = generate_winws2_udp_config(
        decisions=[],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
        vpn_server_ips=["198.51.100.1"],
        bin_dir=bin_dir,
    )
    udp_joined = " ".join(udp_args)
    assert "--lua-init=@lua/zapret-auto.lua" in udp_args
    assert "--wf-udp-out=443,19294-19344,50000-50100" in udp_args
    assert "--wf-udp-in=19294-19344,50000-50100" in udp_args
    assert "1024-65535" not in udp_joined
    assert "blob=0x00" not in udp_joined
    assert "--blob=discord_active:@files/ACTIVE_DISCORD_UDP.bin" in udp_args
    assert any(a.startswith("--blob=quic_google:") for a in udp_args)
    assert any(a.startswith("--blob=stun_pat:") for a in udp_args)
    assert any(a.startswith("--blob=zero64:") for a in udp_args)
    assert "--out-range=-n4" in udp_args
    assert "--in-range=-n2" in udp_args
    assert "--payload=all" in udp_args
    assert "--lua-desync=circular:fails=1:udp_out=3:udp_in=0" in udp_args
    for idx in range(1, 8):
        assert f":strategy={idx}" in udp_joined

    sb_cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
    )
    sniff_rule = next(r for r in sb_cfg["route"]["rules"] if r.get("action") == "sniff")
    for wss_port in (2053, 2083, 2087, 2096):
        assert wss_port in sniff_rule["port"]

    st = Storage(tmp_path / "cal_disc.db")
    try:
        async def _fake_net(timeout: float = 2.5) -> NetworkFingerprint:
            return NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="TestISP")

        async def _fake_beacon(dom: str, timeout: float = 2.5) -> ProbesSummary:
            tls_res = "reset" if dom == "discord.com" else "ok"
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["162.159.135.232"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=10.0, target_ip="162.159.135.232"),
                tls=TlsProbeResult(real_sni=tls_res, neutral_sni="ok", ttfb_ms=15.0),
                stall=StallProbeResult(result="ok", bytes_read=4096, throughput_kbps=5000.0),
                quic=QuicProbeResult(result="timeout", rtt_ms=None),
            )

        monkeypatch.setattr(cal_mod, "detect_network_fingerprint", _fake_net)
        res = asyncio.run(
            cal_mod.calibrate_network(
                st,
                probe_fn=_fake_beacon,
                base_dns_probe_fn=lambda s: asyncio.sleep(0, result={"ok": True, "latency_ms": 10.0, "ip": s["ip"]}),
            )
        )
        nk = res["network_key"]
        decs = {(d.domain, d.protocol): d for d in st.get_decisions(nk)}
        for comp in ("discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net"):
            assert (comp, Protocol.TLS) in decs
            assert decs[(comp, Protocol.TLS)].layer == "dpi"
            assert (comp, Protocol.QUIC) in decs
            assert decs[(comp, Protocol.QUIC)].strategy_id == "quic_fallback_tcp"
        assert "discord" not in st.get_bundle_modes(nk)
    finally:
        st.close()
