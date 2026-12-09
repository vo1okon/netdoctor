from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from netdoctor.config_gen import generate_winws2_tcp_config
from netdoctor.core.app_graph import AppGraphIndexer, should_link_parent_edge
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.dynamics import run_canary_cycle
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    TcpProbeResult,
    TlsProbeResult,
)
from netdoctor.orchestrators import RealtimeConnectionMonitor
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path, name: str) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / f"{name}.db",
        configs_dir=tmp_path / f"{name}_cfg",
        lists_dir=tmp_path / f"{name}_lists",
        logs_dir=tmp_path / f"{name}_logs",
        bin_dir=tmp_path / f"{name}_bin",
        ruleset_port=0,
    )


def test_warm_positive_cache_bypassed_on_outage_zero_strikes_zero_db_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod

    eng = _make_engine(tmp_path, "outage_cache")
    net = NetworkFingerprint(asn=8402, kind="home", gateway_mac="00:11:22:33:44:55")
    st = Storage(eng.db_path)
    try:
        nk = st.upsert_network(net)
        eng._seed_default_strategies(st)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="portal.example",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                status="active",
                consecutive_fails=0,
            )
        )
    finally:
        st.close()

    mon = RealtimeConnectionMonitor()
    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]

    # 1. Prime warm 10s positive cache
    internet_up = [True]

    async def fake_probe_tcp(ip: str, port: int = 443, timeout: float = 1.0) -> TcpProbeResult:
        if internet_up[0]:
            return TcpProbeResult(result="ok", rtt_ms=15.0, target_ip=ip)
        return TcpProbeResult(result="timeout", target_ip=ip)

    monkeypatch.setattr(orch_mod, "probe_tcp", fake_probe_tcp)
    monkeypatch.setattr(orch_mod.socket, "getaddrinfo", lambda host, *_a, **_kw: [(2, 1, 6, "", ("93.184.216.34", 443))])
    assert asyncio.run(mon.check_local_internet_health()) is True

    # 2. Internet drops immediately while positive cache (10s) is still warm (+2s)
    fake_now[0] += 2.0
    internet_up[0] = False

    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}})
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", lambda **_kw: asyncio.sleep(0, result=net))
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "domain": "portal.example",
                "process": "app.exe",
                "health": "needs_fix",
                "socket_status": "SYN_SENT",
                "protocol": "tls",
                "remote_port": 443,
                "remote_ip": "198.51.100.10",
                "has_decision": True,
            }
        ],
    )

    async def fake_domain_probes(dom: str, **_kw: Any) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.10"], doh_ips=["198.51.100.10"]),
            tcp=TcpProbeResult(result="timeout", target_ip="198.51.100.10"),
            tls=TlsProbeResult(real_sni="timeout", neutral_sni="skipped"),
            stall=StallProbeResult(result="skipped"),
            quic=QuicProbeResult(result="skipped"),
        )

    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_domain_probes)
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2, timeout=0.5))

    # Positive cache was invalidated by live recheck inside _heal_one -> 0 strikes, 0 DB mutations
    assert mon.fail_strikes == {}
    st_after = Storage(eng.db_path)
    try:
        dec = next(d for d in st_after.get_decisions(nk) if d.domain == "portal.example")
        assert dec.layer == "direct"
        assert dec.consecutive_fails == 0
    finally:
        st_after.close()

    # Canary cycle must also abort DB mutation when internet_health_fn reports offline
    st_can = Storage(tmp_path / "canary_outage.db")
    try:
        nk2 = st_can.upsert_network(net)
        st_can.save_decision(
            Decision(
                network_key=nk2,
                domain="canary.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_tcpseg_sni",
                fallback_strategies=["tls_simple_fake_badseq"],
                consecutive_fails=0,
                updated_at=(datetime.now(timezone.utc) - timedelta(hours=8)).isoformat(timespec="seconds"),
                ttl_sec=3600,
            )
        )
        can_res = asyncio.run(
            run_canary_cycle(
                st_can,
                network=net,
                probe_fn=lambda _d: asyncio.sleep(0, result=False),
                internet_health_fn=lambda: asyncio.sleep(0, result=False),
            )
        )
        assert can_res["promoted"] == []
        dec2 = next(d for d in st_can.get_decisions(nk2) if d.domain == "canary.example")
        assert dec2.strategy_id == "tls_tcpseg_sni"
        assert dec2.consecutive_fails == 0
    finally:
        st_can.close()


def test_direct_domain_explicit_slot0_not_overwritten_by_companions_or_bundle_dpi(tmp_path: Path) -> None:
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    decisions = [
        Decision(
            network_key="AS8402:home",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_tcpseg_sni",
            status="active",
        ),
        Decision(
            network_key="AS8402:home",
            domain="discord.media",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=None,
            status="active",
        ),
        Decision(
            network_key="AS8402:home",
            domain="auth.example",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=None,
            status="active",
        ),
    ]
    cfg_dir = tmp_path / "cfg"
    generate_winws2_tcp_config(
        decisions=decisions,
        strategies=strategies,
        lists_dir=tmp_path / "lists",
        configs_dir=cfg_dir,
        bundle_dpi_domains=["auth.example"],
    )
    tsv_lines = (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii").splitlines()
    route_map = dict(line.split("\t") for line in tsv_lines if "\t" in line)
    assert route_map["discord.media"] == "0"
    assert route_map["auth.example"] == "0"
    assert int(route_map["discord.com"]) >= 2


def test_outage_recovery_offline_to_online_closes_clash_conns_and_bumps_ver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod

    eng = _make_engine(tmp_path, "recover")
    eng.configs_dir.mkdir(parents=True, exist_ok=True)
    (eng.configs_dir / "dpi_routes.tsv").write_text("example.org\t2\n", encoding="ascii")
    (eng.configs_dir / "dpi_routes.ver").write_text("old_token\n", encoding="ascii")

    deleted_all: list[bool] = []
    fake_clash = MagicMock()
    fake_clash.close_all_connections_sync.side_effect = lambda: deleted_all.append(True) or True
    eng.clash_api = fake_clash

    restarts: list[str] = []
    monkeypatch.setattr(eng, "reload_singbox", lambda *_a, **_kw: restarts.append("sing-box") or {"ok": True})
    monkeypatch.setattr(eng, "reload_winws2", lambda *_a, **_kw: restarts.append("winws2") or {"ok": True})

    mon = RealtimeConnectionMonitor()
    fake_now = [2000.0]
    mon._clock_fn = lambda: fake_now[0]
    up = [False]

    async def fake_probe_tcp(ip: str, port: int = 443, timeout: float = 1.0) -> TcpProbeResult:
        return TcpProbeResult(result="ok" if up[0] else "timeout", rtt_ms=10.0 if up[0] else None, target_ip=ip)

    monkeypatch.setattr(orch_mod, "probe_tcp", fake_probe_tcp)
    monkeypatch.setattr(orch_mod.socket, "getaddrinfo", lambda host, *_a, **_kw: [(2, 1, 6, "", ("93.184.216.34", 443))])
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}})
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(mon, "scan_active_connections", lambda *_a, **_kw: [])

    # Tick 1: offline (was_internet_down becomes True)
    assert asyncio.run(mon.check_local_internet_health()) is False
    assert mon._was_internet_down is True

    # Tick 2: internet returns (+5s > 3s neg TTL) with 0 candidates -> triggers on_internet_recovered
    fake_now[0] += 5.0
    up[0] = True
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=1, timeout=0.5))

    assert deleted_all == [True]
    assert (eng.configs_dir / "dpi_routes.ver").read_text(encoding="ascii").strip() != "old_token"
    assert restarts == []


def test_fast_a5_single_domain_204_alive_and_cached_dead_failover_with_35s_cooldown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod

    # Part 1: 1 domain >= 3 stalls + alive 204 -> keep_auto + 60s alive_cooldown, zero switches
    eng_alive = _make_engine(tmp_path, "a5_fast_alive")
    st1 = Storage(eng_alive.db_path)
    try:
        st1.save_subscription(
            "default",
            "https://sub.example",
            [
                {"tag": "NL-1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "region": "eu", "enabled": True},
                {"tag": "DE-2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "region": "eu", "enabled": True},
            ],
        )
    finally:
        st1.close()

    monkeypatch.setattr(eng_alive, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(orch_mod, "probe_tcp", lambda *a, **kw: asyncio.sleep(0))

    selects_1: list[tuple[str, str]] = []
    clash1 = MagicMock()
    clash1.get_proxies = lambda: asyncio.sleep(0, result={"vpn-select": {"now": "vpn-auto"}, "vpn-auto": {"now": "NL-1"}, "NL-1": {}, "DE-2": {}})
    clash1.get_connections = lambda: asyncio.sleep(0, result={"connections": []})
    clash1.measure_node_delay = lambda tag, **_kw: asyncio.sleep(0, result={"ok": True, "delay_ms": 35.0, "error": None, "controller_error": False})
    clash1.select_outbound = lambda sel, tgt: selects_1.append((sel, tgt)) or asyncio.sleep(0, result=True)
    eng_alive.clash_api = clash1

    res1 = eng_alive.notify_active_vpn_stalls(3, hosts=["single-site.example"])
    assert res1["ok"] is True
    assert res1["action"] == "keep_auto"
    assert selects_1 == []
    assert eng_alive.notify_active_vpn_stalls(3, hosts=["single-site.example"])["skipped"] == "alive_cooldown"

    # Part 2: 1 domain >= 3 stalls + dead 204 + live local internet + cached healthy neighbors ->
    # instant PUT /proxies/vpn-select to best non-RU/non-tainted cached neighbor WITHOUT group/delay, 35s cooldown
    eng_dead = _make_engine(tmp_path, "a5_fast_dead")
    st2 = Storage(eng_dead.db_path)
    try:
        st2.save_subscription(
            "default",
            "https://sub.example",
            [
                {"tag": "NL-Dead", "protocol": "vless", "server": "198.51.100.11", "server_port": 443, "region": "eu", "enabled": True},
                {"tag": "RU-Fast", "protocol": "vless", "server": "198.51.100.12", "server_port": 443, "region": "ru", "enabled": True},
                {"tag": "PL-Tainted", "protocol": "vless", "server": "198.51.100.13", "server_port": 443, "region": "eu", "enabled": True},
                {"tag": "DE-Cached", "protocol": "vless", "server": "198.51.100.14", "server_port": 443, "region": "eu", "enabled": True},
            ],
        )
        st2.upsert_vpn_node_health({"node_tag": "RU-Fast", "ewma_rtt_ms": 15.0, "protocol_ok": 1})
        st2.upsert_vpn_node_health({"node_tag": "PL-Tainted", "ewma_rtt_ms": 20.0, "protocol_ok": 1, "effective_geo": "RU", "geo_ru_tainted": 1})
        st2.upsert_vpn_node_health({"node_tag": "DE-Cached", "ewma_rtt_ms": 48.0, "protocol_ok": 1})
    finally:
        st2.close()

    monkeypatch.setattr(eng_dead, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(
        orch_mod,
        "probe_tcp",
        lambda ip, port=443, timeout=1.0: asyncio.sleep(0, result=TcpProbeResult(result="ok", rtt_ms=12.0, target_ip=ip)),
    )

    group_delay_calls: list[str] = []
    selects_2: list[tuple[str, str]] = []
    closed_nodes: list[str] = []
    clash2 = MagicMock()
    clash2.get_proxies = lambda: asyncio.sleep(
        0,
        result={
            "vpn-select": {"now": "vpn-auto"},
            "vpn-auto": {"now": "NL-Dead"},
            "NL-Dead": {},
            "RU-Fast": {},
            "PL-Tainted": {},
            "DE-Cached": {},
        },
    )
    clash2.get_connections = lambda: asyncio.sleep(0, result={"connections": []})
    clash2.measure_node_delay = lambda tag, **_kw: asyncio.sleep(
        0,
        result={"ok": False, "delay_ms": None, "error": "timeout", "controller_error": False},
    )
    clash2.test_group_delay = lambda g, **_kw: group_delay_calls.append(g) or asyncio.sleep(0, result={})
    clash2.select_outbound = lambda sel, tgt: selects_2.append((sel, tgt)) or asyncio.sleep(0, result=True)
    clash2.close_connections_by_node = lambda tag: closed_nodes.append(tag) or asyncio.sleep(0, result=2)
    eng_dead.clash_api = clash2

    res2 = eng_dead.notify_active_vpn_stalls(3, hosts=["stuck-host.example"])
    assert res2["ok"] is True
    assert res2["action"] == "failover"
    assert res2["selected"] == "DE-Cached"
    assert selects_2 == [("vpn-select", "DE-Cached")]
    assert group_delay_calls == []
    assert closed_nodes == ["NL-Dead"]
    assert eng_dead.notify_active_vpn_stalls(3, hosts=["stuck-host.example"])["skipped"] == "switch_cooldown"

    # Verify cooldown is 35s (not 90s): advancing _last_vpn_failover_switch_ts by 40s allows new trigger
    eng_dead._last_vpn_failover_switch_ts -= 40.0
    eng_dead.orchestrator.vpn._last_failover_ts -= 40.0
    eng_dead._last_reactive_vpn_trigger_ts = 0.0
    eng_dead._last_vpn_reconcile_ts = 0.0
    assert eng_dead.notify_active_vpn_stalls(3, hosts=["stuck-host.example"]).get("skipped") != "switch_cooldown"


def test_mixed_cdn_subdomain_16kb_preservation_and_launcher_helper_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod

    # 1. Parent launcher -> embedded helper links, while launcher -> unrelated game stays blocked
    assert should_link_parent_edge(
        r"C:\Program Files (x86)\Vendor\Launcher\Portal\Binaries\Win64\VendorLauncher.exe",
        r"c:\program files (x86)\vendor\launcher\portal\binaries",
        "Vendor Inc.",
        r"C:\Program Files (x86)\Vendor\Launcher\Engine\Binaries\Win64\VendorWebHelper.exe",
        r"c:\program files (x86)\vendor\launcher\engine\binaries",
        "Vendor Inc.",
    ) is True
    assert should_link_parent_edge(
        r"C:\Program Files (x86)\Vendor\Launcher\Portal\Binaries\Win64\VendorLauncher.exe",
        r"c:\program files (x86)\vendor\launcher\portal\binaries",
        "Vendor Inc.",
        r"E:\Games\SomeGame\SomeGame.exe",
        r"e:\games\somegame",
        "Other Studio",
    ) is False

    st_graph = Storage(tmp_path / "helper_graph.db")
    try:
        idx = AppGraphIndexer(publisher_reader=lambda *_a, **_kw: "Vendor Inc.")
        idx.observe_process(st_graph, r"C:\Program Files (x86)\Vendor\Launcher\Portal\Binaries\Win64\VendorLauncher.exe")
        idx.observe_process(
            st_graph,
            r"C:\Program Files (x86)\Vendor\Launcher\Engine\Binaries\Win64\VendorWebHelper.exe",
            parent_exe=r"C:\Program Files (x86)\Vendor\Launcher\Portal\Binaries\Win64\VendorLauncher.exe",
        )
        idx.observe_domain(st_graph, r"C:\Program Files (x86)\Vendor\Launcher\Engine\Binaries\Win64\VendorWebHelper.exe", "auth.helper.test")
        group = {r["exe_path"] for r in st_graph.get_app_group(r"c:\program files (x86)\vendor\launcher\portal\binaries\win64\vendorlauncher.exe")}
        assert r"c:\program files (x86)\vendor\launcher\engine\binaries\win64\vendorwebhelper.exe" in group
    finally:
        st_graph.close()

    # 2. Mixed-CDN subdomain 16KB stall: short 404 on api.example.test must NOT blind 16KB stall on cdn.example.test,
    # and healing cdn.example.test must save a host-specific override without clobbering example.test.
    eng = _make_engine(tmp_path, "mixed_cdn")
    net = NetworkFingerprint(asn=8402, kind="home", gateway_mac="00:11:22:33:44:55")
    st = Storage(eng.db_path)
    try:
        nk = st.upsert_network(net)
        eng._seed_default_strategies(st)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="example.test",
                probe_host="api.example.test",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_tcpseg_sni",
                status="active",
            )
        )
    finally:
        st.close()

    mon = RealtimeConnectionMonitor()
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}})
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", lambda **_kw: asyncio.sleep(0, result=net))
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "domain": "cdn.example.test",
                "process": "VendorWebHelper.exe",
                "health": "needs_fix",
                "socket_status": "16KB_STALL",
                "protocol": "tls",
                "remote_port": 443,
                "remote_ip": "104.16.1.2",
                "has_decision": True,
            }
        ],
    )

    async def fake_short_404_probe(dom: str, **_kw: Any) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["104.16.1.2"], doh_ips=["104.16.1.2"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=25.0, target_ip="104.16.1.2"),
            tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=30.0),
            stall=StallProbeResult(result="ok", bytes_read=162, http_status=404),
            quic=QuicProbeResult(result="skipped"),
        )

    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_short_404_probe)

    async def fake_waves(dom: str, ip: str, n_key: str, **_kw: Any) -> Decision:
        return Decision(
            network_key=n_key,
            domain=dom,
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fakedsplit_vk_kyber",
            fallback_strategies=["tls_hostfakesplit_ozon"],
        )

    monkeypatch.setattr(orch_mod, "evaluate_domain_parallel_waves", fake_waves)

    res = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2, timeout=0.5))
    assert len(res["healed"]) == 1
    assert res["healed"][0]["domain"] == "cdn.example.test"

    st_end = Storage(eng.db_path)
    try:
        decs = {d.domain: d for d in st_end.get_decisions(nk)}
        assert decs["example.test"].strategy_id == "tls_tcpseg_sni"
        assert decs["cdn.example.test"].strategy_id == "tls_fakedsplit_vk_kyber"
    finally:
        st_end.close()
