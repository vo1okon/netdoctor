from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from netdoctor.config_gen import (
    KNOWN_BLOBS,
    build_main_tcp_windivert_filter,
    build_second_layer_windivert_filter,
    generate_singbox_config,
    generate_winws2_tcp_config,
    generate_winws2_udp_config,
    sanitize_second_layer_args,
    update_dpi_routes_atomic,
)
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
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.probes import DEFAULT_SERVICE_TEST_TARGETS, SrcPortAllocator
from netdoctor.selector import (
    DEFAULT_STRATEGIES,
    build_parallel_dpi_waves,
    evaluate_domain_parallel_waves,
)
from netdoctor.storage import Storage


def _seed_db(db_path: Path) -> tuple[Storage, str]:
    st = Storage(db_path)
    net = NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:01")
    nk = st.upsert_network(net)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    return st, nk


def test_b1_src_port_allocator_circular_no_repeat(tmp_path: Path) -> None:
    alloc = SrcPortAllocator(62000, 62999)
    seen = [alloc.allocate() for _ in range(1005)]
    assert seen[:3] == [62000, 62001, 62002]
    assert seen[999] == 62999
    assert seen[1000] == 62000
    assert all(seen[i] != seen[i + 1] for i in range(len(seen) - 1))
    assert all(62000 <= p <= 62999 for p in seen)

    batch = alloc.allocate_batch(8)
    assert len(batch) == 8 and len(set(batch)) == 8


def test_b1_wave1_slots_from_db_and_orthogonal_families(tmp_path: Path) -> None:
    db_path = tmp_path / "waves.db"
    st, nk = _seed_db(db_path)
    try:
        # Record top-2 win-rate strategies for network_key using live Stage 1 catalog IDs
        for _ in range(4):
            st.record_strategy_outcome(nk, "tls_hostfakesplit_ozon", True)
        for _ in range(3):
            st.record_strategy_outcome(nk, "tls_alt12_1104_sferum_seqovl", True)
        st.record_strategy_outcome(nk, "tls_alt12_1104_sferum_seqovl", False)
        st.record_strategy_outcome(nk, "tls_multisplit_pos2", False)

        waves = build_parallel_dpi_waves(DEFAULT_STRATEGIES, network_key=nk, storage=st, wave_size=8, deep_search=False)
        assert len(waves) == 2
        assert len(waves[0]) <= 8 and len(waves[1]) <= 8
        wave1_ids = [s.id for s in waves[0]]
        all_ids = [s.id for w in waves for s in w]
        assert wave1_ids[:2] == ["tls_hostfakesplit_ozon", "tls_alt12_1104_sferum_seqovl"]
        assert "tls_fakedsplit_vk_kyber" in all_ids
        assert any("hostfakesplit" in s.id for w in waves for s in w)
        assert any("seqovl" in s.id for s in waves[0])
    finally:
        st.close()


def test_b1_happy_eyeballs_first_completed_early_cancel_and_timeout(tmp_path: Path) -> None:
    db_path = tmp_path / "he.db"
    st, nk = _seed_db(db_path)
    alloc = SrcPortAllocator(62000, 62999)
    cancelled_ports: list[int] = []
    seen_ports: list[int] = []

    async def fake_probe(
        domain: str,
        ip: str,
        strat: Strategy,
        *,
        local_port: int,
        timeout: float,
        iface_idx: int | None = None,
    ) -> dict[str, Any]:
        seen_ports.append(local_port)
        assert 2.0 <= timeout <= 2.5
        if strat.id == "tls_fakedsplit_vk_kyber":
            await asyncio.sleep(0.01)
            return {"ok": True, "ttfb_ms": 15.0, "throughput_kbps": 8000.0}
        try:
            await asyncio.sleep(1.5)
            return {"ok": False}
        except asyncio.CancelledError:
            cancelled_ports.append(local_port)
            raise

    try:
        dec = asyncio.run(
            evaluate_domain_parallel_waves(
                "blocked.example",
                "198.51.100.20",
                nk,
                candidates=DEFAULT_STRATEGIES,
                storage=st,
                bin_dir=tmp_path / "bin",
                configs_dir=tmp_path / "configs",
                wave_timeout=2.2,
                allocator=alloc,
                probe_fn=fake_probe,
            )
        )
        assert dec is not None
        assert dec.layer == "dpi"
        assert dec.strategy_id == "tls_fakedsplit_vk_kyber"
        assert len(seen_ports) == 8
        assert len(set(seen_ports)) == 8
        assert len(cancelled_ports) >= 6

        # Early stop after 2 waves (no 3rd wave when deep_search=False)
        probed_total: list[str] = []

        async def always_fail(
            domain: str,
            ip: str,
            strat: Strategy,
            *,
            local_port: int,
            timeout: float,
            iface_idx: int | None = None,
        ) -> dict[str, Any]:
            probed_total.append(strat.id)
            return {"ok": False}

        none_dec = asyncio.run(
            evaluate_domain_parallel_waves(
                "hardblocked.example",
                "198.51.100.21",
                nk,
                candidates=DEFAULT_STRATEGIES,
                storage=st,
                bin_dir=tmp_path / "bin",
                configs_dir=tmp_path / "configs",
                wave_timeout=2.0,
                allocator=alloc,
                probe_fn=always_fail,
                deep_search=False,
            )
        )
        assert none_dec is None
        assert len(probed_total) <= 16
    finally:
        st.close()


def test_b1_zero_restart_atomic_hot_reload_and_tcp_udp_split(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "hot.db"
    st, nk = _seed_db(db_path)
    st.close()
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )

    restart_calls: list[str] = []
    monkeypatch.setattr(eng, "reload_winws2", lambda *a, **kw: restart_calls.append("reload") or {"ok": True})
    monkeypatch.setattr(eng, "reload_winws2_if_changed", lambda *a, **kw: restart_calls.append("reload_if") or {"ok": True})

    # Verify split winws2-tcp and winws2-udp configs
    st2 = Storage(db_path)
    try:
        strats = {s.id: s for s in st2.get_strategies()}
        decs = [
            Decision(network_key=nk, domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_fakedsplit_vk_kyber"),
            Decision(network_key=nk, domain="youtube.com", protocol=Protocol.QUIC, layer="dpi", strategy_id="quic_fake_google_repeats6"),
        ]
    finally:
        st2.close()

    tcp_args, palette_idx, routes = generate_winws2_tcp_config(
        decisions=decs,
        strategies=strats,
        lists_dir=tmp_path / "lists",
        configs_dir=tmp_path / "configs",
        bin_dir=tmp_path / "bin",
    )
    udp_args = generate_winws2_udp_config(
        decisions=decs,
        strategies=strats,
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
    )
    tcp_joined = " ".join(tcp_args)
    udp_joined = " ".join(udp_args)
    assert "--payload=tls_client_hello,http_req" in tcp_joined
    assert "netdoctor_router" in tcp_joined
    assert "--wf-udp-out=" not in tcp_joined
    assert "--wf-udp-out=443,19294-19344,50000-50100" in udp_joined
    assert "1024-65535" not in udp_joined
    assert "tcp.SrcPort < 62000 or tcp.SrcPort > 62999" in build_main_tcp_windivert_filter()
    wf_2 = build_second_layer_windivert_filter("1.2.3.4")
    assert "outbound and tcp and tcp.SrcPort >= 62000 and tcp.SrcPort <= 62999 and ip.DstAddr == 1.2.3.4" in wf_2
    assert "inbound and tcp and tcp.DstPort >= 62000 and tcp.DstPort <= 62999 and ip.SrcAddr == 1.2.3.4" in wf_2

    # Sanitization validates blobs against real files in KNOWN_BLOBS and falls back only when missing/unknown
    fake_blobs_bin = tmp_path / "blobs_bin"
    files_dir = fake_blobs_bin / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    (files_dir / "tls_clienthello_www_sferum_ru.bin").write_bytes(b"\x16\x03")
    sanitized_real = sanitize_second_layer_args(
        ["--lua-desync=fake:blob=tls_sferum:repeats=4", "--lua-desync=multisplit:seqovl_pattern=tls_vk_kyber"],
        bin_dir=fake_blobs_bin,
    )
    assert "blob=tls_sferum" in sanitized_real[0]
    assert "seqovl_pattern=0x00" in sanitized_real[1]

    sanitized_missing = sanitize_second_layer_args(
        ["--lua-desync=fake:blob=unknown_missing_blob:repeats=4", "--lua-desync=multisplit:seqovl_pattern=tls_vk_kyber"],
        bin_dir=fake_blobs_bin,
    )
    assert "blob=fake_default_tls" in sanitized_missing[0]
    assert "seqovl_pattern=0x00" in sanitized_missing[1]
    assert "tls_google" in KNOWN_BLOBS

    # Stack specs split mode emits winws2-tcp and winws2-udp
    specs = eng._build_stack_specs(
        [],
        tmp_path / "configs" / "sing-box.json",
        winws2_tcp_args=tcp_args,
        winws2_udp_args=udp_args,
    )
    spec_names = [s[0] for s in specs]
    assert "winws2-tcp" in spec_names and "winws2-udp" in spec_names

    # Atomic dpi_routes.tsv + dpi_routes.ver hot-reload without restarting winws2
    eng._dpi_palette_index = dict(palette_idx)
    eng._dpi_routes_cache = dict(routes)
    res = eng.apply_dpi_route_hot_reload("discord.com", "tls_hostfakesplit_ozon")
    assert res["ok"] is True
    assert res["hot_reloaded"] is True
    assert res["restarted"] is False
    assert restart_calls == []
    tsv_text = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="ascii")
    ver_text = (tmp_path / "configs" / "dpi_routes.ver").read_text(encoding="ascii").strip()
    assert "discord.com\t" in tsv_text
    assert ver_text

    # Calling update_dpi_routes_atomic again produces a strictly new version token
    _, _, ver2 = update_dpi_routes_atomic(tmp_path / "configs", {"discord.com": 2})
    assert ver2 != ver_text


def test_b2_find_best_bypass_for_app_full_ladder_and_vpn_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "app_bypass.db"
    st, nk = _seed_db(db_path)
    st.save_subscription(
        "sub-test",
        "vless://test",
        [
            VpnNode(
                tag="vless-1",
                name="VLESS Test",
                protocol="vless",
                server="203.0.113.50",
                server_port=443,
                raw_outbound={
                    "type": "vless",
                    "server": "203.0.113.50",
                    "server_port": 443,
                    "uuid": "00000000-0000-0000-0000-000000000001",
                },
            ).model_dump()
        ],
    )
    # App group: Launcher.exe -> ChildApp.exe sharing domain app.example.org (NO CLOUD_GAMING_BEACONS)
    launcher = r"c:\apps\myapp\launcher.exe"
    child = r"c:\apps\myapp\childapp.exe"
    st.upsert_app(launcher, install_root=r"c:\apps\myapp", publisher="TestPub", has_raw_sockets=False)
    st.upsert_app(child, install_root=r"c:\apps\myapp", publisher="TestPub", has_raw_sockets=True)
    st.upsert_app_edge(launcher, child, "parent")
    st.upsert_app_domain(launcher, "app.example.org")
    st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda iface=None: {"ok": True})
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": True}, "sing-box": {"running": True}})

    # 1) Direct succeeds -> stays in auto/direct
    probed_doms: list[str] = []

    def probe_direct(dom: str, *, proxy_url: str | None = None, timeout: float = 3.0) -> dict[str, Any]:
        probed_doms.append(dom)
        return {"ok": True, "latency_ms": 12.0}

    r_direct = eng.find_best_bypass_for_app(launcher, probe_fn=probe_direct)
    assert r_direct["ok"] is True
    assert r_direct["winner"]["layer"] == "direct"
    assert r_direct["route_mode"] == "auto"
    assert probed_doms == ["app.example.org"]  # No aws.amazon.com / cloudflare.com beacons!

    # 2) DNS poison -> SmartDNS resolves it, stays in auto/dns
    r_dns = eng.find_best_bypass_for_app(
        launcher,
        probe_fn=lambda d, **_kw: {"ok": False, "dns_poison": True},
        dns_roll_fn=lambda d, n_key: Decision(network_key=n_key, domain=d, protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_dns", ttfb_ms=20.0),
    )
    assert r_dns["ok"] is True
    assert r_dns["winner"]["layer"] == "dns"
    assert r_dns["route_mode"] == "auto"

    # 3) SNI DPI -> B1 parallel waves win & hot-reload dpi_routes.tsv, exit IP unchanged
    r_dpi = eng.find_best_bypass_for_app(
        launcher,
        probe_fn=lambda d, **_kw: {"ok": False, "error": "sni_dpi"},
        dpi_wave_fn=lambda d, ip, n_key, **_kw: Decision(
            network_key=n_key, domain=d, protocol=Protocol.TLS, layer="dpi", strategy_id="tls_fakedsplit_vk_kyber"
        ),
    )
    assert r_dpi["ok"] is True
    assert r_dpi["winner"]["layer"] == "dpi"
    assert r_dpi["route_mode"] == "auto"
    assert r_dpi["exit_ip_changed"] is False
    assert "example.org\t" in (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="ascii")

    # 4) Raw UDP socket failure in RAM buffer -> escalates entire dynamic group to route_mode='vpn'
    eng.app_graph.record_failed_socket(child, "198.51.100.99:27015", "udp_timeout")

    def probe_vpn_only(dom: str, *, proxy_url: str | None = None, timeout: float = 3.0) -> dict[str, Any]:
        return {"ok": bool(proxy_url), "latency_ms": 40.0}

    r_vpn = eng.find_best_bypass_for_app(
        launcher,
        probe_fn=probe_vpn_only,
        udp_check_fn=lambda: {"ok": True, "reason": ""},
    )
    assert r_vpn["ok"] is True
    assert r_vpn["route_mode"] == "vpn"
    assert r_vpn["winner"]["layer"] == "vpn"

    st_chk = Storage(db_path)
    try:
        assert st_chk.get_app(launcher)["route_mode"] == "vpn"
        assert st_chk.get_app(child)["route_mode"] == "vpn"
    finally:
        st_chk.close()

    # 5) Already in VPN and failing -> tries VPN node switch, then auto fallback
    eng.app_graph._failed_sockets.clear()
    switched: list[bool] = []
    r_recover = eng.find_best_bypass_for_app(
        launcher,
        probe_fn=lambda d, *, proxy_url=None, **_kw: {"ok": proxy_url is None, "latency_ms": 18.0},
        udp_check_fn=lambda: {"ok": True, "reason": ""},
        vpn_switch_fn=lambda: switched.append(True) or {"ok": True},
        allow_downshift=False,
    )
    assert switched == [True]
    assert r_recover["ok"] is True
    assert r_recover["winner"]["layer"] == "direct"
    assert r_recover["route_mode"] == "auto"


def test_b3_auto_heal_fsm_internet_health_and_strike_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import netdoctor.orchestrators as orch_mod
    from netdoctor.orchestrators import RealtimeConnectionMonitor

    db_path = tmp_path / "b3_fsm.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    st, nk = _seed_db(db_path)
    app_exe = r"c:\apps\b3app\client.exe"
    st.upsert_app(app_exe, install_root=r"c:\apps\b3app", route_mode="auto")
    for dom in ("github.com", "microsoft.com", "steamcommunity.com", "ozon.ru"):
        st.save_decision(
            Decision(
                network_key=nk,
                domain=dom,
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                status="active",
            )
        )
    st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=logs_dir,
        bin_dir=tmp_path / "bin",
    )
    mon = eng.orchestrator.monitor
    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]

    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": True}, "sing-box": {"running": False}})

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:01")

    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", fake_net)

    restarts: list[str] = []
    monkeypatch.setattr(eng, "reload_winws2", lambda *a, **kw: restarts.append("reload") or {"ok": True})
    monkeypatch.setattr(eng, "reload_winws2_if_changed", lambda *a, **kw: restarts.append("reload_if") or {"ok": True})

    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *a, **kw: [
            {
                "process": "client.exe",
                "pid": 4001,
                "remote_ip": "198.51.100.88",
                "remote_port": 443,
                "remote": "198.51.100.88:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "github.com",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )

    probe_state = {"broken": True}

    async def fake_probes(dom: str, timeout: float = 2.0) -> ProbesSummary:
        if probe_state["broken"]:
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.88"], doh_ips=["198.51.100.88"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=20.0, target_ip="198.51.100.88"),
                tls=TlsProbeResult(real_sni="reset", neutral_sni="ok"),
                stall=StallProbeResult(result="ok"),
                quic=QuicProbeResult(result="ok"),
            )
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.88"], doh_ips=["198.51.100.88"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=20.0, target_ip="198.51.100.88"),
            tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=18.0),
            stall=StallProbeResult(result="ok", bytes_read=32768),
            quic=QuicProbeResult(result="ok"),
        )

    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_probes)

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

    # 1) Both ya.ru and vk.com fail (or RTT > 1500ms) -> 0 strikes, 0 DB writes
    health_calls: list[str] = []

    async def fake_health_down(*, timeout: float = 1.5, probe_fn=None) -> bool:
        health_calls.append("down")
        return False

    monkeypatch.setattr(mon, "check_local_internet_health", fake_health_down)
    res_down = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert res_down.get("local_internet_down") is True
    assert mon.fail_strikes == {}

    # Also test real check_local_internet_health caching (10s TTL) and RTT > 1500ms threshold
    mon2 = RealtimeConnectionMonitor()
    mon2._clock_fn = lambda: fake_now[0]
    probe_hosts: list[str] = []

    async def fake_ctl_high_rtt(host: str) -> dict[str, Any]:
        probe_hosts.append(host)
        return {"ok": True, "rtt_ms": 1650.0}

    assert asyncio.run(mon2.check_local_internet_health(probe_fn=fake_ctl_high_rtt)) is False
    assert set(probe_hosts) == {"ya.ru", "vk.com"}
    # Cached for 10s
    assert asyncio.run(mon2.check_local_internet_health(probe_fn=fake_ctl_high_rtt)) is False
    assert len(probe_hosts) == 2

    # 2) Local internet UP: Strike #1 -> NO direct DB change, NO winws2 touch
    mon.unanswered_watch.threshold_sec = 999.0
    monkeypatch.setattr(
        orch_mod,
        "check_tls_certificate_and_dns_stub",
        lambda *_a, **_kw: asyncio.sleep(0, result={"ok": True, "stage": "ok"}),
    )
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    res_s1 = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert res_s1["healed"] == []
    assert mon.fail_strikes["github.com"][0] == 1
    st_mid = Storage(db_path)
    try:
        dec_mid = next(d for d in st_mid.get_decisions(nk) if d.domain == "github.com")
        assert dec_mid.layer == "direct"
    finally:
        st_mid.close()
    assert restarts == []

    # 3) Too soon (+5s < 15s): stays at Strike #1, NO escalation
    fake_now[0] += 5.0
    mon.cooldown_until.clear()
    res_soon = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert res_soon["healed"] == []
    assert mon.fail_strikes["github.com"][0] == 1

    # 4) Healthy probe resets fail_strikes to 0
    probe_state["broken"] = False
    fake_now[0] += 20.0
    mon.cooldown_until.clear()
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert "github.com" not in mon.fail_strikes

    # 5) Strike #1 then Strike #2 at +20s (within 15-180s) -> escalates via hot-reload, zero winws2 restart, app stays auto
    probe_state["broken"] = True
    mon.cooldown_until.clear()
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert mon.fail_strikes["github.com"][0] == 1

    fake_now[0] += 20.0
    mon.cooldown_until.clear()
    res_s2 = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert len(res_s2["healed"]) == 1
    assert res_s2["healed"][0]["layer"] == "dpi"
    assert res_s2["healed"][0]["strategy_id"] == "tls_fakedsplit_vk_kyber"
    assert restarts == []
    assert "github.com\t" in (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="ascii")

    st_end = Storage(db_path)
    try:
        assert st_end.get_app(app_exe)["route_mode"] == "auto"
    finally:
        st_end.close()


def test_b4_discord_16kb_targets_and_short_403_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    import netdoctor.probes as probes_mod

    by_dom = {t["domain"]: t for t in DEFAULT_SERVICE_TEST_TARGETS}
    assert "cdn.discordapp.com" in by_dom and int(by_dom["cdn.discordapp.com"].get("min_bytes", 0)) >= 16384
    assert "media.discordapp.net" in by_dom and int(by_dom["media.discordapp.net"].get("min_bytes", 0)) >= 16384

    class _Short403Resp:
        status_code = 403
        headers = {"content-type": "text/plain", "content-length": "120"}

        async def __aenter__(self) -> "_Short403Resp":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def aiter_bytes(self):
            yield b"Forbidden" * 10

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeClient":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        def stream(self, _method: str, _url: str, **_kw: Any) -> _Short403Resp:
            return _Short403Resp()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    res = asyncio.run(
        probes_mod.probe_domain_connectivity(
            "cdn.discordapp.com",
            url=str(by_dom["cdn.discordapp.com"]["url"]),
            min_bytes=16384,
        )
    )
    assert res["ok"] is False
    assert res["stage"] == "throttle_16kb"


def test_b4_integration_auto_app_stale_vpn_no_black_hole(tmp_path: Path) -> None:
    db_path = tmp_path / "int1.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(db_path)
    nk = eng._resolve_network_info(st)[0]
    st.upsert_strategies(DEFAULT_STRATEGIES)
    discord_exe = r"c:\users\test\appdata\local\discord\app-1.0\discord.exe"
    st.upsert_app(discord_exe, install_root=r"c:\users\test\appdata\local\discord", route_mode="auto")
    st.upsert_app_domain(discord_exe, "cdn.discordapp.com")
    st.upsert_app_domain(discord_exe, "media.discordapp.net")
    # Stale decision=vpn in DB
    st.save_decision(
        Decision(
            network_key=nk,
            domain="cdn.discordapp.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        )
    )
    st.save_decision(
        Decision(
            network_key=nk,
            domain="media.discordapp.net",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        )
    )
    st.close()

    # Case A: No VPN node -> trigger_apply_configs must remap stale vpn -> active split winws2 DPI (never black-hole)
    applied_no_vpn = eng.trigger_apply_configs()
    sb_cfg_a = (tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8")
    routes_tsv = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "discordapp.com\t" in routes_tsv and "discordapp.net\t" in routes_tsv
    assert "discordapp.com\t0" not in routes_tsv
    assert (tmp_path / "configs" / "winws2_tcp_preset.txt").is_file()
    import json as _json

    sb_cfg_a_obj = _json.loads(sb_cfg_a)
    assert not any(
        r.get("outbound") == "vpn-select" and "discordapp.com" in (r.get("domain_suffix") or [])
        for r in sb_cfg_a_obj["route"]["rules"]
    )

    # Case B: Usable VPN node exists -> sing-box routes discordapp.com to vpn-select AND winws2 excludes it from black-hole
    st2 = Storage(db_path)
    try:
        st2.save_subscription(
            "sub-1",
            "vless://node",
            [
                VpnNode(
                    tag="vless-1",
                    name="VLESS Node",
                    protocol="vless",
                    server="203.0.113.77",
                    server_port=443,
                    raw_outbound={
                        "type": "vless",
                        "server": "203.0.113.77",
                        "server_port": 443,
                        "uuid": "00000000-0000-0000-0000-000000000001",
                    },
                ).model_dump()
            ],
        )
        st2.save_decision(
            Decision(
                network_key=nk,
                domain="cdn.discordapp.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
            )
        )
    finally:
        st2.close()

    eng.trigger_apply_configs()
    import json

    sb_cfg_b = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    rs_vpn_doc = json.loads((tmp_path / "configs" / "rules" / "rs-vpn.json").read_text(encoding="utf-8"))
    vpn_route_doms = [d for r in rs_vpn_doc["rules"] for d in (r.get("domain_suffix") or [])]
    assert "discordapp.com" in vpn_route_doms or "cdn.discordapp.com" in vpn_route_doms
    excl_file = tmp_path / "lists" / "exclude_unlocker_domains.txt"
    if excl_file.is_file():
        excl_text = excl_file.read_text(encoding="utf-8")
        assert "cdn.discordapp.com" not in excl_text and "discordapp.com" not in excl_text


def test_b4_integration_mixed_raw_sockets_app_vpn_whole_group(tmp_path: Path) -> None:
    import json

    db_path = tmp_path / "int2.db"
    st, nk = _seed_db(db_path)
    st.save_subscription(
        "sub-1",
        "vless://node",
        [
            VpnNode(
                tag="vless-1",
                name="VLESS Node",
                protocol="vless",
                server="203.0.113.88",
                server_port=443,
                raw_outbound={
                    "type": "vless",
                    "server": "203.0.113.88",
                    "server_port": 443,
                    "uuid": "00000000-0000-0000-0000-000000000001",
                },
            ).model_dump()
        ],
    )
    launcher = r"c:\games\mygame\launcher.exe"
    game = r"c:\games\mygame\game.exe"
    anticheat = r"c:\games\mygame\anticheat.exe"
    st.upsert_app(launcher, install_root=r"c:\games\mygame", has_raw_sockets=False, route_mode="auto")
    st.upsert_app(game, install_root=r"c:\games\mygame", has_raw_sockets=True, route_mode="auto")
    st.upsert_app(anticheat, install_root=r"c:\games\mygame", has_raw_sockets=True, route_mode="auto")
    st.upsert_app_edge(launcher, game, "parent")
    st.upsert_app_edge(game, anticheat, "parent")
    st.upsert_app_domain(launcher, "auth.mygame.example")
    st.upsert_app_domain(game, "match.mygame.example")

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    try:
        eng.app_graph.set_route_mode(st, game, "vpn", include_group=True)
    finally:
        st.close()

    eng.trigger_apply_configs()
    sb_cfg = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    route_rules = sb_cfg["route"]["rules"]
    vpn_procs = {
        p.lower()
        for rule in route_rules
        if rule.get("outbound") == "vpn-select"
        for p in (rule.get("process_name") or [])
    }
    vpn_doms = {
        d.lower()
        for rule in route_rules
        if rule.get("outbound") == "vpn-select"
        for d in (rule.get("domain_suffix") or [])
    }
    rs_avpn = json.loads((tmp_path / "configs" / "rules" / "rs-apps-vpn.json").read_text(encoding="utf-8"))
    vpn_procs = {p.lower() for r in rs_avpn["rules"] for p in (r.get("process_name") or [])}
    rs_vpn = json.loads((tmp_path / "configs" / "rules" / "rs-vpn.json").read_text(encoding="utf-8"))
    vpn_doms = {d.lower() for r in rs_vpn["rules"] for d in (r.get("domain_suffix") or [])}
    assert {"launcher.exe", "game.exe", "anticheat.exe"} <= vpn_procs
    assert {"auth.mygame.example", "match.mygame.example"} <= vpn_doms
    # No port-splitting on process rules (applies to all TCP & UDP ports)
    for rule in route_rules:
        if rule.get("outbound") == "vpn-select" and any(
            p.lower() in {"launcher.exe", "game.exe", "anticheat.exe"} for p in (rule.get("process_name") or ())
        ):
            assert "port" not in rule and "port_range" not in rule

    assert sb_cfg["dns"]["final"] == "dns-vpn"
    assert any(
        r.get("server") == "dns-vpn" and set(r.get("rule_set") or []) >= {"rs-vpn", "rs-apps-vpn"}
        for r in sb_cfg["dns"]["rules"]
    )

