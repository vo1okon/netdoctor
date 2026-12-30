"""Tests for v0.7.4: Full-featured dpi_only ('Без VPN') mode."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from netdoctor.clash_api import classify_clash_connection
from netdoctor.config_gen import generate_singbox_config, generate_winws2_udp_config
from netdoctor.core.engine import DPI_ONLY_NEEDS_VPN_REASON, NetdoctorEngine
from netdoctor.models import Decision, Protocol, Strategy
from netdoctor.storage import Storage

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=str(tmp_path / "netdoctor.db"),
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=BIN_DIR,
    )


def test_dpi_only_build_stack_specs_omits_xray_and_demotion_loop(tmp_path: Path) -> None:
    """In dpi_only, xray.exe is never included in stack specs and _start_demotion_loop is a no-op."""
    engine = _make_engine(tmp_path)
    st = Storage(engine.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
        st.set_setting("telegram_mode", "transparent")
    finally:
        st.close()

    fake_xray = tmp_path / "configs" / "xray.json"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text('{"inbounds":[{"port":10888}]}', encoding="utf-8")
    fake_sb = tmp_path / "configs" / "sing-box.json"
    fake_sb.write_text("{}", encoding="utf-8")

    specs = engine._build_stack_specs(
        winws_args=[],
        singbox_file=fake_sb,
        xray_file=fake_xray,
        xray_bridge_count=3,
        winws2_tcp_args=["--lua-init=@lua/zapret-lib.lua"],
        winws2_udp_args=["--lua-init=@lua/zapret-lib.lua"],
    )
    names = [s[0] for s in specs]
    assert "xray" not in names
    assert "winws2-tcp" in names
    assert "winws2-udp" in names
    assert "sing-box" in names

    # _start_demotion_loop must not spawn a thread in dpi_only
    engine._start_demotion_loop()
    assert engine._demotion_thread is None

    # schedule_demotion_tick_if_due must return False in dpi_only
    with patch.object(engine, "_collect_processes_state", return_value={"sing-box": {"running": True}}):
        assert engine.schedule_demotion_tick_if_due() is False


def test_dpi_only_singbox_config_quic_block_smartdns_and_check(tmp_path: Path) -> None:
    """Generated sing-box.json in dpi_only has QUIC block + SmartDNS and passes sing-box.exe check."""
    rs_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    decs = [
        Decision(
            network_key="AS1:home",
            domain="chatgpt.com",
            protocol=Protocol.TLS,
            layer="dns",
            strategy_id="smartdns",
            status="active",
        ),
        Decision(
            network_key="AS1:home",
            domain="youtube.com",
            protocol=Protocol.QUIC,
            layer="dpi",
            strategy_id="quic_fallback_tcp",
            status="active",
        ),
    ]
    cfg = generate_singbox_config(
        decs,
        vpn_nodes=[],
        output_path=cfg_path,
        ruleset_dir=rs_dir,
        write_rulesets=True,
        routing_mode="dpi_only",
        smartdns_available=True,
        quic_policy="reject",
        quic_blocked_domains=["youtube.com", "discord.com"],
        enable_tun=True,
        enable_ipv6_tun=False,
        country_cc="ru",
    )
    # QUIC reject rule exists and targets UDP/443 only (does not break Discord voice or games)
    route_rules = cfg["route"]["rules"]
    assert any(
        r.get("rule_set") == ["rs-quic-reject"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
        for r in route_rules
    )
    assert not any(
        r.get("network") == "udp" and r.get("action") == "reject" and r.get("port") != 443
        for r in route_rules
    )
    # SmartDNS server rule is present
    dns_rules = cfg["dns"]["rules"]
    assert any(r.get("rule_set") == ["rs-smartdns"] for r in dns_rules) or any(
        "smartdns" in str(r.get("server") or "") for r in dns_rules
    )
    # SmartDNS classification helper
    layer, _ = classify_clash_connection(
        {"chains": ["direct"], "rule": "rule_set=rs-smartdns", "metadata": {"host": "chatgpt.com"}}
    )
    assert layer == "dns"

    sb_exe = BIN_DIR / "sing-box.exe"
    if sb_exe.is_file():
        chk = subprocess.run(
            [str(sb_exe), "check", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert chk.returncode == 0, f"sing-box check failed: {chk.stderr}\n{json.dumps(cfg, indent=2)[:2000]}"


def test_dpi_only_udp_discord_voice_and_game_filter(tmp_path: Path) -> None:
    """winws2-udp always enables Discord voice/STUN profile and passes Game Filter in dpi_only."""
    strats = {
        "quic_fake": Strategy(
            id="quic_fake",
            name="QUIC fake",
            protocol=Protocol.QUIC,
            family="quic",
            args_template=["--lua-desync=fake:blob=fake_default_quic:repeats=6"],
        )
    }
    decs = [
        Decision(
            network_key="AS1:home",
            domain="youtube.com",
            protocol=Protocol.QUIC,
            layer="dpi",
            strategy_id="quic_fake",
            status="active",
        )
    ]
    udp_off = generate_winws2_udp_config(
        decisions=decs,
        strategies=strats,
        lists_dir=tmp_path / "lists",
        bin_dir=BIN_DIR,
        enable_game_udp_first_packet=False,
    )
    assert "--wf-udp-out=443,19294-19344,50000-50100" in udp_off
    assert "--filter-udp=19294-19344,50000-50100" in udp_off
    assert "--filter-l7=discord,stun" in udp_off
    assert "--filter-udp=1024-65535" not in udp_off

    udp_on = generate_winws2_udp_config(
        decisions=decs,
        strategies=strats,
        lists_dir=tmp_path / "lists",
        bin_dir=BIN_DIR,
        enable_game_udp_first_packet=True,
    )
    assert "--wf-udp-out=443,1024-65535" in udp_on
    assert "--filter-udp=19294-19344,50000-50100" in udp_on
    assert "--filter-udp=1024-65535" in udp_on


def test_dpi_only_find_best_bypass_returns_needs_vpn(tmp_path: Path) -> None:
    """When Direct, DPI, and SmartDNS all fail in dpi_only, returns needs_vpn=True with verdict_reason."""
    engine = _make_engine(tmp_path)
    st = Storage(engine.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
    finally:
        st.close()

    with patch("netdoctor.core.engine.run_strategy_pipeline") as mock_pipe:
        async def _fail_all(**kwargs):
            # Confirm VPN step is disabled in dpi_only even if DB had VPN nodes
            assert kwargs.get("vpn_available") is False
            assert kwargs.get("layers") == ("direct", "dpi", "dns")
            return {
                "decision": None,
                "tried": [
                    {"layer": "direct", "ok": False},
                    {"layer": "dpi", "ok": False},
                    {"layer": "dns", "ok": False},
                ],
                "budget": "interactive",
                "requires_admin": False,
                "skipped": None,
            }

        mock_pipe.side_effect = _fail_all
        res = engine.find_best_bypass_for_domain(
            "gemini.google.com",
            probe_fn=lambda _d, **_kw: {"ok": False, "status_code": 403},
        )

    assert res["ok"] is False
    assert res["needs_vpn"] is True
    assert res["verdict_reason"] == DPI_ONLY_NEEDS_VPN_REASON
    assert "не открыли сайт" in res["verdict_reason"]
    assert "—" not in res["verdict_reason"]


def test_dpi_only_calibrate_and_health_check_mocked(tmp_path: Path) -> None:
    """calibrate_dpi_only persists winner per network_key and run_dpi_health_check returns 4 statuses."""
    engine = _make_engine(tmp_path)
    st = Storage(engine.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
    finally:
        st.close()

    def _fake_calib_probe(host: str, strat_id: str) -> dict:
        if strat_id:
            return {"ok": True, "status_code": 200, "latency_ms": 120.0}
        return {"ok": False, "status_code": None, "latency_ms": None}

    with (
        patch.object(engine, "trigger_apply_configs", return_value={}),
        patch.object(engine, "reload_winws2_if_changed") as mock_reload,
    ):
        res = engine.calibrate_dpi_only(force=True, probe_fn=_fake_calib_probe, timeout_sec=5.0)
    mock_reload.assert_not_called()

    assert res["ok"] is True
    assert res["passed"] == 3
    assert res["total"] == 3
    assert res["strategy_id"]
    assert res["cached"] is False

    # Outcomes must be recorded into StrategyRanker (strategy_stats) for this network_key
    st_check = Storage(engine.db_path)
    try:
        stats_rows = st_check.list_strategy_stats(res["network_key"])
        assert any(r["strategy_id"] == res["strategy_id"] and float(r["ewma_wins"]) > 0 for r in stats_rows)
    finally:
        st_check.close()

    # Re-calling with force=False returns cached winner for this network_key
    res_cached = engine.calibrate_dpi_only(force=False, probe_fn=_fake_calib_probe)
    assert res_cached["ok"] is True
    assert res_cached["cached"] is True
    assert res_cached["strategy_id"] == res["strategy_id"]

    # Health check returns all 4 keys
    def _fake_hc_probe(target: str) -> dict:
        return {"status": "ok" if target != "smartdns" else "warn", "latency_ms": 42.0, "detail": target}

    hc = engine.run_dpi_health_check(probe_fn=_fake_hc_probe)
    assert hc["ok"] is True
    for k in ("youtube", "discord", "telegram", "smartdns"):
        assert k in hc
        assert hc[k]["status"] in ("ok", "warn", "fail")
    assert hc["smartdns"]["status"] == "warn"


def test_calibrate_dpi_only_prefers_discord_and_demotes_vk_kyber(tmp_path: Path) -> None:
    bin_dir = tmp_path / "b"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    engine = _make_engine(tmp_path)
    engine.bin_dir = bin_dir
    try:
        st = engine._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        engine._seed_default_strategies(st)

        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs):
            from netdoctor.models import Decision, Protocol

            if domain == "discord.com":
                return Decision(
                    network_key=network_key,
                    domain=domain,
                    protocol=Protocol.TLS,
                    layer="dpi",
                    strategy_id="tls_multisplit_sni",
                    ttfb_ms=110.0,
                )
            if domain == "www.youtube.com":
                return Decision(
                    network_key=network_key,
                    domain=domain,
                    protocol=Protocol.TLS,
                    layer="dpi",
                    strategy_id="tls_fakedsplit_vk_kyber",
                    ttfb_ms=60.0,
                )
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_simple_fake_badseq",
                ttfb_ms=70.0,
            )

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves),
            patch.object(engine, "trigger_apply_configs", return_value={}),
        ):
            res = engine.calibrate_dpi_only(force=True, timeout_sec=10.0)

        assert res["ok"] is True
        # Independent per-family winners (no Discord tie-breaker and no vk_kyber demotion).
        assert res["best_tls_by_family"] == {
            "video": "tls_fakedsplit_vk_kyber",
            "cloudflare": "tls_multisplit_sni",
            "general": "tls_simple_fake_badseq",
        }
        assert res["strategy_id"] == "tls_simple_fake_badseq"
        decs = {
            d.domain: d.strategy_id
            for d in st.get_decisions(res["network_key"], active_only=True)
            if d.protocol.value == "tls"
        }
        for d_dom in (
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
            "gateway.discord.gg",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "images-ext-1.discordapp.net",
            "images-ext-2.discordapp.net",
            "discord-attachments-uploads-prd.storage.googleapis.com",
        ):
            assert decs.get(d_dom) == "tls_multisplit_sni"
    finally:
        engine.close_storage()


def test_find_best_bypass_dpi_only_stream_shard_failure_guards_best_tls(tmp_path: Path) -> None:
    from netdoctor.models import Decision, Protocol

    engine = _make_engine(tmp_path)
    try:
        st = engine._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        engine._seed_default_strategies(st)
        net_key = engine._resolve_network_info(st)[0]
        st.save_network_profile(net_key, base_dns_id="quad9", best_tls_strategy="tls_multisplit_sni")

        winner = Decision(
            network_key=net_key,
            domain="googlevideo.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fakedsplit_vk_kyber",
            fallback_strategies=["tls_rostelecom_multidisorder"],
            ttfb_ms=50.0,
        )

        async def _fake_discover(*_a, **_kw):
            return "rr1---sn-test.googlevideo.com"

        async def _fake_probe_shard(*_a, **_kw):
            return {"ok": False, "latency_ms": 999.0, "error": "stall"}

        with (
            patch(
                "netdoctor.core.engine.run_strategy_pipeline",
                return_value={"ok": True, "winner": winner, "tried": []},
            ),
            patch("netdoctor.core.engine.discover_stream_shard", side_effect=_fake_discover),
            patch("netdoctor.core.engine.probe_stream_shard", side_effect=_fake_probe_shard),
            patch.object(engine, "apply_dpi_route_hot_reload", return_value={"hot_reloaded": True}),
            patch.object(engine, "trigger_apply_configs", return_value={}),
        ):
            engine.find_best_bypass_for_domain("googlevideo.com")

        prof = st.get_network_profile(net_key) or {}
        assert prof.get("best_tls_strategy") == "tls_multisplit_sni"
    finally:
        engine.close_storage()


def test_auto_heal_fast_0b_and_16kb_stall_in_dpi_only_logs_trigger(
    tmp_path: Path,
    monkeypatch,
    caplog,
) -> None:
    import asyncio
    import logging
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace

    import netdoctor.orchestrators as orch_mod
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
    )
    from netdoctor.orchestrators import RealtimeConnectionMonitor

    engine = _make_engine(tmp_path)
    try:
        st = engine._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        st.set_setting("active_zapret_preset_id", "auto")
        engine._seed_default_strategies(st)
        net_key = st.upsert_network(
            NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:ff")
        )
        # Existing active DPI decisions (default slot 1) + a pinned domain
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="stall-zero.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                fallback_strategies=["tls_fakedsplit_vk_kyber"],
                status="active",
            )
        )
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="stall-16k.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                fallback_strategies=["tls_fakedsplit_vk_kyber"],
                status="active",
            )
        )
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="pinned-site.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                pinned=True,
            )
        )

        # 1. Verify scan thresholds: 0B stall at >= 1.5s, 16KB stall at >= 1.0s, idle keep-alive ignored
        mon = engine.orchestrator.monitor
        now_clk = [1000.0]
        mon._clock_fn = lambda: now_clk[0]
        monkeypatch.setattr(RealtimeConnectionMonitor, "_read_inet_connections", staticmethod(lambda: []))

        now_iso = lambda age_s: (datetime.now(timezone.utc) - timedelta(seconds=age_s)).isoformat().replace("+00:00", "Z")
        base_conns = [
            {
                "id": "c-0b-young",
                "upload": 900,
                "download": 0,
                "start": now_iso(0.8),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.11",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "young.example",
                },
            },
            {
                "id": "c-0b-stale",
                "upload": 900,
                "download": 0,
                "start": now_iso(1.8),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.12",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "stall-zero.example",
                },
            },
            {
                "id": "c-16k",
                "upload": 1200,
                "download": 16000,
                "start": now_iso(5.0),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.13",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "stall-16k.example",
                },
            },
            {
                "id": "c-idle-ws",
                "upload": 1200,
                "download": 16000,
                "start": now_iso(20.0),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.14",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "ws-idle.example",
                },
            },
            {
                "id": "c-ru-0b",
                "upload": 900,
                "download": 0,
                "start": now_iso(5.0),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.15",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "service.example.ru",
                },
            },
            {
                "id": "c-pinned-0b",
                "upload": 900,
                "download": 0,
                "start": now_iso(5.0),
                "metadata": {
                    "processPath": r"C:\Apps\chrome.exe",
                    "destinationIP": "198.51.100.16",
                    "destinationPort": 443,
                    "network": "tcp",
                    "host": "pinned-site.example",
                },
            },
        ]
        # Tick 1 seeds byte snapshot baseline
        r1 = mon.scan_active_connections(st, tmp_path / "logs", net_key=net_key, clash_connections=base_conns)
        by_d1 = {r["domain"]: r for r in r1}
        assert by_d1["young.example"]["socket_status"] == "ESTABLISHED"
        assert by_d1["stall-zero.example"]["socket_status"] == "STALLED"
        assert by_d1["ws-idle.example"]["socket_status"] == "ESTABLISHED"

        # Tick 2 at +1.1s: stall-16k upload grew while download stayed frozen -> 16KB_STALL; ws-idle unchanged -> ESTABLISHED
        now_clk[0] = 1001.1
        tick2_conns = [dict(c) for c in base_conns]
        tick2_conns[2] = {**base_conns[2], "upload": 2200}
        r2 = mon.scan_active_connections(st, tmp_path / "logs", net_key=net_key, clash_connections=tick2_conns)
        by_d2 = {r["domain"]: r for r in r2}
        assert by_d2["stall-16k.example"]["socket_status"] == "16KB_STALL"
        assert by_d2["ws-idle.example"]["socket_status"] == "ESTABLISHED"

        # 2. _collect_fix_candidates skips RU domains and maps 0B_stall / 16kb_stall reasons
        cands = mon._collect_fix_candidates(r2, tmp_path / "logs", max_domains=5)
        cand_map = {dom: reason for dom, _proc, reason in cands}
        assert "service.example.ru" not in cand_map
        assert "ws-idle.example" not in cand_map
        assert cand_map["stall-zero.example"] == "0B_stall"
        assert cand_map["stall-16k.example"] == "16kb_stall"

        # 3. auto_heal_connections in dpi_only heals BOTH immediately (1-strike) and skips pinned
        async def _fake_net(timeout: float = 2.0):
            return NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="aa:bb:cc:dd:ee:ff")

        async def _fake_probes(domain: str, timeout: float = 2.0):
            if "16k" in domain:
                return ProbesSummary(
                    dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.13"], doh_ips=["198.51.100.13"]),
                    tcp=TcpProbeResult(result="ok", rtt_ms=20.0, target_ip="198.51.100.13"),
                    tls=TlsProbeResult(real_sni="ok", neutral_sni="ok"),
                    stall=StallProbeResult(result="ok", bytes_read=15000),
                    quic=QuicProbeResult(result="ok"),
                )
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.12"], doh_ips=["198.51.100.12"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=20.0, target_ip="198.51.100.12"),
                tls=TlsProbeResult(real_sni="reset", neutral_sni="ok"),
                stall=StallProbeResult(result="ok"),
                quic=QuicProbeResult(result="ok"),
            )

        monkeypatch.setattr(orch_mod, "detect_network_fingerprint", _fake_net)
        monkeypatch.setattr(orch_mod, "run_domain_probes", _fake_probes)
        monkeypatch.setattr(
            orch_mod,
            "check_tls_certificate_and_dns_stub",
            lambda *_a, **_kw: asyncio.sleep(0, result={"ok": True, "stage": "ok"}),
        )
        monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
        monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
        monkeypatch.setattr(engine, "_collect_processes_state", lambda: {"sing-box": {"running": True}, "winws2-tcp": {"running": True}})
        monkeypatch.setattr(engine, "apply_dpi_route_hot_reload", lambda *a, **kw: {"ok": True, "hot_reloaded": True})
        now_clk[0] = 1002.2
        tick3_conns = [dict(c) for c in base_conns]
        tick3_conns[2] = {**base_conns[2], "upload": 3200}
        engine.clash_api = SimpleNamespace(get_connections_sync=lambda: {"connections": tick3_conns})

        with caplog.at_level(logging.INFO, logger="netdoctor.orchestrators"):
            res = asyncio.run(mon.auto_heal_connections(engine, max_domains_per_tick=5))

        healed_domains = {item["domain"] for item in res["healed"]}
        assert "stall-zero.example" in healed_domains
        assert "stall-16k.example" in healed_domains
        assert "pinned-site.example" not in healed_domains
        assert "service.example.ru" not in healed_domains

        trigger_logs = [rec.getMessage() for rec in caplog.records if "auto_heal trigger:" in rec.getMessage()]
        assert any("domain=stall-zero.example" in m and "reason=0B_stall" in m and "reaction=" in m for m in trigger_logs)
        assert any("domain=stall-16k.example" in m and "reason=16kb_stall" in m and "reaction=" in m for m in trigger_logs)
    finally:
        engine.close_storage()


def test_auto_heal_loop_starts_and_stops_in_dpi_only(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    try:
        st = engine._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        engine._auto_heal_poll_interval_sec = 60.0
        engine._start_auto_heal_loop()
        t = engine._auto_heal_thread
        assert t is not None and t.is_alive() and t.name == "netdoctor-auto-heal-loop"
        engine._stop_auto_heal_loop()
        assert engine._auto_heal_thread is None
        assert engine._auto_heal_stop_event.is_set()
    finally:
        engine.close_storage()
