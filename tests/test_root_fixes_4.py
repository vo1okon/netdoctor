"""Targeted tests for the 4 root-cause fixes:
1. WinDivert ERROR_DEV_NOT_EXIST serialization/retry + no sc stop + hot-reload avoidance.
2. Ban QUIC (UDP/443) escalation to VPN (selector, dynamics, config_gen).
3. Fast 1-step triage on clean DB + game launcher TCP:443 DPI hot-reload without VPN.
4. Google AI /sorry & HTTP 429 anti-bot detection in SmartDNS & connectivity probe.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import netdoctor.core.calibration as cal_mod
import netdoctor.core.engine as engine_mod
import netdoctor.orchestrators as orch_mod
import netdoctor.probes as probes_mod
import netdoctor.supervisor as sup_mod
from netdoctor.config_gen import build_singbox_rulesets_payload
from netdoctor.dynamics import promote_fallback_on_failure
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
)
from netdoctor.selector import DEFAULT_STRATEGIES, select_best_strategy
from netdoctor.storage import Storage


def test_supervisor_no_sc_stop_and_retries_windivert_dev_not_exist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    logs_dir = tmp_path / "logs"

    sc_calls: list[str] = []
    monkeypatch.setattr(sup_mod, "cleanup_foreign_windivert_service", lambda *_a, **_kw: sc_calls.append("called") or [])
    monkeypatch.setattr(sup_mod, "_WINDIVERT_RETRY_BACKOFFS", (0.01, 0.02))

    marker = tmp_path / "attempt.txt"
    script = (
        "import pathlib, sys, time; "
        f"m = pathlib.Path({str(marker)!r}); "
        "n = int(m.read_text()) if m.exists() else 0; "
        "m.write_text(str(n + 1)); "
        "print('windivert: error opening filter: A device which does not exist was specified.' if n == 0 else 'windivert initialized. capture is started.', flush=True); "
        "sys.exit(1) if n == 0 else time.sleep(2.0)"
    )

    sup = sup_mod.ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir, state_path=tmp_path / "state.json")
    proc = sup.start_process("winws2-tcp", [sys.executable, "-c", script], cwd=bin_dir)
    try:
        assert sc_calls == []
        assert proc.poll() is None
        assert int(marker.read_text()) == 2
    finally:
        sup.stop_all()


def test_reload_running_services_skips_restart_when_hashes_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = engine_mod.NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    applied = eng.trigger_apply_configs()
    eng._last_winws2_hash = eng._winws2_split_hash(applied)
    sb_path = Path(applied["singbox_config"]).resolve()
    import hashlib

    eng._last_singbox_hash = hashlib.sha256(sb_path.read_bytes()).hexdigest()
    eng._last_xray_hash = ""

    reloaded_calls: list[str] = []
    monkeypatch.setattr(engine_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {"winws2-tcp": {"running": True}, "winws2-udp": {"running": True}, "sing-box": {"running": True}},
    )
    monkeypatch.setattr(eng, "reload_winws2", lambda *a, **kw: reloaded_calls.append("winws2") or {"ok": True})
    monkeypatch.setattr(eng, "reload_singbox", lambda *a, **kw: reloaded_calls.append("singbox") or {"ok": True})

    res = eng._reload_running_services(winws2=True, singbox=True)
    assert res["ok"] is True
    assert reloaded_calls == []


def test_quic_never_escalates_to_vpn_and_excluded_from_rs_vpn(tmp_path: Path) -> None:
    # 1. selector with evaluator=None and vpn_available=True -> quic_fallback_tcp
    dec_none = asyncio.run(
        select_best_strategy(
            network_key="AS1:home:g",
            domain="discord.com",
            ip="162.159.135.232",
            verdicts=[VerdictClass.QUIC_BLOCK],
            protocol=Protocol.QUIC,
            evaluator=None,
            vpn_available=True,
        )
    )
    assert dec_none.layer == "dpi"
    assert dec_none.strategy_id == "quic_fallback_tcp"

    # 2. selector with always-failing evaluator and vpn_available=True -> quic_fallback_tcp
    async def _fail_eval(dom: str, ip: str, strat: Any) -> Any:
        from netdoctor.selector import CandidateEvaluation

        return CandidateEvaluation(strategy=strat, success_rate=0.0, ttfb_ms=9999.0, throughput_kbps=0.0)

    dec_fail = asyncio.run(
        select_best_strategy(
            network_key="AS1:home:g",
            domain="discord.com",
            ip="162.159.135.232",
            verdicts=[VerdictClass.QUIC_BLOCK],
            candidates=[s for s in DEFAULT_STRATEGIES if s.protocol == Protocol.QUIC and s.id != "quic_fallback_tcp"],
            protocol=Protocol.QUIC,
            evaluator=_fail_eval,
            vpn_available=True,
        )
    )
    assert dec_fail.layer == "dpi"
    assert dec_fail.strategy_id == "quic_fallback_tcp"

    # 3. dynamics.promote_fallback_on_failure -> quic_fallback_tcp instead of vpn-select
    st = Storage(tmp_path / "dyn.db")
    try:
        st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="Test"))
        qdec = Decision(
            network_key="AS1:home:",
            domain="discord.com",
            protocol=Protocol.QUIC,
            layer="dpi",
            strategy_id="quic_fake_google_repeats6",
            fallback_strategies=[],
        )
        promoted = promote_fallback_on_failure(st, qdec, vpn_available=True)
        assert promoted.layer == "dpi"
        assert promoted.strategy_id == "quic_fallback_tcp"
    finally:
        st.close()

    # 4. config_gen never puts Protocol.QUIC into rs-vpn; puts it into rs-quic-reject
    payload = build_singbox_rulesets_payload(
        decisions=[
            Decision(
                network_key="AS1:home:",
                domain="discord.com",
                protocol=Protocol.QUIC,
                layer="vpn",
                strategy_id="vpn-select",
            )
        ]
    )
    vpn_rules = payload["rs-vpn"]
    vpn_suffixes = [d for r in vpn_rules for d in r.get("domain_suffix", [])]
    quic_reject_suffixes = [d for r in payload["rs-quic-reject"] for d in r.get("domain_suffix", [])]
    assert "discord.com" not in vpn_suffixes
    assert "discord.com" in quic_reject_suffixes


def test_calibration_uses_fast_triage_and_game_tcp443_heals_dpi_without_vpn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    st = Storage(tmp_path / "cal_fast.db")
    try:
        fast_calls: list[str] = []
        slow_calls: list[str] = []

        async def _fake_net(timeout: float = 2.5) -> NetworkFingerprint:
            return NetworkFingerprint(asn=42, kind=NetworkKind.HOME, isp="FastISP")

        async def _fake_fast(dom: str, **_kw: Any) -> ProbesSummary:
            fast_calls.append(dom)
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["1.1.1.1"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=10.0, target_ip="1.1.1.1"),
                tls=TlsProbeResult(real_sni="reset" if dom == "discord.com" else "ok", neutral_sni="skipped", ttfb_ms=12.0),
                stall=StallProbeResult(result="ok", bytes_read=20000, throughput_kbps=1000.0),
                quic=QuicProbeResult(result="skipped"),
            )

        async def _fail_slow(*_a: Any, **_kw: Any) -> ProbesSummary:
            slow_calls.append("called")
            raise AssertionError("calibrate_network should not call slow run_domain_probes")

        monkeypatch.setattr(cal_mod, "detect_network_fingerprint", _fake_net)
        monkeypatch.setattr(cal_mod, "run_fast_triage_probes", _fake_fast)
        monkeypatch.setattr(probes_mod, "run_domain_probes", _fail_slow)

        res = asyncio.run(
            cal_mod.calibrate_network(
                st,
                base_dns_probe_fn=lambda s: asyncio.sleep(0, result={"ok": True, "latency_ms": 5.0, "ip": s["ip"]}),
                strategy_eval_fn=lambda targets, nk, **_kw: asyncio.sleep(
                    0,
                    result={
                        d: Decision(network_key=nk, domain=d, protocol=Protocol.TLS, layer="dpi", strategy_id="tls_alt1_199_fake_fakedsplit")
                        for d, _ip, _v in targets
                    },
                ),
            )
        )
        assert len(fast_calls) == len(cal_mod.CALIBRATION_BEACONS)
        assert slow_calls == []
        assert res["quic_blocked"] is True
    finally:
        st.close()

    # Game TCP:443 needs_fix heals to DPI in dpi_routes.tsv without VPN escalation
    eng = engine_mod.NetdoctorEngine(
        db_path=tmp_path / "game.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    st_g = Storage(eng.db_path)
    try:
        net = NetworkFingerprint(asn=42, kind=NetworkKind.HOME, isp="FastISP")
        nk = st_g.upsert_network(net)
        eng._seed_default_strategies(st_g)
        st_g.save_subscription(
            "sub1",
            "vless://test",
            [{"tag": "vpn-1", "protocol": "vless", "server": "1.2.3.4", "port": 443, "alive": True, "latency_ms": 40.0}],
        )
    finally:
        st_g.close()

    mon = eng.orchestrator.monitor
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", lambda **_kw: asyncio.sleep(0, result=net))
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {"winws2-tcp": {"running": True}, "winws2-udp": {"running": True}, "sing-box": {"running": True}},
    )
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "domain": "public-ubiservices.ubi.com",
                "protocol": "tls",
                "remote_port": 443,
                "process": "RainbowSix_DX12.exe",
                "health": "needs_fix",
                "socket_status": "SYN_SENT",
                "layer": "direct",
                "has_decision": False,
            }
        ],
    )
    monkeypatch.setattr(
        orch_mod,
        "run_domain_probes",
        lambda dom, **_kw: asyncio.sleep(
            0,
            result=ProbesSummary(
                domain=dom,
                dns=DnsProbeResult(domain=dom, system="ok", doh="ok", system_ips=["203.0.113.50"], doh_ips=["203.0.113.50"]),
                tcp=TcpProbeResult(target_ip="203.0.113.50", result="ok", rtt_ms=15.0),
                tls=TlsProbeResult(real_sni="reset", neutral_sni="skipped"),
                stall=StallProbeResult(result="skipped"),
                quic=QuicProbeResult(result="skipped"),
            ),
        ),
    )

    async def _fake_wave(dom: str, ip: str, net_key: str, **_kw: Any) -> Decision:
        return Decision(
            network_key=net_key,
            domain=dom,
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_alt1_199_fake_fakedsplit",
        )

    monkeypatch.setattr(orch_mod, "evaluate_domain_parallel_waves", _fake_wave)
    full_reloads: list[str] = []
    monkeypatch.setattr(eng, "reload_winws2_if_changed", lambda **_kw: full_reloads.append("winws2") or {"ok": True})
    monkeypatch.setattr(eng, "reload_singbox_if_changed", lambda **_kw: full_reloads.append("singbox") or {"ok": True})

    res_ah = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert len(res_ah["healed"]) == 1
    assert res_ah["healed"][0]["layer"] == "dpi"
    assert res_ah["healed"][0]["domain"] == "public-ubiservices.ubi.com"
    assert full_reloads == []
    tsv = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "public-ubiservices.ubi.com\t" in tsv


def test_smartdns_and_connectivity_reject_google_sorry_and_429(monkeypatch: pytest.MonkeyPatch) -> None:
    dns_orch = orch_mod.DnsLayerOrchestrator()
    srv = {"id": "comss_dns", "name": "Comss", "ip": "91.107.124.176", "category": "ai_bypass", "doh_url": None}

    monkeypatch.setattr(orch_mod, "_query_udp_dns_physical", lambda *_a, **_kw: asyncio.sleep(0, result=["48.102.233.174"]))
    monkeypatch.setattr(orch_mod, "probe_tcp", lambda *_a, **_kw: asyncio.sleep(0, result=TcpProbeResult(result="ok", rtt_ms=20.0, target_ip="48.102.233.174")))
    monkeypatch.setattr(orch_mod, "_single_tls_handshake", lambda *_a, **_kw: asyncio.sleep(0, result=("ok", 25.0)))

    # 302 -> https://www.google.com/sorry/index must fail SmartDNS proxy validation
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *_a, **_kw: asyncio.sleep(
            0,
            result=StallProbeResult(
                result="ok",
                bytes_read=512,
                http_status=302,
                location="https://www.google.com/sorry/index?continue=https://gemini.google.com/",
            ),
        ),
    )
    res_sorry = asyncio.run(
        dns_orch.probe_dns_server_for_domain("gemini.google.com", srv, baseline_ips=["142.250.185.14"])
    )
    assert res_sorry["ok"] is False
    assert res_sorry["proxy_valid"] is False

    # HTTP 429 must also fail SmartDNS proxy validation
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *_a, **_kw: asyncio.sleep(0, result=StallProbeResult(result="ok", bytes_read=512, http_status=429)),
    )
    res_429 = asyncio.run(
        dns_orch.probe_dns_server_for_domain("gemini.google.com", srv, baseline_ips=["142.250.185.14"])
    )
    assert res_429["ok"] is False
    assert res_429["proxy_valid"] is False

    # probe_domain_connectivity rejects 302 -> /sorry on gemini.google.com
    class _FakeResp:
        status_code = 302
        headers = {"location": "https://www.google.com/sorry/index", "content-type": "text/html"}
        content = b"sorry"

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        async def aiter_bytes(self):
            yield b"sorry"

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeClient":
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        async def get(self, *_a: Any, **_kw: Any) -> _FakeResp:
            return _FakeResp()

        def stream(self, *_a: Any, **_kw: Any) -> _FakeResp:
            return _FakeResp()

    monkeypatch.setattr(probes_mod, "probe_dns", lambda *_a, **_kw: asyncio.sleep(0, result=DnsProbeResult(system="ok", doh="ok", doh_ips=["142.250.185.14"])))
    monkeypatch.setattr(probes_mod, "probe_tcp", lambda *_a, **_kw: asyncio.sleep(0, result=TcpProbeResult(result="ok", rtt_ms=10.0, target_ip="142.250.185.14")))
    monkeypatch.setattr(probes_mod.httpx, "AsyncClient", _FakeClient)

    conn_res = asyncio.run(probes_mod.probe_domain_connectivity("gemini.google.com", proxy_url="http://127.0.0.1:2080"))
    assert conn_res["ok"] is False
    assert conn_res["stage"] == "geo_block"


def test_lua_hot_reload_lf_only_logging_and_palette_stability(tmp_path: Path) -> None:
    from netdoctor.config_gen import (
        build_dpi_palette,
        generate_winws2_tcp_config,
        update_dpi_routes_atomic,
        write_netdoctor_router_lua,
    )

    cfg_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)

    tsv_path, ver_path, ver_tok = update_dpi_routes_atomic(cfg_dir, {"adblockplus.org": 3, "discord.com": 2})
    assert b"\r" not in tsv_path.read_bytes()
    assert b"\r" not in ver_path.read_bytes()
    assert ver_tok

    lua_path = write_netdoctor_router_lua(cfg_dir, tsv_path, ver_path, bin_dir=bin_dir)
    lua_src = lua_path.read_text(encoding="utf-8")
    assert "_reload_routes_if_needed(true)" in lua_src
    assert 'gsub("\\r+$", "")' in lua_src
    assert "ERROR opening ver" in lua_src
    assert "ERROR opening tsv" in lua_src
    assert "netdoctor_router: " in lua_src

    strats = {s.id: s for s in DEFAULT_STRATEGIES}
    _, pal1 = build_dpi_palette(strats, isp_best_tls="tls_alt1_199_fake_fakedsplit")
    assert pal1["tls_alt1_199_fake_fakedsplit"] == 2
    args1, p_idx1, _ = generate_winws2_tcp_config(
        decisions=[Decision(network_key="AS1:home:", domain="a.example", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2")],
        strategies=strats,
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        bin_dir=bin_dir,
        isp_best_tls="tls_alt1_199_fake_fakedsplit",
    )
    args2, p_idx2, _ = generate_winws2_tcp_config(
        decisions=[Decision(network_key="AS1:home:", domain="b.example", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_rostelecom_multidisorder")],
        strategies=strats,
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        bin_dir=bin_dir,
        isp_best_tls="tls_alt1_199_fake_fakedsplit",
    )
    assert p_idx1 == p_idx2 == pal1
    assert args1 == args2


def test_no_restart_storm_smartdns_live_ruleset_and_adopted_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    eng = engine_mod.NetdoctorEngine(
        db_path=tmp_path / "storm.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    eng.bin_dir.mkdir(parents=True, exist_ok=True)
    (eng.bin_dir / "winws2.exe").write_bytes(b"MZ")
    st = Storage(eng.db_path)
    try:
        net = NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="TestISP")
        nk = st.upsert_network(net)
        eng._seed_default_strategies(st)
        st.save_subscription(
            "sub1",
            "vless://test",
            [
                {
                    "tag": "vpn-eu",
                    "protocol": "vless",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "alive": True,
                    "raw_outbound": {"type": "vless", "server": "198.51.100.1", "server_port": 443, "uuid": "u"},
                }
            ],
        )
        st.save_decision(
            Decision(network_key=nk, domain="blocked.example", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2")
        )
    finally:
        st.close()

    eng.ruleset_server.start()
    try:
        applied = eng.trigger_apply_configs()
        eng._record_winws2_hashes(applied)
        import hashlib

        eng._last_singbox_hash = hashlib.sha256(Path(applied["singbox_config"]).read_bytes()).hexdigest()
        eng._last_xray_hash = ""

        # Adopted hashes prevent spurious restart on first _reload_running_services
        eng_adopted = engine_mod.NetdoctorEngine(
            db_path=eng.db_path,
            configs_dir=eng.configs_dir,
            lists_dir=eng.lists_dir,
            logs_dir=eng.logs_dir,
            bin_dir=eng.bin_dir,
            ruleset_port=0,
        )
        eng_adopted._hydrate_adopted_hashes({"sing-box": {"running": True}, "winws2-tcp": {"running": True}, "winws2-udp": {"running": True}})
        assert eng_adopted._last_singbox_hash == eng._last_singbox_hash
        assert eng_adopted._last_winws2_hash == eng._last_winws2_hash

        # SmartDNS failover tick updates RuleSetServer live with ZERO sing-box restart
        sb_reloads: list[str] = []
        winws_reloads: list[str] = []
        monkeypatch.setattr(engine_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(
            eng,
            "_collect_processes_state",
            lambda: {"winws2-tcp": {"running": True, "pid": 10}, "winws2-udp": {"running": True, "pid": 11}, "sing-box": {"running": True, "pid": 12}},
        )
        monkeypatch.setattr(eng, "reload_singbox", lambda *_a, **_kw: sb_reloads.append("sb") or {"ok": True})
        monkeypatch.setattr(eng, "reload_singbox_if_changed", lambda *_a, **_kw: sb_reloads.append("sb_if") or {"ok": True})
        monkeypatch.setattr(eng, "reload_winws2_if_changed", lambda *_a, **_kw: winws_reloads.append("winws") or {"ok": True})

        async def _all_dead(_dom: str, srv: dict[str, Any]) -> dict[str, Any]:
            return {"dns_id": srv["id"], "ok": False, "proxy_valid": False, "rtt_ms": None}

        sd_res = eng.check_and_failover_smartdns_sync(force=True, probe_fn=_all_dead)
        assert sd_res["fallback_to_vpn_ai"] is True
        assert sb_reloads == []
        rs_sd_doc = json.loads(eng.ruleset_server.get_ruleset_bytes("rs-smartdns")[0])
        assert rs_sd_doc["rules"] == []
        rs_ai_doc = json.loads(eng.ruleset_server.get_ruleset_bytes("rs-vpn-ai")[0])
        assert "chatgpt.com" in rs_ai_doc["rules"][0]["domain_suffix"]

        # auto_heal_connections DPI -> VPN escalation uses Lua hot-swap + RuleSetServer, zero full restarts
        mon = eng.orchestrator.monitor
        monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
        monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
        monkeypatch.setattr(orch_mod, "detect_network_fingerprint", lambda **_kw: asyncio.sleep(0, result=net))
        monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
        monkeypatch.setattr(
            mon,
            "scan_active_connections",
            lambda *_a, **_kw: [
                {
                    "domain": "blocked.example",
                    "protocol": "tls",
                    "remote_port": 443,
                    "process": "chrome.exe",
                    "health": "needs_fix",
                    "socket_status": "SYN_SENT",
                    "layer": "dpi",
                    "has_decision": True,
                }
            ],
        )
        monkeypatch.setattr(
            orch_mod,
            "run_domain_probes",
            lambda dom, **_kw: asyncio.sleep(
                0,
                result=ProbesSummary(
                    domain=dom,
                    dns=DnsProbeResult(domain=dom, system="ok", doh="ok", doh_ips=["203.0.113.99"]),
                    tcp=TcpProbeResult(target_ip="203.0.113.99", result="timeout"),
                    tls=TlsProbeResult(real_sni="timeout", neutral_sni="timeout"),
                ),
            ),
        )
        fake_now = [1000.0]
        mon._clock_fn = lambda: fake_now[0]
        asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=1))
        fake_now[0] += 20.0
        mon.cooldown_until.clear()
        ah_res = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=1))
        assert ah_res["healed"] and ah_res["healed"][0]["layer"] == "vpn"
        assert sb_reloads == []
        assert winws_reloads == []
        rs_vpn_doms = json.loads(eng.ruleset_server.get_ruleset_bytes("rs-vpn")[0])["rules"][0]["domain_suffix"]
        assert "blocked.example" in rs_vpn_doms
        assert "blocked.example\t" not in (eng.configs_dir / "dpi_routes.tsv").read_text(encoding="ascii")

        # reload_winws2 restarts only changed sibling
        restarted_svcs: list[str] = []

        class _FakeProc:
            pid = 999
            def poll(self):
                return None

        eng._supervisor = SimpleNamespace(
            reload_process=lambda svc_name, *_a, **_kw: (restarted_svcs.append(svc_name), _FakeProc())[1],
            stop_process=lambda *_a, **_kw: None,
        )
        eng._last_winws2_svc_hashes["winws2-udp"] = "stale-udp-hash"
        r_w = eng.reload_winws2()
        assert r_w["ok"] is True
        assert restarted_svcs == ["winws2-udp"]
    finally:
        eng.ruleset_server.stop()


def test_discord_cluster_no_split_and_game_launcher_dpi_without_vpn(tmp_path: Path) -> None:
    from netdoctor.config_gen import generate_winws2_tcp_config, is_game_process
    from netdoctor.core.services import get_companion_domains

    peers = set(get_companion_domains("discord.gg"))
    assert {"discord.com", "discordapp.com", "discord.media"}.issubset(peers)
    assert is_game_process("upc.exe") is True
    assert is_game_process("UbisoftConnect.exe") is True

    decs = [
        Decision(network_key="AS1:home:", domain="discord.gg", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        Decision(network_key="AS1:home:", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2"),
    ]
    payload = build_singbox_rulesets_payload(decisions=decs)
    rs_vpn_doms = set(payload["rs-vpn"][0]["domain_suffix"])
    assert {"discord.com", "discord.gg", "discordapp.com", "discord.media"}.issubset(rs_vpn_doms)

    _, _, routes = generate_winws2_tcp_config(
        decisions=decs,
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
        configs_dir=tmp_path / "configs",
        bin_dir=tmp_path / "bin",
    )
    assert "discord.com" not in routes
    assert "discord.gg" not in routes
    assert "discordapp.com" not in routes


def test_empirical_smartdns_fallback_to_vpn_ai_and_reconcile_ai_node(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.services as services_mod
    from netdoctor.config_gen import generate_singbox_config, generate_winws2_tcp_config
    from netdoctor.models import VpnNode

    services_yaml = Path("configs/services.yaml").read_text(encoding="utf-8")
    assert "smartdns_incompatible" not in services_yaml
    assert not hasattr(services_mod, "is_smartdns_incompatible_domain")
    assert not hasattr(services_mod, "get_smartdns_incompatible_domains")

    db_path = tmp_path / "ai_emp.db"
    eng = engine_mod.NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    st = Storage(db_path)
    try:
        net = NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline", gateway_mac="00:11:22:33:44:55")
        nk = st.upsert_network(net)
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_subscription(
            "sub1",
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls#EU-1",
            [
                {
                    "tag": "EU-1",
                    "protocol": "vless",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "tag": "EU-1", "server": "198.51.100.1", "server_port": 443},
                },
                {
                    "tag": "EU-2",
                    "protocol": "vless",
                    "server": "198.51.100.2",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "tag": "EU-2", "server": "198.51.100.2", "server_port": 443},
                },
            ],
        )
    finally:
        st.close()

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline", gateway_mac="00:11:22:33:44:55")

    async def fake_roll_domain(self, domain: str, network_key: str, storage: Storage, **_kw: Any) -> Decision:
        if domain == "gemini.google.com":
            # SmartDNS failed empirically (e.g. 403 / 429 / /sorry / timeout) -> ttfb_ms=None
            return Decision(network_key=network_key, domain=domain, protocol=Protocol.TLS, layer="dns", strategy_id="smartdns", ttfb_ms=None)
        return Decision(network_key=network_key, domain=domain, protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_dns", ttfb_ms=45.0)

    monkeypatch.setattr(engine_mod, "detect_network_fingerprint", fake_net)
    monkeypatch.setattr(orch_mod.DnsLayerOrchestrator, "roll_dns_for_domain", fake_roll_domain)

    rolled = eng.roll_ai_dns_batch_sync(["gemini.google.com", "claude.ai"])
    by_dom = {d["domain"]: d for d in rolled}
    assert by_dom["gemini.google.com"]["layer"] == "vpn"
    assert by_dom["gemini.google.com"]["strategy_id"] == "vpn-ai"
    assert by_dom["claude.ai"]["layer"] == "dns"
    assert by_dom["claude.ai"]["strategy_id"] == "dns:comss_dns"

    # Companion split-IP exclusion still closes clients6.google.com when gemini.google.com is on vpn-ai
    stale_decs = [
        Decision(network_key=nk, domain="clients6.google.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_rostelecom_multidisorder"),
        Decision(network_key=nk, domain="aistudio.google.com", protocol=Protocol.TLS, layer="dns", strategy_id="dns:stormycloud"),
        Decision(network_key=nk, domain="gemini.google.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-ai"),
        Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_dns"),
    ]
    vpn_nodes = [
        VpnNode(tag="EU-1", name="EU-1", protocol="vless", server="198.51.100.1", server_port=443, raw_outbound={"type": "vless", "server": "198.51.100.1", "server_port": 443, "uuid": "u"}),
        VpnNode(tag="EU-2", name="EU-2", protocol="vless", server="198.51.100.2", server_port=443, raw_outbound={"type": "vless", "server": "198.51.100.2", "server_port": 443, "uuid": "u"}),
    ]
    rs = build_singbox_rulesets_payload(stale_decs, smartdns_domains=["chatgpt.com", "claude.ai", "gemini.google.com"], has_usable_vpn=True)
    vpn_ai_doms = set(rs["rs-vpn-ai"][0]["domain_suffix"])
    smart_doms = set(rs["rs-smartdns"][0]["domain_suffix"])
    assert {"gemini.google.com", "aistudio.google.com", "clients6.google.com"}.issubset(vpn_ai_doms)
    assert "clients6.google.com" not in smart_doms
    assert "claude.ai" in smart_doms

    cfg = generate_singbox_config(decisions=stale_decs, vpn_nodes=vpn_nodes, output_path=tmp_path / "sb.json", smartdns_domains=["chatgpt.com", "claude.ai", "gemini.google.com"])
    assert not any(s.get("tag") == "dns-stormycloud" for s in cfg["dns"]["servers"])
    vpn_ai_ob = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-ai")
    assert vpn_ai_ob["type"] == "selector"
    assert "vpn-ai-auto" in vpn_ai_ob["outbounds"]

    _, _, routes = generate_winws2_tcp_config(decisions=stale_decs, strategies={s.id: s for s in DEFAULT_STRATEGIES}, lists_dir=tmp_path / "lists", configs_dir=tmp_path / "configs", bin_dir=tmp_path / "bin")
    assert "clients6.google.com" not in routes
    assert "aistudio.google.com" not in routes

    # vpn-ai node liveness switches away from a 403/banned AI node to a clean node
    class _FakeClash:
        def __init__(self) -> None:
            self.selected: list[tuple[str, str]] = []

        async def get_proxies(self) -> dict[str, Any]:
            return {
                "vpn-ai": {"type": "Selector", "now": "vpn-ai-auto", "all": ["vpn-ai-auto", "EU-1", "EU-2", "direct"]},
                "vpn-ai-auto": {"type": "URLTest", "now": "EU-1", "all": ["EU-1", "EU-2"]},
                "EU-1": {"type": "VLESS", "history": [{"delay": 40}]},
                "EU-2": {"type": "VLESS", "history": [{"delay": 55}]},
            }

        async def measure_node_delay(self, tag: str, url: str = "", timeout_ms: int = 3500) -> dict[str, Any]:
            return {"ok": True, "delay_ms": 40.0 if tag == "EU-1" else 55.0}

        async def select_outbound(self, sel: str, target: str) -> bool:
            self.selected.append((sel, target))
            return True

    fake_clash = _FakeClash()

    async def _fake_ai_http(_dom: str, tag: str | None) -> dict[str, Any]:
        if tag == "EU-1":
            return {"ok": False, "status_code": 403, "stage": "geo_block", "error": "HTTP 403"}
        return {"ok": True, "status_code": 200}

    st2 = Storage(db_path)
    try:
        nodes = st2.get_all_subscription_nodes()
        rec = asyncio.run(
            orch_mod.VpnLayerOrchestrator().reconcile_ai_node(
                st2, nodes, clash_client=fake_clash, probe_domain="gemini.google.com", ai_probe_fn=_fake_ai_http
            )
        )
    finally:
        st2.close()
    assert rec["ok"] is True
    assert rec["action"] == "switched"
    assert rec["selected"] == "EU-2"
    assert ("vpn-ai", "EU-2") in fake_clash.selected

    # Without an AI HTTP probe channel (no proxy_url / ai_probe_fn), reconcile_ai_node must NOT trust gstatic alone
    st3 = Storage(db_path)
    try:
        nodes3 = st3.get_all_subscription_nodes()
        rec_no_chan = asyncio.run(
            orch_mod.VpnLayerOrchestrator().reconcile_ai_node(
                st3, nodes3, clash_client=fake_clash, probe_domain="gemini.google.com", proxy_url=None, ai_probe_fn=None
            )
        )
    finally:
        st3.close()
    assert rec_no_chan["ok"] is False
    assert rec_no_chan["action"] == "no_ai_probe_channel"

    # Per-cluster validate_and_select_smartdns splits passed vs failed geo_sensitive clusters empirically
    async def _cluster_probe(dom: str, srv: dict[str, Any]) -> dict[str, Any]:
        ok = srv["id"] == "comss_dns" and dom != "gemini.google.com"
        return {
            "dns_id": srv["id"],
            "name": srv["name"],
            "ip": srv["ip"],
            "category": srv.get("category"),
            "ok": ok,
            "proxy_valid": ok,
            "rtt_ms": 22.0 if ok else None,
        }

    sd_res = asyncio.run(orch_mod.DnsLayerOrchestrator().validate_and_select_smartdns(probe_fn=_cluster_probe))
    assert sd_res["ok"] is True
    assert sd_res["active_id"] == "comss_dns"
    assert "chatgpt.com" in sd_res["passed_domains"]
    assert "gemini.google.com" in sd_res["failed_domains"]

    # Route rule ordering: rs-quic-reject must precede rs-vpn & rs-vpn-ai, and vpn-ai-probe-in -> vpn-ai must exist
    cfg_rs = generate_singbox_config(
        decisions=stale_decs,
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb_rs.json",
        smartdns_domains=["chatgpt.com", "claude.ai"],
        ruleset_base_url="http://127.0.0.1:19191/rulesets",
        vpn_ai_probe_port=2082,
    )
    assert any(ib.get("tag") == "vpn-ai-probe-in" and ib.get("listen_port") == 2082 for ib in cfg_rs["inbounds"])
    r_list = cfg_rs["route"]["rules"]
    idx_quic = next(i for i, r in enumerate(r_list) if r.get("rule_set") == ["rs-quic-reject"])
    idx_vpn = next(i for i, r in enumerate(r_list) if r.get("rule_set") == ["rs-vpn"])
    idx_vpn_ai = next(i for i, r in enumerate(r_list) if r.get("rule_set") == ["rs-vpn-ai"])
    idx_ai_in = next(i for i, r in enumerate(r_list) if r.get("inbound") == ["vpn-ai-probe-in"] and r.get("outbound") == "vpn-ai")
    assert idx_quic < idx_vpn < idx_vpn_ai
    assert idx_ai_in < idx_vpn_ai

    # QUIC DPI decision for chatgpt.com must NOT evict chatgpt.com from slot 0 (VERDICT_PASS) in dpi_routes.tsv
    st_q = Storage(db_path)
    try:
        st_q.save_decision(
            Decision(network_key=nk, domain="chatgpt.com", protocol=Protocol.QUIC, layer="dpi", strategy_id="quic_fallback_tcp")
        )
    finally:
        st_q.close()
    eng.trigger_apply_configs()
    dpi_routes_text = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert any(line.startswith("chatgpt.com\t0") for line in dpi_routes_text.splitlines())


def test_live_radar_skips_active_vpn_and_blocks_dead_host_escalation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "radar_dead.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    st = Storage(db_path)
    net = NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline", gateway_mac="00:11:22:33:44:55")
    nk = st.upsert_network(net)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.save_subscription(
        "sub1",
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls#EU-1",
        [{"tag": "EU-1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "raw_outbound": {"type": "vless", "server": "198.51.100.1", "server_port": 443}}],
    )
    st.save_decision(Decision(network_key=nk, domain="pican024.iqsablei.de.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", status="active"))
    st.close()

    eng = engine_mod.NetdoctorEngine(
        db_path=db_path, configs_dir=tmp_path / "configs", lists_dir=tmp_path / "lists", logs_dir=logs_dir, bin_dir=tmp_path / "bin", ruleset_port=0
    )
    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": True}, "sing-box": {"running": True}})

    hot_reload_calls: list[str] = []
    orig_hot_reload = eng.apply_dpi_route_hot_reload

    def _spy_hot_reload(dom: str, *a: Any, **kw: Any) -> dict[str, Any]:
        hot_reload_calls.append(dom)
        return orig_hot_reload(dom, *a, **kw)

    monkeypatch.setattr(eng, "apply_dpi_route_hot_reload", _spy_hot_reload)

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return net

    async def fake_probes(domain: str, timeout: float = 2.0) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", system_ips=["143.20.64.55"], doh_ips=["143.20.64.55"]),
            tcp=TcpProbeResult(result="timeout", target_ip="143.20.64.55"),
            tls=TlsProbeResult(real_sni="timeout", neutral_sni="timeout"),
            stall=StallProbeResult(result="timeout"),
            quic=QuicProbeResult(result="ok"),
        )

    monkeypatch.setattr(orch_mod, "detect_network_fingerprint", fake_net)
    monkeypatch.setattr(orch_mod, "run_domain_probes", fake_probes)

    mon = eng.orchestrator.monitor
    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "process": "svchost.exe",
                "pid": 444,
                "remote_ip": "143.20.64.55",
                "remote_port": 443,
                "remote": "143.20.64.55:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "pican024.iqsablei.de.com",
                "layer": "vpn",
                "strategy_id": "vpn-select",
                "health": "needs_fix",
            }
        ],
    )
    # 1a: Domain already in active vpn/vpn-select must NEVER re-run auto-selection or hot-reload dpi_routes.tsv
    res_existing = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert res_existing["healed"] == []
    assert hot_reload_calls == []
    assert mon.cooldown_until["pican024.iqsablei.de.com"] >= 1060.0

    # 1b: New dead host that ALSO fails VPN probe must NOT be saved to vpn-select
    monkeypatch.setattr(
        mon,
        "_probe_via_vpn",
        lambda *_a, **_kw: asyncio.sleep(0, result=False),
    )
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "process": "svchost.exe",
                "pid": 445,
                "remote_ip": "198.51.100.99",
                "remote_port": 443,
                "remote": "198.51.100.99:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "dead-host.example",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )
    res_dead = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert res_dead["healed"] == []
    assert hot_reload_calls == []
    assert mon.cooldown_until["dead-host.example"] >= 1060.0
    st_chk = Storage(db_path)
    try:
        decs = [d for d in st_chk.get_decisions(nk, active_only=False) if d.domain == "dead-host.example"]
        assert decs == []
    finally:
        st_chk.close()


def test_api_github_no_dpi_failed_and_discord_quic_no_vpn_proc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as o_mod

    db_path = tmp_path / "github_discord.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    st = Storage(db_path)
    net = NetworkFingerprint(asn=201814, kind=NetworkKind.HOME, isp="ISP", gateway_mac="00:11:22:33:44:55")
    nk = st.upsert_network(net)
    st.upsert_strategies(DEFAULT_STRATEGIES)
    st.close()

    eng = engine_mod.NetdoctorEngine(
        db_path=db_path, configs_dir=tmp_path / "configs", lists_dir=tmp_path / "lists", logs_dir=logs_dir, bin_dir=tmp_path / "bin", ruleset_port=0
    )
    eng.trigger_apply_configs()
    # On clean DB Discord.exe stays in direct_dpi, NOT in vpn-proc
    discord_b = next(b for b in eng.get_bundles_status()["bundles"] if b["id"] == "discord")
    assert discord_b["mode"] == "direct_dpi"
    assert "Discord.exe" not in eng.get_vpn_processes()

    monkeypatch.setattr(o_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(o_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2-tcp": {"running": True}, "winws2-udp": {"running": True}, "sing-box": {"running": True}})

    async def fake_net(timeout: float = 2.0) -> NetworkFingerprint:
        return net

    async def fake_probes(domain: str, timeout: float = 2.0) -> ProbesSummary:
        return ProbesSummary(
            dns=DnsProbeResult(system="timeout", doh="ok", system_ips=[], doh_ips=["140.82.121.6"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=25.0, target_ip="140.82.121.6"),
            tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=60.0),
            stall=StallProbeResult(result="ok", bytes_read=3567, http_status=200),
            quic=QuicProbeResult(result="ok"),
        )

    async def fake_roll_dns(self, domain: str, network_key: str, storage: Storage, **_kw: Any) -> Decision:
        return Decision(network_key=network_key, domain=domain, protocol=Protocol.TLS, layer="dns", strategy_id="dns:rethinkdns", ttfb_ms=28.0)

    monkeypatch.setattr(o_mod, "detect_network_fingerprint", fake_net)
    monkeypatch.setattr(o_mod, "run_domain_probes", fake_probes)
    monkeypatch.setattr(o_mod.DnsLayerOrchestrator, "roll_dns_for_domain", fake_roll_dns)

    mon = eng.orchestrator.monitor
    fake_now = [2000.0]
    mon._clock_fn = lambda: fake_now[0]
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "process": "javaw.exe",
                "pid": 888,
                "remote_ip": "140.82.121.6",
                "remote_port": 443,
                "remote": "140.82.121.6:443",
                "protocol": "tls",
                "socket_status": "STALLED",
                "domain": "api.github.com",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )
    res1 = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert len(res1["healed"]) == 1
    assert res1["healed"][0]["layer"] == "dns"
    assert res1["healed"][0]["strategy_id"] == "dns:rethinkdns"

    # Saved DB decision (normalized to github.com with probe_host=api.github.com) must keep strategy_id="dns:rethinkdns"
    st_chk = Storage(db_path)
    try:
        dec = next(d for d in st_chk.get_decisions(nk, active_only=False) if d.domain in ("api.github.com", "github.com"))
        assert dec.layer == "dns" and dec.strategy_id == "dns:rethinkdns"
    finally:
        st_chk.close()

    # Second tick if Clash stalls again: must NOT emit DPI_FAILED
    fake_now[0] += 30.0
    mon.cooldown_until.clear()
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    fake_now[0] += 20.0
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=2))
    assert not any("DPI_FAILED" in str(ev.get("action") or "") for ev in mon.recent_events)

    # Discord.exe QUIC/443 or voice UDP stall must NOT emit a game-UDP bundle alert
    mon2 = orch_mod.RealtimeConnectionMonitor()
    from unittest.mock import MagicMock

    mock_clash = MagicMock()
    mock_clash.get_connections_sync.return_value = {
        "connections": [
            {
                "id": "dc-quic",
                "metadata": {"destinationIP": "162.159.135.232", "destinationPort": 443, "network": "udp", "process": "Discord.exe"},
                "download": 0,
                "upload": 900,
                "start": "2020-01-01T00:00:00Z",
                "chains": ["direct"],
            },
            {
                "id": "dc-voice",
                "metadata": {"destinationIP": "66.22.196.10", "destinationPort": 50001, "network": "udp", "process": "Discord.exe"},
                "download": 0,
                "upload": 900,
                "start": "2020-01-01T00:00:00Z",
                "chains": ["direct"],
            },
        ]
    }
    monkeypatch.setattr(eng.clash_api, "get_connections_sync", mock_clash.get_connections_sync)
    monkeypatch.setattr("psutil.net_connections", lambda kind="inet": [])
    eng.orchestrator.monitor = mon2
    asyncio.run(mon2.auto_heal_connections(eng, max_domains_per_tick=0))
    asyncio.run(mon2.auto_heal_connections(eng, max_domains_per_tick=0))
    assert list(mon2.pending_bundle_alerts) == []


def test_winws2_udp_first_packet_only_game_desync(tmp_path: Path) -> None:
    from netdoctor.config_gen import generate_winws2_udp_config

    udp_args = generate_winws2_udp_config(
        decisions=[],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
        vpn_server_ips=["198.51.100.1"],
        bin_dir=tmp_path / "bin",
        enable_game_udp_first_packet=True,
    )
    joined = "\n".join(udp_args)
    assert "--wf-udp-out=443,1024-65535" in udp_args
    assert "--wf-udp-in=19294-19344,50000-50100" in udp_args
    assert "--filter-udp=1024-65535" in udp_args
    assert "--out-range=-d1" in udp_args
    assert "ip_ttl=5:ip6_ttl=5" in joined
    assert "game_active" in joined
    assert "~empty,quic_initial,wireguard_initiation,dht,discord_ip_discovery,stun" in joined
    assert "--ipset-exclude=" in joined

    eng = engine_mod.NetdoctorEngine(
        db_path=tmp_path / "gf.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    gf = eng.set_game_filter(True)
    assert gf["game_filter"] is True
    udp_preset_txt = (tmp_path / "configs" / "winws2_udp_preset.txt").read_text(encoding="utf-8")
    assert "--wf-udp-out=443,1024-65535" in udp_preset_txt
    assert "--wf-udp-in=19294-19344,50000-50100" in udp_preset_txt
    assert "--out-range=-d1" in udp_preset_txt
    assert "ip_ttl=5:ip6_ttl=5" in udp_preset_txt

