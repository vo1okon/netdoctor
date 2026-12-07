"""Regression tests for Telegram/VPN routing, winws2 VPN exclusions, and process-tree teardown."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.resolver
import psutil
import pytest

from netdoctor.config_gen import (
    DEFAULT_BYPASS_PROCESSES,
    _resolve_single_hostname,
    clear_vpn_dns_cache,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.gui_backend import GuiBackend
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.orchestrators import RealtimeConnectionMonitor
from netdoctor.presets import compile_zapret_preset
from netdoctor.storage import Storage
from netdoctor.supervisor import (
    ProcessSupervisor,
    is_local_port_busy,
    stop_persisted_supervisor,
    validate_singbox_config,
)
from netdoctor.vpn import parse_single_uri


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp_open(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def test_singbox_vpn_precedes_tg_ws_out_expands_cdn_scopes_tun_and_excludes_ru(tmp_path: Path) -> None:
    assert "tg-ws-proxy.exe" in DEFAULT_BYPASS_PROCESSES
    assert "pythonw.exe" not in DEFAULT_BYPASS_PROCESSES
    assert "python.exe" not in DEFAULT_BYPASS_PROCESSES

    vpn_nodes = [
        VpnNode(
            tag="🇷🇺RU-Fast",
            protocol="vless",
            server="ru1.example.com",
            server_port=443,
            region="ru",
            raw_outbound={"type": "vless", "tag": "🇷🇺RU-Fast", "server": "ru1.example.com", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000001"},
        ),
        VpnNode(
            tag="🇩🇪DE-Node",
            protocol="vless",
            server="de1.example.com",
            server_port=443,
            region="eu",
            raw_outbound={"type": "vless", "tag": "🇩🇪DE-Node", "server": "de1.example.com", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000002"},
        ),
    ]
    decisions = [
        Decision(network_key="net", domain="telegram.org", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        Decision(network_key="net", domain="claude.ai", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-ai"),
        Decision(network_key="net", domain="rutracker.org", protocol=Protocol.TLS, layer="vpn", strategy_id="byedpi-out"),
    ]

    sb_path = tmp_path / "sing-box.json"
    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=vpn_nodes,
        output_path=sb_path,
        enable_tun=True,
        enable_byedpi=True,
    )

    rules = cfg["route"]["rules"]
    out_tags = {o["tag"] for o in cfg["outbounds"]}
    assert "tg-ws-out" not in out_tags
    assert "vpn-ai" not in out_tags
    assert "vpn-ai-auto" not in out_tags
    assert "ut-default-ru" not in out_tags
    assert not any(r.get("outbound") == "vpn-ai" for r in rules)
    proc_idx = next(i for i, r in enumerate(rules) if r.get("outbound") == "direct" and "process_name" in r)
    vpn_idx = next(i for i, r in enumerate(rules) if r.get("outbound") == "vpn-select" and "domain_suffix" in r)
    byedpi_idx = next(i for i, r in enumerate(rules) if r.get("outbound") == "byedpi-out")

    assert rules[proc_idx]["inbound"] == ["tun-in"]
    assert any(
        "tg-ws-proxy.exe" in (r.get("process_name") or [])
        for r in rules
        if r.get("outbound") == "direct" and "process_name" in r
    )
    assert proc_idx < vpn_idx
    assert proc_idx < byedpi_idx
    assert "telegram.org" in rules[vpn_idx]["domain_suffix"]
    assert "t.me" in rules[vpn_idx]["domain_suffix"]
    assert "claude.ai" in rules[vpn_idx]["domain_suffix"]
    assert "rutracker.org" in rules[byedpi_idx]["domain_suffix"]

    # vpn-auto contains only non-RU nodes
    vpn_auto = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-auto")
    assert vpn_auto["outbounds"] == ["🇩🇪DE-Node"]

    # When only RU nodes exist, vpn-auto is omitted while vpn-select keeps RU node for manual selection (default=direct)
    ru_only_cfg = generate_singbox_config(decisions=[], vpn_nodes=[vpn_nodes[0]], enable_tun=False)
    ru_out_tags = {o["tag"] for o in ru_only_cfg["outbounds"]}
    assert "vpn-auto" not in ru_out_tags
    assert "ut-default-ru" not in ru_out_tags
    ru_sel = next(o for o in ru_only_cfg["outbounds"] if o["tag"] == "vpn-select")
    assert "🇷🇺RU-Fast" in ru_sel["outbounds"]
    assert ru_sel["default"] == "direct"
    no_tun_proc = next(r for r in ru_only_cfg["route"]["rules"] if "process_name" in r)
    assert "inbound" not in no_tun_proc

    if (Path("bin") / "sing-box.exe").is_file():
        ok, err = validate_singbox_config("bin", sb_path)
        assert ok is True, f"sing-box check failed: {err}"


def test_vpn_dns_fallback_host_exclusions_udp_pass_and_tag_strip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_vpn_dns_cache()

    class _FakeAns:
        def __init__(self, ips: list[str]) -> None:
            self._ips = [SimpleNamespace(address=ip) for ip in ips]
            self.nameserver = "1.1.1.1"

        def __iter__(self):
            return iter(self._ips)

    def fake_resolve(self: dns.resolver.Resolver, qname: str, rdtype: str = "A") -> Any:
        if qname == "missing.example.invalid":
            raise dns.resolver.NXDOMAIN()
        if "1.1.1.1" in (getattr(self, "nameservers", []) or []):
            return _FakeAns(["203.0.113.55"])
        raise dns.resolver.LifetimeTimeout()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: (_ for _ in ()).throw(socket.gaierror("no local")),
    )

    assert _resolve_single_hostname("vpn-node.example.com") == ["203.0.113.55"]
    assert _resolve_single_hostname("missing.example.invalid") == []

    # generate_winws2_tcp_config routes VPN server hostnames to pass slot 0
    lists_dir = tmp_path / "lists"
    strategies = {
        "tls_s1": Strategy(
            id="tls_s1",
            family="multisplit",
            protocol=Protocol.TLS,
            tier=2,
            args_template=["--lua-desync=multisplit:pos=2"],
        )
    }
    _args, _palette, routes = generate_winws2_tcp_config(
        decisions=[Decision(network_key="net", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_s1")],
        strategies=strategies,
        lists_dir=lists_dir,
        configs_dir=tmp_path / "configs",
        vpn_server_ips=["vpn-node.example.com"],
    )
    assert routes["vpn-node.example.com"] == 0
    assert routes["discord.com"] >= 2

    # compile_zapret_preset emits both TCP and UDP pass profiles for exclude_vpn_ips.txt
    compiled = compile_zapret_preset(
        "--filter-tcp=443\n--lua-desync=fake:blob=tls_google:repeats=4",
        bin_dir="bin",
        lists_dir=tmp_path / "preset_lists",
        vpn_server_ips=["203.0.113.55"],
    )
    assert any(tok.startswith("--filter-tcp=") for tok in compiled)
    assert any(tok.startswith("--filter-udp=443,1024-65535") for tok in compiled)

    # parse_single_uri strips trailing spaces from node fragment tag
    node = parse_single_uri("vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls#NL%20Node%20%20")
    assert node is not None
    assert node.tag == "NL Node"
    assert node.raw_outbound["tag"] == "NL Node"


def _spawn_parent_with_bound_child_script() -> str:
    return (
        "import os, socket, subprocess, sys, time\n"
        "mode = sys.argv[1]\n"
        "port = int(sys.argv[2])\n"
        "pid_file = sys.argv[3]\n"
        "if mode == 'child':\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    s.bind(('127.0.0.1', port))\n"
        "    s.listen(1)\n"
        "    with open(pid_file, 'w', encoding='utf-8') as f:\n"
        "        f.write(str(os.getpid()))\n"
        "    while True:\n"
        "        time.sleep(0.2)\n"
        "else:\n"
        "    c = subprocess.Popen([sys.executable, '-c', sys.argv[4], 'child', str(port), pid_file, ''])\n"
        "    while True:\n"
        "        time.sleep(0.2)\n"
    )


def test_supervisor_stop_process_and_persisted_kill_child_tree_and_free_port(tmp_path: Path) -> None:
    script = _spawn_parent_with_bound_child_script()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = tmp_path / "logs"

    # 1. ProcessSupervisor.stop_process kills parent + child and releases port
    port1 = _find_free_port()
    pid_file1 = tmp_path / "child1.pid"
    sup = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)
    sup.start_process(
        "tg-ws-proxy",
        [sys.executable, "-c", script, "parent", str(port1), str(pid_file1), script],
        cwd=tmp_path,
    )
    assert _wait_tcp_open(port1, timeout=5.0)
    child_pid1 = int(pid_file1.read_text(encoding="utf-8").strip())
    assert psutil.pid_exists(child_pid1)

    sup.stop_process("tg-ws-proxy")
    assert not is_local_port_busy(port1)
    assert not psutil.pid_exists(child_pid1)

    # 2. adopt_persisted_state + stop_all stops adopted parent + child
    port2 = _find_free_port()
    pid_file2 = tmp_path / "child2.pid"
    sup_a = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)
    sup_a.start_process(
        "tg-ws-proxy",
        [sys.executable, "-c", script, "parent", str(port2), str(pid_file2), script],
        cwd=tmp_path,
    )
    assert _wait_tcp_open(port2, timeout=5.0)
    child_pid2 = int(pid_file2.read_text(encoding="utf-8").strip())

    sup_b = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)
    adopted = sup_b.adopt_persisted_state()
    assert "tg-ws-proxy" in adopted
    sup_b.stop_all()
    assert not is_local_port_busy(port2)
    assert not psutil.pid_exists(child_pid2)

    # 3. stop_persisted_supervisor kills parent + child and clears state file
    port3 = _find_free_port()
    pid_file3 = tmp_path / "child3.pid"
    sup_c = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)
    sup_c.start_process(
        "tg-ws-proxy",
        [sys.executable, "-c", script, "parent", str(port3), str(pid_file3), script],
        cwd=tmp_path,
    )
    assert _wait_tcp_open(port3, timeout=5.0)
    child_pid3 = int(pid_file3.read_text(encoding="utf-8").strip())

    stopped = stop_persisted_supervisor(logs_dir=logs_dir, bin_dir=bin_dir)
    assert "tg-ws-proxy" in stopped
    assert not is_local_port_busy(port3)
    assert not psutil.pid_exists(child_pid3)


def test_watchdog_idle_stopping_guards_and_auto_heal_reloads_singbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "wd.db"
    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=Path("bin").resolve(),
    )
    monkeypatch.setattr("netdoctor.gui_backend._is_admin", lambda: True)

    # Explicit stack_desired_running="0" stays idle even if a leftover tg-ws-proxy reports running
    st = Storage(db_path)
    try:
        st.set_setting("stack_desired_running", "0")
    finally:
        st.close()
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": False}, "sing-box": {"running": False}, "tg-ws-proxy": {"running": True}},
    )
    res_idle = backend.ensure_services_healthy()
    assert res_idle["skipped"] == "idle"
    assert res_idle["restarted"] == []

    backend._stopping = True
    res_stopping = backend.ensure_services_healthy()
    assert res_stopping["skipped"] == "stopping"
    backend._stopping = False

    # Live auto-heal reloads sing-box when a failing domain escalates to layer="vpn"
    st = Storage(db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example",
            [
                {
                    "tag": "DE-1",
                    "protocol": "vless",
                    "server": "198.51.100.44",
                    "server_port": 443,
                    "raw_outbound": {"type": "vless", "tag": "DE-1", "server": "198.51.100.44", "server_port": 443},
                }
            ],
        )
    finally:
        st.close()

    import netdoctor.orchestrators as orch_mod

    monkeypatch.setattr(orch_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(orch_mod, "detect_bypass_active", lambda: True)
    monkeypatch.setattr(
        orch_mod,
        "detect_network_fingerprint",
        lambda timeout=2.0: asyncio.sleep(0, result=NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="ISP")),
    )
    monkeypatch.setattr(
        orch_mod,
        "run_domain_probes",
        lambda dom, timeout=2.0: asyncio.sleep(
            0,
            result=ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.99"], doh_ips=["198.51.100.99"]),
                tcp=TcpProbeResult(result="timeout", target_ip="198.51.100.99"),
                tls=TlsProbeResult(real_sni="timeout", neutral_sni="timeout"),
            ),
        ),
    )

    mon = RealtimeConnectionMonitor()
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *a, **kw: [
            {
                "process": "chrome.exe",
                "pid": 1111,
                "remote_ip": "198.51.100.99",
                "remote_port": 443,
                "remote": "198.51.100.99:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "blocked-vpn.example",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            }
        ],
    )
    monkeypatch.setattr(
        backend,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}},
    )
    backend._vpn_probe_port = 0
    sb_reloads: list[str] = []
    winws_reloads: list[str] = []
    monkeypatch.setattr(backend, "reload_winws2_if_changed", lambda **_kw: (winws_reloads.append("winws2"), {"ok": True})[1])
    monkeypatch.setattr(backend, "reload_singbox_if_changed", lambda **_kw: (sb_reloads.append("sing-box"), {"ok": True})[1])

    fake_now = [1000.0]
    mon._clock_fn = lambda: fake_now[0]
    monkeypatch.setattr(mon, "check_local_internet_health", lambda **_kw: asyncio.sleep(0, result=True))

    # H5: confirmed failure with no existing decision heals immediately on first tick
    out = asyncio.run(mon.auto_heal_connections(backend=backend, max_domains_per_tick=1))
    assert out["healed"] and out["healed"][0]["layer"] == "vpn"
    assert sb_reloads == ["sing-box"]
    assert winws_reloads == []


def test_supervisor_reload_and_stop_under_pythonw_no_monotonic_systemerror(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only pythonw.exe consoleless test")
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if not pythonw.is_file():
        pytest.skip("pythonw.exe not found next to sys.executable")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = tmp_path / "logs"
    out_file = tmp_path / "pythonw_result.txt"
    script = tmp_path / "pythonw_worker.py"
    script.write_text(
        "\n".join(
            [
                "import pathlib, sys, time, traceback",
                "from netdoctor.supervisor import ProcessSupervisor",
                "",
                "out_file = pathlib.Path(sys.argv[1])",
                "bin_dir = pathlib.Path(sys.argv[2])",
                "logs_dir = pathlib.Path(sys.argv[3])",
                "sys_exe = sys.argv[4]",
                "sup = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)",
                "cmd = [sys_exe, '-c', 'import time; time.sleep(30)']",
                "try:",
                "    sup.start_process('winws2', cmd, cwd=bin_dir)",
                "    time.sleep(0.2)",
                "    sup.reload_process('winws2', cmd, cwd=bin_dir)",
                "    time.sleep(0.2)",
                "    sup.stop_all()",
                "    _ = time.monotonic()",
                "    out_file.write_text('OK', encoding='utf-8')",
                "except BaseException:",
                "    try:",
                "        sup.stop_all()",
                "    except BaseException:",
                "        pass",
                "    out_file.write_text(traceback.format_exc(), encoding='utf-8')",
            ]
        ),
        encoding="utf-8",
    )

    res = subprocess.run(
        [str(pythonw), str(script), str(out_file), str(bin_dir), str(logs_dir), sys.executable],
        timeout=20,
        check=False,
    )
    assert res.returncode == 0
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8").strip() == "OK"


def test_has_usable_vpn_nodes_and_storage_check(tmp_path: Path) -> None:
    from netdoctor.vpn import has_usable_vpn_nodes

    assert has_usable_vpn_nodes([]) is False
    assert (
        has_usable_vpn_nodes(
            [
                VpnNode(
                    tag="Demo",
                    protocol="vless",
                    server="de1.example.com",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "Demo", "server": "de1.example.com", "server_port": 443},
                )
            ]
        )
        is False
    )
    assert has_usable_vpn_nodes([{"tag": "Banner ↙", "protocol": "vless", "server": "198.51.100.10"}]) is False
    assert has_usable_vpn_nodes([{"tag": "Off", "protocol": "vless", "server": "198.51.100.10", "enabled": False}]) is False
    assert has_usable_vpn_nodes([{"tag": "Real", "protocol": "vless", "server": "198.51.100.10", "enabled": True}]) is True

    st = Storage(tmp_path / "vpn_check.db")
    try:
        assert st.has_usable_vpn() is False
        st.save_subscription(
            "demo",
            "https://demo.example",
            [{"tag": "Demo-DE", "protocol": "vless", "server": "de1.example.com", "server_port": 443}],
        )
        assert st.has_usable_vpn() is False

        st.save_subscription(
            "real",
            "https://real.example",
            [{"tag": "Real-NL", "protocol": "vless", "server": "198.51.100.22", "server_port": 443, "enabled": True}],
        )
        assert st.has_usable_vpn() is True

        st.set_setting("stack_mode", "dpi_only")
        assert st.has_usable_vpn() is False
    finally:
        st.close()


@pytest.mark.asyncio
async def test_selector_never_picks_vpn_when_vpn_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.selector as sel_mod
    from netdoctor.models import VerdictClass
    from netdoctor.selector import (
        CandidateEvaluation,
        DEFAULT_STRATEGIES,
        evaluate_domains_live_batch,
        select_best_strategy,
    )

    async def always_fail(_dom: str, _ip: str, strat: Strategy) -> CandidateEvaluation:
        return CandidateEvaluation(strat, success_rate=0.0, throughput_kbps=0.0, ttfb_ms=9999.0)

    dec_ip = await select_best_strategy(
        network_key="AS12389:home:default",
        domain="blocked-ip.example",
        ip="198.51.100.10",
        verdicts=[VerdictClass.IP_BLOCK],
        candidates=DEFAULT_STRATEGIES,
        evaluator=always_fail,
        vpn_available=False,
    )
    assert dec_ip.layer == "direct" and dec_ip.strategy_id is None and dec_ip.status == "degraded"

    dec_sni = await select_best_strategy(
        network_key="AS12389:home:default",
        domain="blocked-sni.example",
        ip="198.51.100.11",
        verdicts=[VerdictClass.SNI_DPI],
        candidates=DEFAULT_STRATEGIES,
        evaluator=always_fail,
        vpn_available=False,
    )
    assert dec_sni.layer == "direct" and dec_sni.strategy_id is None and dec_sni.status == "degraded"

    dec_proto = await select_best_strategy(
        network_key="AS12389:home:default",
        domain="proto.example",
        ip="198.51.100.12",
        verdicts=[VerdictClass.PROTOCOL_BLOCK],
        candidates=DEFAULT_STRATEGIES,
        vpn_available=False,
    )
    assert dec_proto.layer == "direct"
    assert dec_proto.status == "degraded"

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    (fake_bin / "winws2.exe").write_bytes(b"MZ")

    class _FakeProc:
        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            return None

        def wait(self, timeout: float = 1.0) -> int:
            return 0

        def kill(self) -> None:
            return None

    monkeypatch.setattr(sel_mod, "_is_admin", lambda: True)
    monkeypatch.setattr(sel_mod, "detect_bypass_active", lambda: False)
    monkeypatch.setattr(sel_mod.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    monkeypatch.setattr(
        sel_mod,
        "default_strategy_evaluator",
        lambda _d, _ip, s, **_kw: asyncio.sleep(0, result=CandidateEvaluation(s, 0.0, 0.0, 9999.0)),
    )

    batch = await evaluate_domains_live_batch(
        domains_info=[
            ("ipblock.example", "198.51.100.13", [VerdictClass.IP_BLOCK]),
            ("snidpi.example", "198.51.100.14", [VerdictClass.SNI_DPI]),
        ],
        network_key="AS12389:home:default",
        candidates=DEFAULT_STRATEGIES[:4],
        bin_dir=fake_bin,
        use_live_eval=True,
        vpn_available=False,
    )
    assert batch["ipblock.example"].layer == "direct"
    assert batch["ipblock.example"].strategy_id is None
    assert batch["ipblock.example"].status == "degraded"
    assert batch["snidpi.example"].layer == "direct"
    assert batch["snidpi.example"].strategy_id is None
    assert batch["snidpi.example"].status == "degraded"


@pytest.mark.asyncio
async def test_canary_and_fallback_rotate_dpi_instead_of_vpn_when_no_vpn(tmp_path: Path) -> None:
    from netdoctor.dynamics import promote_fallback_on_failure, run_canary_cycle
    from netdoctor.selector import DEFAULT_STRATEGIES

    st = Storage(tmp_path / "canary_novpn.db")
    try:
        net = NetworkFingerprint(asn=12389, kind=NetworkKind.HOME)
        net_key = st.upsert_network(net)
        st.upsert_strategies(DEFAULT_STRATEGIES)

        d = Decision(
            network_key=net_key,
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_alt1_199_fake_fakedsplit",
            fallback_strategies=[],
        )
        st.save_decision(d)

        promoted = promote_fallback_on_failure(st, d, vpn_available=False)
        assert promoted.layer == "dpi"
        assert promoted.strategy_id != "vpn-select"
        assert promoted.strategy_id != "tls_alt1_199_fake_fakedsplit"

        promoted.fallback_strategies = []
        st.save_decision(promoted)
        summary = await run_canary_cycle(st, network=net, probe_fn=lambda _dom: asyncio.sleep(0, result=False))
        assert "discord.com" in summary["promoted"]
        after = st.get_decisions(net_key)[0]
        assert after.layer == "dpi"
        assert after.strategy_id != "vpn-select"
    finally:
        st.close()


def test_gui_backend_diag_and_apply_never_route_unpinned_vpn_without_active_vpn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.gui_backend as backend_mod

    db_path = tmp_path / "novpn_backend.db"
    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )

    monkeypatch.setattr(backend_mod, "_is_admin", lambda: False)
    monkeypatch.setattr(backend_mod, "detect_bypass_active", lambda: False)
    monkeypatch.setattr(
        backend_mod,
        "detect_network_fingerprint",
        lambda timeout=2.5: asyncio.sleep(0, result=NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="ISP")),
    )
    monkeypatch.setattr(
        backend_mod,
        "run_domain_probes",
        lambda dom, timeout=2.5: asyncio.sleep(
            0,
            result=ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", system_ips=["198.51.100.55"], doh_ips=["198.51.100.55"]),
                tcp=TcpProbeResult(result="timeout", target_ip="198.51.100.55"),
                tls=TlsProbeResult(real_sni="timeout", neutral_sni="timeout"),
            ),
        ),
    )

    # 1. No VPN subscription at all -> run_diag_sync never picks VPN or silent pool[0] without live eval
    rows_no_vpn = backend.run_diag_sync(domains=["blocked.example"], live_eval=False, timeout=1.0)
    assert len(rows_no_vpn) == 1
    assert rows_no_vpn[0]["layer"] == "direct"
    assert rows_no_vpn[0]["status"] == "degraded"
    assert rows_no_vpn[0]["strategy_id"] != "vpn-select"

    # 2. Real VPN configured, but stack_mode == "dpi_only" -> still picks DPI, never VPN
    st = Storage(db_path)
    try:
        st.save_subscription(
            "real",
            "https://sub.example",
            [
                {
                    "tag": "DE-Real",
                    "protocol": "vless",
                    "server": "198.51.100.88",
                    "server_port": 443,
                    "enabled": True,
                    "raw_outbound": {"type": "vless", "tag": "DE-Real", "server": "198.51.100.88", "server_port": 443},
                }
            ],
        )
        st.set_setting("stack_mode", "dpi_only")
        # Also inject a stale unpinned VPN decision and an explicitly pinned VPN decision
        net_key = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="ISP"))
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="stale-auto.example",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                pinned=False,
            )
        )
        st.save_decision(
            Decision(
                network_key=net_key,
                domain="explicit-pin.example",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                pinned=True,
            )
        )
    finally:
        st.close()

    rows_dpi_only = backend.run_diag_sync(domains=["blocked2.example"], live_eval=False, timeout=1.0)
    assert rows_dpi_only[0]["layer"] == "direct"
    assert rows_dpi_only[0]["status"] == "degraded"
    assert rows_dpi_only[0]["strategy_id"] != "vpn-select"

    sb_cfg = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    vpn_rules = [r for r in sb_cfg["route"]["rules"] if r.get("outbound") == "vpn-select"]
    vpn_suffixes = {dom for r in vpn_rules for dom in (r.get("domain_suffix") or [])}
    assert "stale-auto.example" not in vpn_suffixes
    assert "explicit-pin.example" in vpn_suffixes

    tcp_preset = (tmp_path / "configs" / "winws2_tcp_preset.txt").read_text(encoding="utf-8")
    routes_tsv = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "netdoctor_router" in tcp_preset
    assert "stale-auto.example\t" in routes_tsv and "stale-auto.example\t0" not in routes_tsv


def test_unified_vpn_migration_no_vpn_ai_and_no_ru_in_vpn_auto(tmp_path: Path) -> None:
    import sqlite3
    from netdoctor.config_gen import build_singbox_rulesets_payload
    from netdoctor.orchestrators import VpnLayerOrchestrator
    from netdoctor.storage import CURRENT_DB_VERSION

    db_file = tmp_path / "mig10.db"
    st = Storage(db_file)
    nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
    st.save_decision(
        Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select")
    )
    st.set_setting("preferred_ai_node", "CH-1")
    st.close()

    # Simulate pre-v10 DB containing legacy vpn-ai row and user_version = 9
    conn = sqlite3.connect(db_file)
    with conn:
        conn.execute(
            "UPDATE decisions SET strategy_id = 'vpn-ai' WHERE network_key = ? AND domain = 'claude.ai'",
            (nk,),
        )
        conn.execute("PRAGMA user_version = 9")
    conn.close()

    st2 = Storage(db_file)
    try:
        assert st2.get_schema_version() == CURRENT_DB_VERSION == 12
        assert st2.get_setting("preferred_ai_node", "") == ""
        decs = st2.get_decisions(nk)
        assert len(decs) == 1 and decs[0].strategy_id == "vpn-select"
        # Direct legacy row inserted post-open still normalizes on read
        with st2.conn:
            st2.conn.execute(
                "UPDATE decisions SET strategy_id = 'vpn-ai' WHERE network_key = ? AND domain = 'claude.ai'",
                (nk,),
            )
        assert st2.get_decisions(nk)[0].strategy_id == "vpn-select"
        assert st2.query_domain_decision_rows(nk)[0]["strategy_id"] == "vpn-select"
    finally:
        st2.close()

    nodes = [
        VpnNode(
            tag="DE-1",
            protocol="vless",
            server="198.51.100.1",
            server_port=443,
            region="eu",
            raw_outbound={"type": "vless", "tag": "DE-1", "server": "198.51.100.1", "server_port": 443, "uuid": "u1"},
        ),
        VpnNode(
            tag="US-1",
            protocol="vless",
            server="198.51.100.2",
            server_port=443,
            region="us",
            raw_outbound={"type": "vless", "tag": "US-1", "server": "198.51.100.2", "server_port": 443, "uuid": "u2"},
        ),
        VpnNode(
            tag="🇷🇺 екатеринбург >w<",
            protocol="vless",
            server="198.51.100.3",
            server_port=443,
            region="ru",
            raw_outbound={"type": "vless", "tag": "🇷🇺 екатеринбург >w<", "server": "198.51.100.3", "server_port": 443, "uuid": "u3"},
        ),
        VpnNode(
            tag="Москва-1",
            protocol="vless",
            server="198.51.100.4",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "Москва-1", "server": "198.51.100.4", "server_port": 443, "uuid": "u4"},
        ),
    ]
    sb_path = tmp_path / "sing-box.json"
    cfg = generate_singbox_config(
        decisions=[Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-ai")],
        vpn_nodes=nodes,
        output_path=sb_path,
        ruleset_base_url="http://127.0.0.1:19091/tok",
    )
    raw_json = sb_path.read_text(encoding="utf-8")
    for banned in ("vpn-ai", "vpn-ai-auto", "rs-vpn-ai", "vpn-ai-probe-in", "2082", "ut-default-ru"):
        assert banned not in raw_json

    out_by_tag = {o["tag"]: o for o in cfg["outbounds"]}
    assert out_by_tag["vpn-auto"]["outbounds"] == ["DE-1", "US-1"]
    assert "🇷🇺 екатеринбург >w<" in out_by_tag["vpn-select"]["outbounds"]
    assert "Москва-1" in out_by_tag["vpn-select"]["outbounds"]

    rs_payload = build_singbox_rulesets_payload(
        [Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-ai")]
    )
    assert "rs-vpn-ai" not in rs_payload
    assert "claude.ai" in rs_payload["rs-vpn"][0]["domain_suffix"]

    node_dicts = [n.model_dump(mode="json") for n in nodes]
    auto_ranked = [n["tag"] for n in VpnLayerOrchestrator().rank_candidates(node_dicts, mode="auto")]
    assert auto_ranked == ["DE-1", "US-1"]
    prio_ru = [
        n["tag"]
        for n in VpnLayerOrchestrator().rank_candidates(node_dicts, mode="priority", preferred_tag="🇷🇺 екатеринбург >w<")
    ]
    assert prio_ru[0] == "🇷🇺 екатеринбург >w<"

    if (Path("bin") / "sing-box.exe").is_file():
        ok, err = validate_singbox_config("bin", sb_path)
        assert ok is True, f"sing-box check failed: {err}"


def test_xray_server_ips_excluded_in_windivert_ipset_and_singbox_without_reality_sni(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ctypes
    import netdoctor.config_gen as cfg_mod
    from netdoctor.config_gen import generate_winws2_udp_config
    from netdoctor.self_exclusion import extract_xray_server_targets
    from netdoctor.selector import DEFAULT_STRATEGIES

    clear_vpn_dns_cache()
    cfg_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    xray_file = cfg_dir / "xray.json"
    xray_cfg = {
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "tag": "out-1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "157.173.30.213", "port": 443, "users": [{"id": "u1"}]}]},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "distributed-content-api.deep-link.cloud"},
                },
            },
            {
                "tag": "out-2",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "93.157.138.247", "port": 443, "users": [{"id": "u2"}]}]},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "global-content-delivery.deep-link.cloud"},
                },
            },
            {
                "tag": "out-3",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "vpn-sidecar.example", "port": 8443, "users": [{"id": "u3"}]}]},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {"serverName": "reality-decoy.example"},
                },
            },
        ]
    }
    xray_file.write_text(json.dumps(xray_cfg), encoding="utf-8")

    monkeypatch.setattr(
        cfg_mod,
        "_resolve_single_hostname",
        lambda host: ["203.0.113.77"] if host == "vpn-sidecar.example" else [],
    )
    x_hosts, x_ips = extract_xray_server_targets(xray_file)
    assert x_hosts == {"vpn-sidecar.example"}
    assert x_ips == {"157.173.30.213", "93.157.138.247"}
    assert "distributed-content-api.deep-link.cloud" not in x_hosts
    assert "global-content-delivery.deep-link.cloud" not in x_hosts
    assert "reality-decoy.example" not in x_hosts

    strat_map = {s.id: s for s in DEFAULT_STRATEGIES}
    tcp_args, _, routes = generate_winws2_tcp_config(
        decisions=[],
        strategies=strat_map,
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        xray_config_path=xray_file,
    )
    udp_args = generate_winws2_udp_config(
        decisions=[],
        strategies=strat_map,
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        xray_config_path=xray_file,
    )

    excl_ips = set((lists_dir / "exclude_vpn_ips.txt").read_text(encoding="utf-8").splitlines())
    assert {"157.173.30.213", "93.157.138.247", "203.0.113.77"}.issubset(excl_ips)
    assert any(a.startswith("--ipset-exclude=") for a in tcp_args)
    assert any(a.startswith("--ipset-exclude=") for a in udp_args)

    wd_filter = (cfg_dir / "windivert_main_tcp.txt").read_text(encoding="utf-8").strip()
    for expected_ip in ("157.173.30.213", "93.157.138.247", "203.0.113.77"):
        assert f"remoteAddr != {expected_ip}" in wd_filter
    assert "distributed-content-api.deep-link.cloud" not in routes
    assert "global-content-delivery.deep-link.cloud" not in routes

    wd_dll = Path("bin") / "WinDivert.dll"
    if wd_dll.is_file():
        wd = ctypes.WinDLL(str(wd_dll))
        compile_fn = wd.WinDivertHelperCompileFilter
        compile_fn.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_uint),
        ]
        compile_fn.restype = ctypes.c_bool
        err_str = ctypes.c_char_p()
        err_pos = ctypes.c_uint(0)
        assert compile_fn(wd_filter.encode("ascii"), 0, None, 0, ctypes.byref(err_str), ctypes.byref(err_pos)) is True

    nodes = [
        VpnNode(
            tag="NL-Sidecar",
            protocol="vless",
            server="157.173.30.213",
            server_port=443,
            region="eu",
            raw_outbound={"type": "vless", "tag": "NL-Sidecar", "server": "157.173.30.213", "server_port": 443, "uuid": "u1"},
        )
    ]
    sb_path = cfg_dir / "sing-box.json"
    sb_cfg = generate_singbox_config(
        decisions=[Decision(network_key="net", domain="example.org", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select")],
        vpn_nodes=nodes,
        output_path=sb_path,
        xray_bridge_ports={"NL-Sidecar": 18100},
        resolved_vpn_ips=["157.173.30.213", "93.157.138.247", "203.0.113.77"],
        xray_config_path=xray_file,
    )
    tun_in = next(ib for ib in sb_cfg["inbounds"] if ib["tag"] == "tun-in")
    for cidr in ("157.173.30.213/32", "93.157.138.247/32", "203.0.113.77/32"):
        assert cidr in tun_in["route_exclude_address"]

    rules = sb_cfg["route"]["rules"]
    assert "xray.exe" in rules[0]["process_name"] and rules[0]["outbound"] == "direct"
    assert any(
        r.get("outbound") == "direct"
        and {"157.173.30.213/32", "93.157.138.247/32", "203.0.113.77/32"}.issubset(set(r.get("ip_cidr") or []))
        for r in rules
    )
    assert any(
        r.get("server") == "dns-local" and "vpn-sidecar.example" in (r.get("domain_suffix") or [])
        for r in sb_cfg["dns"]["rules"]
    )
    assert any(
        r.get("server") == "dns-local" and "xray.exe" in (r.get("process_name") or [])
        for r in sb_cfg["dns"]["rules"]
    )
    if (Path("bin") / "sing-box.exe").is_file():
        ok, err = validate_singbox_config("bin", sb_path)
        assert ok is True, f"sing-box check failed: {err}"
