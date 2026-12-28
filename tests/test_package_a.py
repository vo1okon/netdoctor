"""Package A regression and unit tests (A1–A6)."""

from __future__ import annotations

import inspect
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from netdoctor.config_gen import (
    TELEGRAM_CIDRS,
    TG_WS_CLOUDFLARE_CIDRS,
    TG_WS_PROXY_PROCESSES,
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.core import app_graph as app_graph_mod
from netdoctor.core.app_graph import (
    AppGraphIndexer,
    normalize_app_domain,
    read_pe_publisher_winapi,
    should_link_parent_edge,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import CURRENT_DB_VERSION, Storage
from netdoctor.supervisor import ProcessSupervisor, RestartStormError


# ---------------------------------------------------------------------------
# A1: Incremental SQLite app graph, RAM cache, RAM failed-socket buffer,
#     local WinAPI publisher (no PowerShell/WinVerifyTrust), auto vs vpn modes,
#     no rs-bundles-direct, no winws2 black hole for layer=vpn
# ---------------------------------------------------------------------------


def test_a1_incremental_app_graph_ram_dedup_zero_steady_writes(tmp_path: Path) -> None:
    st = Storage(tmp_path / "a1_graph.db")
    try:
        assert st.get_schema_version() == CURRENT_DB_VERSION
        tables = {r[0] for r in st.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"apps", "app_edges", "app_domains"} <= tables

        fake_pubs = {
            r"c:\apps\acme\launcher.exe": "Acme Games Inc.",
            r"c:\apps\acme\bin\game.exe": "Acme Games Inc.",
            r"c:\apps\acme2\companion.exe": "Acme Games Inc.",
            r"c:\windows\explorer.exe": "Microsoft Windows",
            r"c:\python\python.exe": "Python Software Foundation",
            r"d:\tools\python.exe": "Python Software Foundation",
            r"c:\store\storefront.exe": "Big Store Corp.",
            r"d:\games\indie\indiegame.exe": "Indie Studio LLC",
            r"c:\anticheat\eac_service.exe": "EasyAntiCheat Oy",
        }
        indexer = AppGraphIndexer(
            publisher_reader=lambda p, mtime=None, size=None: fake_pubs.get(str(p).lower(), ""),
        )

        # First observation inserts apps + edges + domains
        assert indexer.observe_process(
            st,
            r"C:\Apps\Acme\launcher.exe",
            parent_exe=r"C:\Windows\explorer.exe",
            mtime=100,
            size=1000,
        ) is True
        assert indexer.observe_process(
            st,
            r"C:\Apps\Acme\bin\game.exe",
            parent_exe=r"C:\Apps\Acme\launcher.exe",
            has_raw_sockets=True,
            mtime=200,
            size=2000,
        ) is True
        assert indexer.observe_process(
            st,
            r"C:\Apps\Acme2\companion.exe",
            mtime=300,
            size=3000,
        ) is True
        assert indexer.observe_domain(st, r"C:\Apps\Acme\bin\game.exe", "api.acmegame.com") is True
        # Common CDNs must be filtered out of app_domains
        assert normalize_app_domain("cdn.cloudflare.com") == ""
        assert normalize_app_domain("edge.akamaiedge.net") == ""
        assert normalize_app_domain("storage.googleapis.com") == ""
        assert indexer.observe_domain(st, r"C:\Apps\Acme\bin\game.exe", "edge.cloudflare.com") is False

        writes_after_initial = indexer.db_write_count
        assert writes_after_initial > 0

        # Steady-state repeated observations MUST do 0 SQLite writes from RAM cache
        for _ in range(50):
            assert indexer.observe_process(st, r"C:\Apps\Acme\launcher.exe", parent_exe=r"C:\Windows\explorer.exe") is False
            assert indexer.observe_process(st, r"C:\Apps\Acme\bin\game.exe", parent_exe=r"C:\Apps\Acme\launcher.exe", has_raw_sockets=True) is False
            assert indexer.observe_domain(st, r"C:\Apps\Acme\bin\game.exe", "sub.acmegame.com") is False
        assert indexer.db_write_count == writes_after_initial

        # Verify system shell boundary (explorer.exe -> launcher.exe NOT linked)
        edges = st.get_app_edges()
        assert not any("explorer.exe" in e["src_exe"] for e in edges)
        # Verify parent edges for Acme apps (no transitive bare-publisher edges — H6)
        assert any(e["kind"] == "parent" and "launcher.exe" in e["src_exe"] and "game.exe" in e["dst_exe"] for e in edges)
        assert not any(e["kind"] == "publisher" for e in edges)

        # System/runtime publishers (Python) in different folders MUST NOT link
        indexer.observe_process(st, r"C:\Python\python.exe", mtime=1, size=10)
        indexer.observe_process(st, r"D:\Tools\python.exe", mtime=2, size=20)
        assert not any(
            "python.exe" in e["src_exe"] and "python.exe" in e["dst_exe"]
            for e in st.get_app_edges()
        )

        # Storefront (different publisher + different folder) MUST NOT link to launched game
        assert should_link_parent_edge(
            r"C:\Store\storefront.exe", r"c:\store", "Big Store Corp.",
            r"D:\Games\Indie\indiegame.exe", r"d:\games\indie", "Indie Studio LLC",
        ) is False
        # Direct wrapper/anticheat service spawned by game MUST keep parent edge
        assert should_link_parent_edge(
            r"D:\Games\Indie\indiegame.exe", r"d:\games\indie", "Indie Studio LLC",
            r"C:\AntiCheat\eac_service.exe", r"c:\anticheat", "EasyAntiCheat Oy",
        ) is True

        # TTL cleanup (14 days) removes stale app_domains rows
        old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat(timespec="seconds")
        st.upsert_app_domain(r"c:\apps\acme\launcher.exe", "stale-example.org", last_seen=old_ts)
        removed = indexer.prune_expired_domains(st, ttl_days=14)
        assert removed >= 1
        assert all(d["domain"] != "stale-example.org" for d in st.get_app_domains())
    finally:
        st.close()


def test_a1_ram_ring_buffer_failed_sockets_not_written_to_db(tmp_path: Path) -> None:
    st = Storage(tmp_path / "a1_ram_buf.db")
    try:
        indexer = AppGraphIndexer(failed_socket_window_sec=300.0, failed_socket_limit_per_proc=200)
        now = time.time()
        # Write 250 events: ring buffer caps at 200 per process, old >5m events evicted, 0 DB writes
        indexer.record_failed_socket(r"C:\Games\Foo\foo.exe", "expired.example", "timeout", ts=now - 400.0)
        for i in range(250):
            indexer.record_failed_socket(r"C:\Games\Foo\foo.exe", f"srv{i}.example:443", "timeout", ts=now - 10.0 + i * 0.01)

        assert indexer.db_write_count == 0
        assert st.list_apps() == []
        recent = indexer.get_recent_failed_sockets(r"C:\Games\Foo\foo.exe", now=now + 5.0)
        assert len(recent) == 200
        assert all(ev["target"] != "expired.example" for ev in recent)
        assert recent[0]["target"] == "srv50.example:443"
        assert recent[-1]["target"] == "srv249.example:443"
    finally:
        st.close()


def test_a1_publisher_reader_uses_local_winapi_no_powershell_no_winverifytrust() -> None:
    import ast

    src = inspect.getsource(app_graph_mod)
    tree = ast.parse(src)
    code_tokens: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            code_tokens.append(node.id)
        elif isinstance(node, ast.Attribute):
            code_tokens.append(node.attr)
        elif isinstance(node, ast.Import):
            code_tokens.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            code_tokens.append(node.module)
    assert "CryptQueryObject" in code_tokens
    assert "WinVerifyTrust" not in code_tokens
    assert "subprocess" not in code_tokens
    assert "Get-AuthenticodeSignature" not in src
    if sys.platform == "win32":
        pub = read_pe_publisher_winapi(sys.executable)
        assert isinstance(pub, str)


def test_a1_auto_mode_has_no_process_rules_and_no_winws2_black_hole(tmp_path: Path) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "a1_route.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        nk = eng._resolve_network_info(st)[0]
        st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="11:22:33:44:55:66"))
        st.save_subscription(
            "sub1",
            "https://example.com/sub",
            [
                VpnNode(
                    tag="FI-VLESS",
                    protocol="vless",
                    server="198.51.100.11",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "FI-VLESS", "server": "198.51.100.11", "server_port": 443},
                ).model_dump(mode="json")
            ],
        )
        # Legacy layer=vpn record for Discord media domain
        st.save_decision(
            Decision(network_key=nk, domain="discordapp.net", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select")
        )
        # Index Discord & a game with has_raw_sockets=1 in default 'auto' mode
        eng.app_graph.observe_process(st, r"C:\Apps\Discord\Discord.exe", has_raw_sockets=True, mtime=1, size=100, publisher="Discord Inc.")
        eng.app_graph.observe_process(st, r"C:\Games\MyGame\game.exe", has_raw_sockets=True, mtime=2, size=200, publisher="Game Studio")
        eng.app_graph.observe_domain(st, r"C:\Apps\Discord\Discord.exe", "media.discordapp.net")
    finally:
        st.close()

    applied = eng.trigger_apply_configs()
    sb_cfg = json.loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    rules = sb_cfg["route"]["rules"]
    rule_sets = sb_cfg["route"].get("rule_set") or []

    # 1. In auto mode, Discord/generic games/Ubisoft are not forced into rs-apps-direct (storefront/anticheat direct rules in vpn_first are allowed)
    rs_dir_doc = json.loads((eng.configs_dir / "rules" / "rs-apps-direct.json").read_text(encoding="utf-8"))
    rs_dir_procs = {p.lower() for r in rs_dir_doc["rules"] for p in (r.get("process_name") or ())}
    assert "discord.exe" not in rs_dir_procs
    assert "game.exe" not in rs_dir_procs
    assert "upc.exe" not in rs_dir_procs

    # 2. In 'auto' mode, NO process rules exist for Discord/browsers/games in sing-box
    for r in rules:
        procs = {p.lower() for p in (r.get("process_name") or ())}
        assert "discord.exe" not in procs
        assert "game.exe" not in procs
        assert "steam.exe" not in procs
        assert "upc.exe" not in procs

    # 3. winws2 invariant: layer=vpn domain (discordapp.net) is NEVER excluded from winws2 DPI profiles
    excl_file = eng.lists_dir / "exclude_unlocker_domains.txt"
    if excl_file.is_file():
        excl_lines = set(excl_file.read_text(encoding="utf-8").splitlines())
        assert "discordapp.net" not in excl_lines
    pass_file = eng.lists_dir / "pass_domains.txt"
    if pass_file.is_file():
        pass_lines = set(pass_file.read_text(encoding="utf-8").splitlines())
        assert "discordapp.net" not in pass_lines

    # Direct call to generate_winws2_tcp_config with bundle_dpi_domains containing a layer=vpn domain ignores it when layer=vpn,
    # while explicit DPI/bundle_dpi_domains on non-vpn domains are routed via dpi_routes.
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    _args, _pal, routes_inv = generate_winws2_tcp_config(
        decisions=[
            Decision(network_key="AS8402:home:test", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2")
        ],
        strategies=strategies,
        lists_dir=tmp_path / "lists_inv",
        configs_dir=tmp_path / "cfg_inv",
        vpn_server_ips=["198.51.100.11"],
        bundle_dpi_domains=["discordapp.net"],
    )
    assert routes_inv.get("discordapp.net", 0) > 0

    # 4. Explicit 'vpn' mode routes the dynamic app group as one piece to vpn-select + dns-vpn via rs-apps-vpn
    eng.set_app_route_mode(r"C:\Games\MyGame\game.exe", "vpn")
    sb_cfg_vpn = json.loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    assert any(
        r.get("outbound") == "vpn-select" and r.get("rule_set") == ["rs-apps-vpn"]
        for r in sb_cfg_vpn["route"]["rules"]
    ), "Explicit route_mode='vpn' must route rs-apps-vpn to vpn-select"
    rs_apps_vpn = json.loads((eng.configs_dir / "rules" / "rs-apps-vpn.json").read_text(encoding="utf-8"))
    assert any(
        any(p.lower() == "game.exe" for p in (r.get("process_name") or ()))
        for r in rs_apps_vpn["rules"]
    ), "Explicit route_mode='vpn' must route game.exe to rs-apps-vpn"
    assert any(
        r.get("server") == "dns-vpn" and "rs-apps-vpn" in (r.get("rule_set") or ())
        for r in sb_cfg_vpn["dns"]["rules"]
    )


# ---------------------------------------------------------------------------
# A2: tg-ws-proxy upstream bypass in mtproto + restart storm guard
# ---------------------------------------------------------------------------


def test_a2_tg_ws_proxy_upstream_bypass_and_supervisor_storm_guard(tmp_path: Path) -> None:
    vpn_nodes = [
        VpnNode(
            tag="DE-VLESS",
            protocol="vless",
            server="198.51.100.20",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "DE-VLESS", "server": "198.51.100.20", "server_port": 443},
        )
    ]
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb_tg.json",
        telegram_mode="mtproto",
    )
    rules = cfg["route"]["rules"]
    tg_rule_idx = next(
        i
        for i, r in enumerate(rules)
        if r.get("outbound") == "vpn-select"
        and set(TG_WS_PROXY_PROCESSES) <= set(r.get("process_name") or [])
        and "188.114.96.0/22" in (r.get("ip_cidr") or [])
        and "172.67.0.0/16" in (r.get("ip_cidr") or [])
        and "91.105.192.0/23" in (r.get("ip_cidr") or [])
    )
    tg_regex_idx = next(
        i
        for i, r in enumerate(rules)
        if r.get("outbound") == "vpn-select" and r.get("process_path_regex")
    )
    tg_direct_idx = next(
        i
        for i, r in enumerate(rules)
        if r.get("outbound") == "direct"
        and (set(TG_WS_PROXY_PROCESSES) <= set(r.get("process_name") or []))
    )
    tg_regex_direct_idx = next(
        i
        for i, r in enumerate(rules)
        if r.get("outbound") == "direct" and r.get("process_path_regex")
    )
    assert tg_rule_idx < tg_direct_idx
    assert tg_regex_idx < tg_regex_direct_idx
    assert set(TELEGRAM_CIDRS) <= set(rules[tg_rule_idx]["ip_cidr"])
    assert set(TG_WS_CLOUDFLARE_CIDRS) <= set(rules[tg_rule_idx]["ip_cidr"])
    assert set(TG_WS_PROXY_PROCESSES) <= set(rules[tg_rule_idx]["process_name"])
    # Never match global python.exe or pythonw.exe in any sing-box route rule
    all_rule_procs = {p.lower() for r in rules for p in (r.get("process_name") or ())}
    assert "python.exe" not in all_rule_procs
    assert "pythonw.exe" not in all_rule_procs

    # Supervisor restart storm guard blocks infinite restart loop for tg-ws-proxy
    (tmp_path / "bin").mkdir(parents=True, exist_ok=True)
    sup = ProcessSupervisor(
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
        restart_window_sec=60.0,
        max_restarts_in_window=3,
        storm_cooldown_sec=20.0,
    )
    cmd = [sys.executable, "-c", "import time; time.sleep(0.05)"]
    try:
        for _ in range(3):
            sup.start_process("tg-ws-proxy", cmd, skip_stop=True)
        with pytest.raises(RestartStormError):
            sup.start_process("tg-ws-proxy", cmd, skip_stop=True)
        guard_status = sup.get_restart_guard_status("tg-ws-proxy")
        assert guard_status["allowed"] is False
        assert guard_status["retry_after_sec"] > 0
    finally:
        sup.stop_all()


# ---------------------------------------------------------------------------
# A3: Safe Windows log rotation without WinError 32
# ---------------------------------------------------------------------------


def test_a3_safe_windows_log_rotation_no_winerror32(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    logs_dir = tmp_path / "logs"
    bin_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Pre-populate oversized sing-box.log (> max_bytes) to test pre-start safe rotation
    sb_log = logs_dir / "sing-box.log"
    sb_log.write_bytes(b"OLD_LOG_LINE\n" * 600)

    sup = ProcessSupervisor(
        bin_dir=bin_dir,
        logs_dir=logs_dir,
        log_max_bytes=2048,
        log_backup_count=2,
    )
    # Child continuously writes >12 KB to stdout/stderr while parent rotates live via PIPE + RotatingFileHandler
    script = (
        "import sys, time\n"
        "for i in range(160):\n"
        "    print(f'line-{i:04d}-' + 'X' * 80, flush=True)\n"
        "    if i % 20 == 0:\n"
        "        time.sleep(0.01)\n"
        "time.sleep(0.1)\n"
    )
    try:
        proc = sup.start_process("sing-box", [sys.executable, "-u", "-c", script], skip_stop=True)
        proc.wait(timeout=10)
        # Allow pipe pump to drain remaining lines cleanly before stopping
        pump = sup._log_pumps.get("sing-box")
        if pump is not None:
            pump[0].join(timeout=2.0)

        assert (logs_dir / "sing-box.prev.log").is_file()
        assert sb_log.is_file()
        assert sb_log.stat().st_size <= 4096
        assert (logs_dir / "sing-box.log.1").is_file()
    finally:
        sup.stop_all()


# ---------------------------------------------------------------------------
# A4: IP_UNICAST_IF probe binding & no false IP_BLOCK when tcp=ok / <5ms RTT
# ---------------------------------------------------------------------------


def test_a4_ip_unicast_if_socket_binding_and_no_false_ip_block(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import socket
    import struct
    import netdoctor.probes as probes_mod
    from netdoctor.classifier import classify_probes
    from netdoctor.models import (
        DnsProbeResult,
        ProbesSummary,
        QuicProbeResult,
        StallProbeResult,
        TcpProbeResult,
        TlsProbeResult,
        VerdictClass,
    )

    if sys.platform == "win32":
        sock_calls: list[tuple[int, int, bytes]] = []

        class _FakeSock:
            family = socket.AF_INET

            def setsockopt(self, level: int, optname: int, value: bytes) -> None:
                sock_calls.append((level, optname, value))

        assert probes_mod._apply_windows_unicast_if(_FakeSock(), 17) is True  # type: ignore[arg-type]
        assert sock_calls == [(socket.IPPROTO_IP, probes_mod._IP_UNICAST_IF_OPT, struct.pack("!I", 17))]

    # Verify probe_tcp calls detect_physical_egress_iface and _open_physical_connection uses IP_UNICAST_IF
    monkeypatch.setattr(probes_mod, "detect_physical_egress_iface", lambda: 23)
    captured_ifaces: list[int | None] = []

    async def _fake_open_phys(ip: str, port: int, *, timeout: float, ssl_ctx=None, server_hostname=None, iface_idx=None):
        eff = iface_idx if iface_idx is not None else probes_mod.detect_physical_egress_iface()
        captured_ifaces.append(eff)
        w = MagicMock()
        w.close = MagicMock()
        w.wait_closed = MagicMock(return_value=asyncio.sleep(0))
        return MagicMock(), w

    monkeypatch.setattr(probes_mod, "_open_physical_connection", _fake_open_phys)
    tcp_res = asyncio.run(probes_mod.probe_tcp("1.1.1.1", port=443, timeout=1.0))
    assert captured_ifaces == [23]
    assert tcp_res.result == "ok"
    assert tcp_res.unreliable is True  # mocked fast connect < 5ms on public IP

    # Classifier A4 invariant: when tcp == "ok", NEVER classify as IP_BLOCK even if both SNIs fail
    report_both_fail = classify_probes(
        "discord.com",
        ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["162.159.135.232"]),
            tcp=TcpProbeResult(result="ok", rtt_ms=2.1, target_ip="162.159.135.232"),
            tls=TlsProbeResult(real_sni="reset", neutral_sni="timeout"),
            stall=StallProbeResult(result="ok"),
            quic=QuicProbeResult(result="ok"),
        ),
    )
    assert VerdictClass.IP_BLOCK not in report_both_fail.verdicts
    assert VerdictClass.SNI_DPI in report_both_fail.verdicts
    assert any(a.layer == "dpi" for a in report_both_fail.recommended)
    assert report_both_fail.probes.tcp.unreliable is True
    assert report_both_fail.confidence <= 0.35

    # Only actual TCP failure (timeout/reset/refused) may produce IP_BLOCK
    report_tcp_blocked = classify_probes(
        "blocked-ip.example",
        ProbesSummary(
            dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["198.51.100.1"]),
            tcp=TcpProbeResult(result="timeout", target_ip="198.51.100.1"),
        ),
    )
    assert report_tcp_blocked.verdicts == [VerdictClass.IP_BLOCK]


# ---------------------------------------------------------------------------
# A5: VPN health strategy — >50% quorum transient_timeout, 3-strike protocol_block,
#     fast failover after 1 short retry, and 3-5s reactive debounce
# ---------------------------------------------------------------------------


def test_a5_vpn_quorum_over_50pct_transient_no_quarantine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    from netdoctor.orchestrators import VpnLayerOrchestrator

    class _DummyWriter:
        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    async def _fake_open_connection(_host: str, _port: int) -> tuple[object, _DummyWriter]:
        return object(), _DummyWriter()

    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)

    st = Storage(tmp_path / "a5_quorum.db")
    try:
        nodes = [
            {"tag": "N1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "enabled": True},
            {"tag": "N2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "enabled": True},
            {"tag": "N3", "protocol": "vless", "server": "198.51.100.3", "server_port": 443, "enabled": True},
        ]
        st.save_subscription("default", "https://sub.example", nodes)
        orch = VpnLayerOrchestrator()

        fake_clash = MagicMock()
        fake_clash.get_proxies = lambda: asyncio.sleep(0, result={"N1": {}, "N2": {}, "N3": {}, "vpn-select": {"now": "N1"}})

        async def _delay(tag: str, **_kw):
            if tag == "N3":
                return {"ok": True, "delay_ms": 50.0, "error": None}
            return {"ok": False, "delay_ms": None, "error": "EOF", "controller_error": False}

        fake_clash.measure_node_delay = _delay

        from unittest.mock import AsyncMock

        # Stage 1: >50% failing with alive peer (N3 ok) is NOT channel_outage (only all-down + control host down triggers transient_timeout)
        for _ in range(4):
            res = asyncio.run(orch.probe_vpn_nodes(nodes, clash_client=fake_clash, storage=st, control_host_check_fn=AsyncMock(return_value=False)))
            by_tag = {r["tag"]: r for r in res}
            assert by_tag["N1"]["probe_result"] != "transient_timeout"
            assert by_tag["N2"]["probe_result"] != "transient_timeout"

        # When ALL nodes fail and control host is down -> transient_timeout, 0 strikes, closed CB
        async def _all_fail(_tag: str, **_kw):
            return {"ok": False, "delay_ms": None, "error": "timeout", "controller_error": False}

        fake_clash.measure_node_delay = _all_fail
        prev_fails = st.get_vpn_node_health_map()["N1"]["consecutive_fails"]
        st.set_vpn_node_cb_state("N1", "closed")
        res_outage = asyncio.run(orch.probe_vpn_nodes(nodes, clash_client=fake_clash, storage=st, control_host_check_fn=AsyncMock(return_value=False)))
        by_tag_out = {r["tag"]: r for r in res_outage}
        assert by_tag_out["N1"]["probe_result"] == "transient_timeout"
        assert by_tag_out["N1"]["cb_state"] == "closed"
        hmap = st.get_vpn_node_health_map()
        assert hmap["N1"]["consecutive_fails"] == prev_fails
    finally:
        st.close()


def test_a5_vpn_3_strike_protocol_block_and_fast_failover_1_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    from netdoctor.orchestrators import VpnLayerOrchestrator

    class _DummyWriter:
        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    async def _fake_open_connection(_host: str, _port: int) -> tuple[object, _DummyWriter]:
        return object(), _DummyWriter()

    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)

    st = Storage(tmp_path / "a5_3strike.db")
    try:
        nodes = [
            {"tag": "N1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "enabled": True},
            {"tag": "N2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "enabled": True},
            {"tag": "N3", "protocol": "vless", "server": "198.51.100.3", "server_port": 443, "enabled": True},
        ]
        st.save_subscription("default", "https://sub.example", nodes)
        orch = VpnLayerOrchestrator()

        proxies = {"N1": {}, "N2": {}, "N3": {}, "vpn-select": {"now": "N1"}, "vpn-auto": {"now": "N1"}}
        fake_clash = MagicMock()
        fake_clash.get_proxies = lambda: asyncio.sleep(0, result=proxies)
        fake_clash.get_connections = lambda: asyncio.sleep(0, result={"connections": []})

        async def _select(sel: str, target: str) -> bool:
            proxies[sel]["now"] = target
            return True

        fake_clash.select_outbound = _select
        fake_clash.close_connections_by_node = lambda _tag: asyncio.sleep(0, result=0)

        delay_calls: dict[str, int] = {}

        async def _delay(tag: str, **_kw):
            delay_calls[tag] = delay_calls.get(tag, 0) + 1
            if tag == "N1":
                return {"ok": False, "delay_ms": None, "error": "tls handshake EOF", "controller_error": False}
            return {"ok": True, "delay_ms": 40.0 if tag == "N2" else 70.0, "error": None}

        fake_clash.measure_node_delay = _delay

        # Strike 1 via reconcile_active_node: fails over to N2 immediately after 1 short retry, but N1 is NOT quarantined yet!
        rec_res = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=fake_clash))
        assert rec_res["ok"] is True
        assert rec_res["action"] == "failover"
        assert rec_res["selected"] == "N2"
        assert delay_calls["N1"] >= 2  # initial check + 1 short retry
        h1 = st.get_vpn_node_health_map()["N1"]
        assert h1["consecutive_fails"] == 1
        assert h1["cb_state"] == "closed"
        assert h1["protocol_ok"] == 1

        # Strike 2 via probe_vpn_nodes (<=50% failing: 1 of 3 against live N2, N3): still soft penalty, no quarantine
        asyncio.run(orch.probe_vpn_nodes(nodes, clash_client=fake_clash, storage=st))
        h2 = st.get_vpn_node_health_map()["N1"]
        assert h2["consecutive_fails"] == 2
        assert h2["cb_state"] == "closed"
        assert h2["protocol_ok"] == 1

        # Strike 3: confirmed protocol_block & open quarantine
        asyncio.run(orch.probe_vpn_nodes(nodes, clash_client=fake_clash, storage=st))
        h3 = st.get_vpn_node_health_map()["N1"]
        assert h3["consecutive_fails"] == 3
        assert h3["cb_state"] == "open"
        assert h3["protocol_ok"] == 0
        assert h3["last_error"] == "protocol_block"
        assert h3["quarantined_until"] != ""
    finally:
        st.close()


def test_a5_reactive_trigger_short_debounce(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "a5_react.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    called_intervals: list[float] = []
    monkeypatch.setattr(
        eng,
        "reconcile_vpn_health",
        lambda min_interval_sec=30.0, force=False: called_intervals.append(min_interval_sec) or {"ok": True},
    )

    assert eng.notify_active_vpn_stalls(1)["skipped"] == "below_threshold"
    assert eng.notify_active_vpn_stalls(3, debounce_sec=4.0) == {"ok": True}
    assert called_intervals == [4.0]
    # Second call within debounce window is debounced
    assert eng.notify_active_vpn_stalls(3, debounce_sec=4.0)["skipped"] == "debounced"
    assert len(called_intervals) == 1


def test_a5_single_host_errors_never_trigger_failover(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from netdoctor.orchestrators import RealtimeConnectionMonitor

    eng = NetdoctorEngine(
        db_path=tmp_path / "a5_single_host.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    reconcile_calls: list[Any] = []
    monkeypatch.setattr(
        eng,
        "reconcile_vpn_health",
        lambda min_interval_sec=30.0, force=False: reconcile_calls.append((min_interval_sec, force)) or {"ok": True},
    )

    # Below threshold (< 3 stalls) on a single domain must NOT trigger even the 204 probe
    assert eng.notify_active_vpn_stalls(2, hosts=["broken-site.example"])["skipped"] == "below_threshold"
    assert reconcile_calls == []

    # >= 3 stalled VPN sockets on 1 domain triggers cheap 204-probe (short debounce),
    # and if 204 is alive, sets 60s alive_cooldown with zero node switch.
    mon = RealtimeConnectionMonitor()
    fake_clash = MagicMock()
    fake_clash.get_connections_sync.return_value = {
        "connections": [
            {
                "id": f"c-{i}",
                "upload": 512,
                "download": 0,
                "chains": ["vpn-select", "NL-1"],
                "metadata": {
                    "network": "tcp",
                    "destinationIP": "198.51.100.50",
                    "destinationPort": "443",
                    "sourcePort": str(50000 + i),
                    "host": "broken-site.example",
                    "process": "chrome.exe",
                },
            }
            for i in range(3)
        ]
    }
    eng.clash_api = fake_clash
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr("netdoctor.orchestrators._is_admin", lambda: True)
    monkeypatch.setattr("netdoctor.orchestrators.psutil.net_connections", lambda kind="inet": [])
    asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=1, timeout=0.5))
    assert reconcile_calls == [(2.5, False)]


def test_a5_multi_host_errors_with_alive_204_probe_sets_60s_cooldown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import netdoctor.orchestrators as orch_mod

    eng = NetdoctorEngine(
        db_path=tmp_path / "a5_alive_cd.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        nodes = [
            {"tag": "NL-Alive", "protocol": "vless", "server": "198.51.100.11", "server_port": 443, "region": "eu", "enabled": True},
            {"tag": "DE-Alt", "protocol": "vless", "server": "198.51.100.12", "server_port": 443, "region": "eu", "enabled": True},
        ]
        st.save_subscription("default", "https://sub.example", nodes)
    finally:
        st.close()

    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(orch_mod, "probe_tcp", lambda *a, **kw: asyncio.sleep(0))

    probed_urls: list[tuple[str, str]] = []
    select_calls: list[tuple[str, str]] = []
    proxies = {"vpn-select": {"now": "vpn-auto"}, "vpn-auto": {"now": "NL-Alive"}, "NL-Alive": {}, "DE-Alt": {}}

    fake_clash = MagicMock()
    fake_clash.get_proxies = lambda: asyncio.sleep(0, result=proxies)
    fake_clash.get_connections = lambda: asyncio.sleep(0, result={"connections": []})

    async def _delay(tag: str, url: str = "https://www.gstatic.com/generate_204", **_kw):
        probed_urls.append((tag, url))
        if "gstatic.com" in url:
            return {"ok": False, "delay_ms": None, "error": "timeout", "controller_error": False}
        return {"ok": True, "delay_ms": 42.0, "error": None, "controller_error": False}

    async def _select(sel: str, target: str) -> bool:
        select_calls.append((sel, target))
        return True

    fake_clash.measure_node_delay = _delay
    fake_clash.select_outbound = _select
    eng.clash_api = fake_clash

    res = eng.notify_active_vpn_stalls(3, hosts=["site-a.example", "site-b.example"])
    assert res["ok"] is True
    assert res["action"] == "keep_sticky"
    assert res["selected"] == "NL-Alive"
    assert ("NL-Alive", "https://www.gstatic.com/generate_204") in probed_urls
    assert ("NL-Alive", "https://cp.cloudflare.com/generate_204") in probed_urls
    assert select_calls == [("vpn-select", "NL-Alive")]

    # Second reactive trigger within 60s alive-probe cooldown is skipped without re-probing
    calls_before = len(probed_urls)
    res2 = eng.notify_active_vpn_stalls(3, hosts=["site-c.example", "site-d.example"])
    assert res2["skipped"] == "alive_cooldown"
    assert len(probed_urls) == calls_before


def test_a5_multi_host_errors_with_dead_204_probe_failover_ru_guard_and_90s_cooldown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import netdoctor.orchestrators as orch_mod
    from netdoctor.models import TcpProbeResult

    async def _dead_tcp(ip: str, port: int = 443, timeout: float = 1.0) -> TcpProbeResult:
        return TcpProbeResult(result="timeout", target_ip=ip)

    monkeypatch.setattr(orch_mod, "probe_tcp", _dead_tcp)

    def _setup_engine(name: str):
        eng = NetdoctorEngine(
            db_path=tmp_path / f"{name}.db",
            configs_dir=tmp_path / f"{name}_cfg",
            lists_dir=tmp_path / f"{name}_lists",
            logs_dir=tmp_path / f"{name}_logs",
            bin_dir=tmp_path / f"{name}_bin",
        )
        st = Storage(eng.db_path)
        try:
            nodes = [
                {"tag": "NL-Dead", "protocol": "vless", "server": "198.51.100.21", "server_port": 443, "region": "eu", "enabled": True},
                {"tag": "RU-Node", "protocol": "vless", "server": "198.51.100.22", "server_port": 443, "region": "ru", "enabled": True},
                {"tag": "PL-Tainted", "protocol": "vless", "server": "198.51.100.23", "server_port": 443, "region": "eu", "enabled": True},
                {"tag": "DE-Clean", "protocol": "vless", "server": "198.51.100.24", "server_port": 443, "region": "eu", "enabled": True},
            ]
            st.save_subscription("default", "https://sub.example", nodes)
            st.upsert_vpn_node_health(
                {
                    "node_tag": "PL-Tainted",
                    "effective_geo": "RU",
                    "geo_ru_tainted": 1,
                }
            )
        finally:
            st.close()
        monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
        return eng

    # Case A: vpn-auto group retest moves vpn-auto.now to DE-Clean
    eng_a = _setup_engine("a5_auto_retest")
    proxies_a = {
        "vpn-select": {"now": "vpn-auto"},
        "vpn-auto": {"now": "NL-Dead"},
        "NL-Dead": {},
        "RU-Node": {},
        "PL-Tainted": {},
        "DE-Clean": {},
    }
    group_delay_calls_a: list[str] = []
    clash_a = MagicMock()
    clash_a.get_proxies = lambda: asyncio.sleep(0, result=proxies_a)
    clash_a.get_connections = lambda: asyncio.sleep(0, result={"connections": []})
    clash_a.close_connections_by_node = lambda _tag: asyncio.sleep(0, result=1)

    async def _delay_a(tag: str, **_kw):
        if tag == "NL-Dead":
            return {"ok": False, "delay_ms": None, "error": "timeout", "controller_error": False}
        return {"ok": True, "delay_ms": 20.0 if tag == "RU-Node" else 55.0, "error": None, "controller_error": False}

    async def _group_delay_a(group_tag: str, **_kw):
        group_delay_calls_a.append(group_tag)
        proxies_a["vpn-auto"]["now"] = "DE-Clean"
        return {"DE-Clean": 55}

    clash_a.measure_node_delay = _delay_a
    clash_a.test_group_delay = _group_delay_a
    clash_a.select_outbound = lambda _sel, _tgt: asyncio.sleep(0, result=True)
    eng_a.clash_api = clash_a

    res_a = eng_a.notify_active_vpn_stalls(3, hosts=["a.example", "b.example"])
    assert res_a["ok"] is True
    assert res_a["action"] == "failover"
    assert res_a["selected"] == "DE-Clean"
    assert group_delay_calls_a == ["vpn-auto"]
    assert proxies_a["vpn-select"]["now"] == "vpn-auto"

    st_a = Storage(eng_a.db_path)
    try:
        assert st_a.get_vpn_node_health_map()["NL-Dead"]["consecutive_fails"] >= 1
    finally:
        st_a.close()
    assert eng_a.notify_active_vpn_stalls(3, hosts=["c.example", "d.example"])["skipped"] == "switch_cooldown"

    # Case B: vpn-auto group retest moves to geo_ru_tainted PL-Tainted -> forced PUT /proxies/vpn-select to DE-Clean
    eng_b = _setup_engine("a5_put_fallback")
    proxies_b = {
        "vpn-select": {"now": "vpn-auto"},
        "vpn-auto": {"now": "NL-Dead"},
        "NL-Dead": {},
        "RU-Node": {},
        "PL-Tainted": {},
        "DE-Clean": {},
    }
    select_calls_b: list[tuple[str, str]] = []
    clash_b = MagicMock()
    clash_b.get_proxies = lambda: asyncio.sleep(0, result=proxies_b)
    clash_b.get_connections = lambda: asyncio.sleep(0, result={"connections": []})
    clash_b.close_connections_by_node = lambda _tag: asyncio.sleep(0, result=1)
    clash_b.measure_node_delay = _delay_a

    async def _group_delay_b(group_tag: str, **_kw):
        proxies_b["vpn-auto"]["now"] = "PL-Tainted"
        return {"PL-Tainted": 30}

    async def _select_b(sel: str, target: str) -> bool:
        select_calls_b.append((sel, target))
        proxies_b[sel]["now"] = target
        return True

    clash_b.test_group_delay = _group_delay_b
    clash_b.select_outbound = _select_b
    eng_b.clash_api = clash_b

    res_b = eng_b.notify_active_vpn_stalls(3, hosts=["a.example", "b.example"])
    assert res_b["ok"] is True
    assert res_b["action"] == "failover"
    assert res_b["selected"] == "DE-Clean"
    assert select_calls_b == [("vpn-select", "DE-Clean")]
    assert proxies_b["vpn-select"]["now"] not in ("RU-Node", "PL-Tainted", "NL-Dead")
    assert eng_b.notify_active_vpn_stalls(3, hosts=["c.example", "d.example"])["skipped"] == "switch_cooldown"


# ---------------------------------------------------------------------------
# A6: circular with pass (fails=1, retrans=3, strategy=2..5) + poisoned DB cleanup
# ---------------------------------------------------------------------------


def test_a6_circular_pass_fails1_retrans3_diverse_strategies_2_to_5(tmp_path: Path) -> None:
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    args, pal_idx, _ = generate_winws2_tcp_config(
        decisions=[],
        strategies=strategies,
        lists_dir=tmp_path / "lists_circ",
        configs_dir=tmp_path / "cfg_circ",
        isp_best_tls="tls_alt1_199_fake_fakedsplit",
    )
    joined = "\n".join(args)
    assert any("netdoctor_router:fails=2:time=300:retrans=3:nld=2" in a for a in args)
    assert "--lua-desync=pass:strategy=1" in args
    for s_idx in range(2, 6):
        assert f":strategy={s_idx}" in joined
    assert len(pal_idx) >= 4
    assert "hostfakesplit" in joined
    assert "seqovl" in joined


def test_a6_cleanup_poisoned_db_records_migration(tmp_path: Path) -> None:
    import sqlite3

    db_file = tmp_path / "poisoned_v4.db"
    st_seed = Storage(db_file)
    try:
        nk = st_seed.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        # Poisoned .ru VPN decision
        st_seed.save_decision(Decision(network_key=nk, domain="yandex.ru", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"))
        # Poisoned non-.ru unconfirmed IP_BLOCK (tcp=ok, rtt<5ms)
        st_seed.save_decision(Decision(network_key=nk, domain="discordapp.net", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"))
        # Pinned user VPN decision must NOT be deleted
        st_seed.save_decision(Decision(network_key=nk, domain="manual-vpn.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True))
        # Poisoned protocol_block quarantine
        st_seed.upsert_vpn_node_health(
            {
                "node_tag": "DE-Node",
                "subscription_id": "default",
                "cb_state": "open",
                "consecutive_fails": 2,
                "quarantined_until": "2099-01-01T00:00:00+00:00",
                "protocol_ok": 0,
                "last_error": "protocol_block",
                "last_checked_at": "2026-01-01T00:00:00+00:00",
            }
        )
        # Confirmed TCP timeout IP_BLOCK should be preserved
        st_seed.save_decision(Decision(network_key=nk, domain="real-ipblock.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"))
        st_seed.conn.execute(
            """
            INSERT INTO verdicts (network_key, domain, protocol, verdicts_json, probes_json, recommended_json, confidence, bypass_active, checked_at, ttl_sec)
            VALUES (?, 'real-ipblock.example', 'tls', '["ip_block"]', '{"tcp":{"result":"timeout","rtt_ms":null}}', '[]', 0.9, 0, '2026-01-01T00:00:00Z', 21600)
            """,
            (nk,),
        )
        # Downgrade PRAGMA user_version to 4 to simulate pre-A6 poisoned DB upgrade
        st_seed.conn.execute("PRAGMA user_version = 4")
        st_seed.conn.commit()
    finally:
        st_seed.close()

    # Re-opening Storage triggers v5 migration -> automatic one-time cleanup
    st_up = Storage(db_file)
    try:
        assert st_up.get_schema_version() == CURRENT_DB_VERSION
        assert CURRENT_DB_VERSION >= 6
        decs = {d.domain: d for d in st_up.get_decisions(nk, active_only=False)}
        assert "yandex.ru" not in decs
        assert "discordapp.net" not in decs
        assert "manual-vpn.example" in decs
        assert "real-ipblock.example" in decs

        hmap = st_up.get_vpn_node_health_map()
        assert hmap["DE-Node"]["cb_state"] == "closed"
        assert hmap["DE-Node"]["consecutive_fails"] == 0
        assert hmap["DE-Node"]["protocol_ok"] == 1
        assert hmap["DE-Node"]["last_error"] == ""
    finally:
        st_up.close()


def test_singbox_never_emits_bundle_alert(tmp_path: Path) -> None:
    from netdoctor.orchestrators import RealtimeConnectionMonitor

    st = Storage(tmp_path / "sb_alert.db")
    try:
        st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="Test"))
        mon = RealtimeConnectionMonitor()
        mock_clash = MagicMock()
        mock_clash.get_connections_sync.return_value = {
            "connections": [
                {
                    "id": "sb-unnamed-1",
                    "metadata": {"destinationIP": "198.51.100.77", "destinationPort": 9000, "network": "tcp"},
                    "upload": 500,
                    "download": 0,
                    "start": "2020-01-01T00:00:00Z",
                    "chains": ["direct"],
                },
                {
                    "id": "sb-named-2",
                    "metadata": {
                        "destinationIP": "198.51.100.78",
                        "destinationPort": 9001,
                        "network": "udp",
                        "processPath": r"C:\Netdoctor\bin\sing-box.exe",
                    },
                    "upload": 900,
                    "download": 0,
                    "start": "2020-01-01T00:00:00Z",
                    "chains": ["direct"],
                },
            ]
        }
        mon.scan_active_connections(st, tmp_path / "logs", clash_client=mock_clash)
        assert "sing-box" not in mon._last_stalled_direct_procs
        assert "sing-box.exe" not in mon._last_stalled_direct_procs
        assert list(mon.pending_bundle_alerts) == []
    finally:
        st.close()


def test_winws2_strategy_search_bypasses_restart_storm_guard(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir(parents=True, exist_ok=True)
    sup = ProcessSupervisor(
        bin_dir=tmp_path / "bin",
        logs_dir=tmp_path / "logs",
        restart_window_sec=60.0,
        max_restarts_in_window=3,
        storm_cooldown_sec=30.0,
    )
    cmd = [sys.executable, "-c", "import time; time.sleep(0.05)"]
    try:
        # Intentional strategy search reloads (> max_restarts_in_window) succeed with bypass_storm_guard=True
        for _ in range(6):
            sup.reload_process("winws2", cmd, bypass_storm_guard=True)
        # Crash-loop / tg-ws-proxy storm protection remains active when bypass_storm_guard=False
        for _ in range(3):
            sup.reload_process("tg-ws-proxy", cmd, bypass_storm_guard=False)
        with pytest.raises(RestartStormError):
            sup.reload_process("tg-ws-proxy", cmd, bypass_storm_guard=False)
    finally:
        sup.stop_all()


def test_ai_smartdns_http_403_rejected_and_falls_back_to_unified_vpn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import netdoctor.orchestrators as orch_mod
    from netdoctor.config_gen import build_singbox_rulesets_payload
    from netdoctor.models import DnsProbeResult, StallProbeResult, TcpProbeResult
    from netdoctor.orchestrators import DnsLayerOrchestrator

    srv = {
        "id": "comss_dns",
        "name": "Comss.one",
        "ip": "83.220.169.155",
        "doh": "https://dns.comss.one/dns-query",
        "category": "ai_bypass",
    }

    async def fake_probe_dns(domain: str, doh_url: str | None = None, timeout: float = 1.8) -> DnsProbeResult:
        if domain == "claude.ai":
            return DnsProbeResult(system="ok", doh="ok", system_ips=[], doh_ips=["160.79.104.10"])
        return DnsProbeResult(system="ok", doh="ok", system_ips=[], doh_ips=["8.47.69.0"])

    async def fake_probe_tcp(ip: str, port: int = 443, timeout: float = 1.8) -> TcpProbeResult:
        return TcpProbeResult(result="ok", rtt_ms=15.0, target_ip=ip)

    async def fake_tls_ok(ip: str, port: int, sni: str, verify: bool = False, timeout: float = 2.0) -> tuple[str, float | None]:
        return "ok", 20.0

    async def fake_probe_stall(*args: Any, **kwargs: Any) -> StallProbeResult:
        return StallProbeResult(result="ok", bytes_read=128, http_status=403)

    monkeypatch.setattr(orch_mod, "probe_dns", fake_probe_dns)
    monkeypatch.setattr(orch_mod, "probe_tcp", fake_probe_tcp)
    monkeypatch.setattr(orch_mod, "_single_tls_handshake", fake_tls_ok)
    monkeypatch.setattr(orch_mod, "probe_stall", fake_probe_stall)

    orch = DnsLayerOrchestrator()
    res_chatgpt = asyncio.run(
        orch.probe_dns_server_for_domain("chatgpt.com", srv, baseline_ips={"104.18.32.47"}, timeout=1.5)
    )
    assert res_chatgpt["ok"] is False

    res_claude = asyncio.run(
        orch.probe_dns_server_for_domain("claude.ai", srv, baseline_ips={"160.79.104.10"}, timeout=1.5)
    )
    assert res_claude["ok"] is False

    decs = [
        Decision(
            network_key="AS1:home:default",
            domain="chatgpt.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-ai",
        ),
        Decision(
            network_key="AS1:home:default",
            domain="claude.ai",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-ai",
        ),
    ]
    payload = build_singbox_rulesets_payload(
        decs,
        smartdns_domains=["chatgpt.com", "claude.ai", "gemini.google.com"],
        routing_mode="no_vpn",
    )
    assert "rs-vpn-ai" not in payload
    rs_ai = payload["rs-ai"][0]["domain_suffix"]
    assert "chatgpt.com" in rs_ai
    assert "claude.ai" in rs_ai
    rs_smartdns = payload["rs-smartdns"][0]["domain_suffix"]
    assert "chatgpt.com" not in rs_smartdns
    assert "claude.ai" not in rs_smartdns

    from netdoctor.config_gen import generate_singbox_config
    from netdoctor.models import VpnNode

    ru_dns = {
        "id": "ru_custom",
        "name": "RU Custom DNS",
        "ip": "195.208.4.1",
        "doh_url": "https://dns.example.ru/dns-query",
        "category": "popular",
    }
    node = VpnNode(
        tag="DE-1",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        region="eu",
        raw_outbound={"type": "vless", "tag": "DE-1", "server": "198.51.100.10", "server_port": 443, "uuid": "u"},
    )
    sb_cfg = generate_singbox_config(
        decisions=decs,
        vpn_nodes=[node],
        doh_server="195.208.4.1",
        dns_catalog={"ru_custom": ru_dns},
        base_dns=ru_dns,
        ruleset_dir=tmp_path / "rules",
        enable_tun=False,
    )
    dns_servers_by_tag = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert dns_servers_by_tag["dns-vpn"]["server"] == "1.1.1.1"
    assert dns_servers_by_tag["dns-vpn"]["detour"] == "vpn-select"
    assert any(
        r.get("server") == "dns-vpn" and "rs-vpn" in (r.get("rule_set") or [])
        for r in sb_cfg["dns"]["rules"]
    )



