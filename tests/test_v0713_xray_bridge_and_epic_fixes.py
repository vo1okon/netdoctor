"""Regression tests for v0.7.13 hotfix: Xray bridge port desync & Epic/Fortnite routing."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.bundles import compile_bundle_rules, load_bundles
from netdoctor.core.engine import NetdoctorEngine, _recover_xray_bridge_ports_from_disk
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    Protocol,
    ProbesSummary,
    QuicProbeResult,
    StallProbeResult,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.orchestrators import RealtimeConnectionMonitor, VpnLayerOrchestrator
from netdoctor.storage import Storage


def _find_free_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    cfg = tmp_path / "configs"
    lists = tmp_path / "lists"
    logs = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    for d in (cfg, lists, logs, bin_dir):
        d.mkdir(parents=True, exist_ok=True)
    return NetdoctorEngine(
        db_path=tmp_path / "test.db",
        configs_dir=cfg,
        lists_dir=lists,
        logs_dir=logs,
        bin_dir=bin_dir,
    )


def test_start_services_persists_xray_bridge_ports_and_adopt_fallback(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    eng._xray_bridge_ports = {"node-reality": 18234}

    captured_meta: list[dict] = []

    class _FakeProc:
        pid = 4242

        def poll(self):
            return None

    class _FakeSup:
        def __init__(self, **_kwargs):
            self.processes = {"sing-box": _FakeProc(), "xray": _FakeProc()}

        def start_stack(self, _specs, **_kwargs):
            return list(self.processes.values())

        def set_runtime_meta(self, meta: dict):
            captured_meta.append(dict(meta))

        def status(self):
            return {}

    (eng.bin_dir / "sing-box.exe").write_bytes(b"fake")
    (eng.bin_dir / "winws2.exe").write_bytes(b"fake")
    (eng.bin_dir / "xray.exe").write_bytes(b"fake")
    sb_cfg = eng.configs_dir / "sing-box.json"
    xr_cfg = eng.configs_dir / "xray.json"
    sb_cfg.write_text(json.dumps({"outbounds": []}), encoding="utf-8")
    xr_cfg.write_text(
        json.dumps(
            {
                "inbounds": [
                    {"tag": "in-abc123", "protocol": "socks", "listen": "127.0.0.1", "port": 18234},
                ]
            }
        ),
        encoding="utf-8",
    )

    fake_applied = {
        "stack_mode": "hybrid",
        "winws2_config": "",
        "winws2_tcp_args": [],
        "winws2_udp_args": [],
        "winws2_args": [],
        "singbox_config": str(sb_cfg),
        "xray_config": str(xr_cfg),
        "vpn_nodes_count": 1,
        "dpi_palette": {},
    }

    with (
        patch("netdoctor.core.engine.ProcessSupervisor", _FakeSup),
        patch.object(eng, "trigger_apply_configs", return_value=fake_applied),
        patch.object(eng, "_should_run_tg_ws_proxy", return_value=False),
        patch.object(eng, "_detect_local_gateway_ip", return_value="192.168.1.1"),
        patch.object(eng, "_sync_singbox_vpn_selector"),
        patch.object(eng, "_schedule_stale_subscription_refresh"),
        patch.object(eng, "_start_demotion_loop"),
        patch.object(eng, "_start_auto_heal_loop"),
        patch.object(eng, "schedule_first_run_dns_pick"),
        patch.object(eng, "_schedule_clock_drift_check"),
        patch("netdoctor.core.engine.enable_windows_smhnr_guard"),
        patch("netdoctor.core.engine._is_admin", return_value=True),
        patch("netdoctor.core.engine.detect_bypass_active", return_value=False),
        patch.object(eng, "has_core_binaries", return_value=True),
    ):
        res = eng.start_services()

    assert res["ok"] is True
    assert captured_meta, "set_runtime_meta must be called"
    assert captured_meta[0]["xray_bridge_ports"] == {"node-reality": 18234}

    # Verify _runtime_meta_snapshot falls back to _xray_bridge_ports when _running is empty
    eng._running_xray_bridge_ports = {}
    assert eng._runtime_meta_snapshot()["xray_bridge_ports"] == {"node-reality": 18234}

    # Verify disk recovery falls back to xray.json inbounds when supervisor_state / sing-box.json has no match
    sb_cfg.write_text(
        json.dumps(
            {
                "outbounds": [
                    {"type": "socks", "server": "127.0.0.1", "server_port": 19999, "tag": "stale"}
                ]
            }
        ),
        encoding="utf-8",
    )
    recovered = _recover_xray_bridge_ports_from_disk(eng.configs_dir)
    assert recovered == {"in-abc123": 18234}

    # Verify adopt preserves live xray.exe ports via _xray_port_allocator even with synthetic in-* owner tags
    eng._running_xray_bridge_ports = recovered
    with patch.object(eng, "_collect_processes_state", return_value={"xray": {"running": True}}):
        alloc = eng._xray_port_allocator(exclude={2080, 2081})
    assert alloc("node-reality", 18234, set()) == 18234


def test_auto_heal_syncs_singbox_immediately_when_xray_ports_change(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    xr_exe = eng.bin_dir / "xray.exe"
    sb_exe = eng.bin_dir / "sing-box.exe"
    xr_exe.write_bytes(b"fake")
    sb_exe.write_bytes(b"fake")
    xr_cfg = eng.configs_dir / "xray.json"
    sb_cfg = eng.configs_dir / "sing-box.json"
    xr_cfg.write_text(
        json.dumps({"inbounds": [{"tag": "in-new", "protocol": "socks", "listen": "127.0.0.1", "port": 18500}]}),
        encoding="utf-8",
    )
    sb_cfg.write_text(
        json.dumps({"outbounds": [{"type": "socks", "server": "127.0.0.1", "server_port": 18100, "tag": "node-1"}]}),
        encoding="utf-8",
    )
    eng._desired_running = True
    eng._running_xray_bridge_ports = {"node-1": 18100}
    eng._xray_bridge_ports = {"node-1": 18500}
    eng._last_singbox_hash = "same-hash"
    eng._supervisor = MagicMock()

    reload_calls: list[dict] = []

    def _fake_reload(**kwargs):
        reload_calls.append(dict(kwargs))
        return {"ok": True, "reloaded": True}

    with (
        patch.object(
            eng,
            "_collect_processes_state",
            return_value={"sing-box": {"running": True}, "xray": {"running": False}, "winws2": {"running": False}},
        ),
        patch.object(eng, "get_stack_mode", return_value="hybrid"),
        patch.object(eng, "_check_xray_bridge_tcp_healthy", return_value=False),
        patch.object(eng, "_restart_xray", return_value={"ok": True, "reloaded": True}),
        patch.object(eng, "_active_working_connections", return_value=[{"process": "chrome.exe", "remote": "1.1.1.1:443"}]),
        patch.object(eng, "reload_singbox_if_changed", side_effect=_fake_reload),
        patch.object(eng, "notify_active_vpn_stalls"),
        patch.object(eng, "_should_run_tg_ws_proxy", return_value=False),
        patch.object(eng, "_detect_local_gateway_ip", return_value="192.168.1.1"),
        patch("netdoctor.core.engine._is_admin", return_value=True),
    ):
        eng.ensure_services_healthy()

    assert reload_calls, "sing-box MUST reload synchronously when xray ports diverge from live sing-box"
    assert reload_calls[0]["defer_if_active"] is False
    assert eng._running_xray_bridge_ports == {"node-1": 18500}


def test_probe_vpn_node_passes_xray_bridge_ports_to_check_health(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = eng._get_storage()
    st.save_subscription(
        "sub1",
        "vless://test",
        [{"tag": "Node-Reality", "protocol": "vless", "server": "example.com", "server_port": 443, "enabled": True}],
    )
    eng._running_xray_bridge_ports = {"Node-Reality": 18234}

    captured: dict = {}

    async def _fake_check_health(nodes, **kwargs):
        captured.update(kwargs)
        return {"nodes": [dict(nodes[0], alive=True, ping_ms=42.0)]}

    with (
        patch.object(eng, "_collect_processes_state", return_value={"sing-box": {"running": True}}),
        patch.object(eng.orchestrator.vpn, "check_health", side_effect=_fake_check_health),
    ):
        probed = eng.probe_vpn_node("Node-Reality")

    assert probed["alive"] is True
    assert captured.get("xray_bridge_ports") == {"Node-Reality": 18234}


def test_dead_local_xray_bridge_port_does_not_mark_protocol_block() -> None:
    dead_port = _find_free_closed_port()
    vpn = VpnLayerOrchestrator()

    err, proto_ok, skip_cb = asyncio.run(
        vpn._classify_tunnel_failure(
            "An error occurred in the delay test",
            server="198.51.100.10",
            port=443,
            is_udp=False,
            prev_proto_ok=True,
            timeout=1.0,
            bridge_port=dead_port,
        )
    )

    assert err == "xray_bridge_down"
    assert err != "protocol_block"
    assert proto_ok is True
    assert skip_cb is True


def test_vpn_decision_and_epic_bundle_or_fortnite_override_rs_direct_and_pass_singbox_check(tmp_path: Path) -> None:
    # Case A: unpinned active Decision(layer="vpn") (e.g. UnansweredWatch ip_block escalation)
    dec_epic = Decision(
        network_key="net1",
        domain="epicgames.com",
        protocol=Protocol.TLS,
        layer="vpn",
        strategy_id="vpn-select",
        status="active",
        pinned=False,
    )
    dec_cdn = Decision(
        network_key="net1",
        domain="epicgamescdn.com",
        protocol=Protocol.TLS,
        layer="vpn",
        strategy_id="vpn-select",
        status="active",
        pinned=False,
    )
    payload_a = build_singbox_rulesets_payload(
        [dec_epic, dec_cdn],
        routing_mode="vpn_first",
        has_usable_vpn=True,
        cdn_games_direct=True,
        country_cc="ru",
    )
    rs_direct_a = {d for r in payload_a["rs-direct"] for d in r.get("domain_suffix", [])}
    rs_vpn_a = {d for r in payload_a["rs-vpn"] for d in r.get("domain_suffix", [])}
    assert not any(d == "epicgames.com" or d.endswith(".epicgames.com") for d in rs_direct_a)
    assert not any(d == "epicgamescdn.com" or d.endswith(".epicgamescdn.com") for d in rs_direct_a)
    assert "epicgames.com" in rs_vpn_a
    assert "epicgamescdn.com" in rs_vpn_a

    # Case B: epic bundle set to mode="vpn"
    bundles = load_bundles()
    epic_br = compile_bundle_rules(bundles, {"epic": {"mode": "vpn"}})
    assert "cloudflare.epicgamescdn.com" not in epic_br["direct_domains"]
    assert "cloudflare.epicgamescdn.com" in epic_br["vpn_domains"]

    rules_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    node = VpnNode(
        tag="NL-Test",
        protocol="ss",
        server="198.51.100.5",
        server_port=8388,
        raw_outbound={
            "type": "shadowsocks",
            "tag": "NL-Test",
            "server": "198.51.100.5",
            "server_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "dGVzdHBhc3N3b3JkMTIzNA==",
        },
    )
    generate_singbox_config(
        decisions=[dec_epic],
        vpn_nodes=[node],
        output_path=cfg_path,
        ruleset_dir=rules_dir,
        bundle_rules=epic_br,
        routing_mode="vpn_first",
        cdn_games_direct=True,
        country_cc="ru",
        write_rulesets=True,
        enable_tun=False,
    )
    rs_direct_disk = json.loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    rs_vpn_disk = json.loads((rules_dir / "rs-vpn.json").read_text(encoding="utf-8"))
    disk_direct_doms = {d for r in rs_direct_disk.get("rules", []) for d in r.get("domain_suffix", [])}
    disk_vpn_doms = {d for r in rs_vpn_disk.get("rules", []) for d in r.get("domain_suffix", [])}
    assert "epicgames.com" not in disk_direct_doms
    assert "epicgamescdn.com" not in disk_direct_doms
    assert "cloudflare.epicgamescdn.com" not in disk_direct_doms
    assert "epicgames.com" in disk_vpn_doms
    assert "cloudflare.epicgamescdn.com" in disk_vpn_doms

    # Case C: FortniteClient-Win64-Shipping.exe in vpn_processes with cdn_games_direct=True
    payload_c = build_singbox_rulesets_payload(
        [],
        vpn_processes=["FortniteClient-Win64-Shipping.exe"],
        routing_mode="vpn_first",
        has_usable_vpn=True,
        cdn_games_direct=True,
        country_cc="ru",
    )
    rs_direct_c = {d for r in payload_c["rs-direct"] for d in r.get("domain_suffix", [])}
    rs_vpn_c = {d for r in payload_c["rs-vpn"] for d in r.get("domain_suffix", [])}
    assert "epicgames.com" not in rs_direct_c
    assert "epicgamescdn.com" not in rs_direct_c
    assert "epicgames.com" in rs_vpn_c
    assert "cloudflare.epicgamescdn.com" in rs_vpn_c

    sb_exe = Path("bin") / "sing-box.exe"
    if sb_exe.is_file():
        chk = subprocess.run([str(sb_exe), "check", "-c", str(cfg_path)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"sing-box check failed: {chk.stdout}\n{chk.stderr}"


def test_heal_one_skips_short_direct_probe_on_16kb_stall_and_launcher_not_game_origin(tmp_path: Path) -> None:
    db_path = tmp_path / "heal.db"
    fake_net = NetworkFingerprint(asn=64500, kind=NetworkKind.HOME, isp="test-isp", gateway_mac="default")
    net_key = fake_net.key
    st = Storage(db_path)
    st.upsert_network(fake_net)
    st.set_setting("stack_mode", "dpi_only")
    st.save_decision(
        Decision(
            network_key=net_key,
            domain="connect.epicgames.dev",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="strat-1",
            status="active",
            fallback_strategies=["strat-2"],
        )
    )
    st.close()

    monitor = RealtimeConnectionMonitor()
    monitor._strike_min_window_sec = 0.0
    monitor._fast_stall_strike_min_window_sec = 0.0

    # Short < 16 KB response that looks OK on fast probe
    small_ok_probes = ProbesSummary(
        dns=DnsProbeResult(system="ok", doh="ok", system_ips=["104.18.0.1"], doh_ips=["104.18.0.1"]),
        tcp=TcpProbeResult(result="ok", rtt_ms=25.0, target_ip="104.18.0.1"),
        tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=40.0),
        stall=StallProbeResult(result="ok", bytes_read=512, http_status=200),
        quic=QuicProbeResult(result="skipped"),
    )

    cfg_dir = tmp_path / "configs"
    logs_dir = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    for d in (cfg_dir, logs_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)

    backend = SimpleNamespace(
        db_path=db_path,
        bin_dir=bin_dir,
        configs_dir=cfg_dir,
        logs_dir=logs_dir,
        hosts_path=None,
        get_stack_mode=lambda: "dpi_only",
        get_vpn_nodes=lambda: [],
        get_routing_policy=lambda: {"default_action": "auto"},
        _resolve_network_info=lambda _st: (net_key, 64500, "home", "test-isp"),
        _seed_default_strategies=lambda _st: None,
        _collect_processes_state=lambda: {"winws2": {"running": True}},
        apply_dpi_route_hot_reload=MagicMock(),
    )

    with (
        patch("netdoctor.orchestrators.detect_network_fingerprint", new=AsyncMock(return_value=fake_net)),
        patch("netdoctor.orchestrators.detect_bypass_active", return_value=True),
        patch("netdoctor.orchestrators.run_domain_probes", new=AsyncMock(return_value=small_ok_probes)),
        patch("netdoctor.orchestrators.run_fast_triage_probes", new=AsyncMock(return_value=small_ok_probes)),
        patch("netdoctor.orchestrators._is_admin", return_value=True),
        patch.object(monitor, "check_local_internet_health", new=AsyncMock(return_value=True)),
        patch.object(monitor, "_probe_via_vpn", new=AsyncMock(return_value=True)),
        patch.object(
            monitor,
            "scan_active_connections",
            return_value=[
                {
                    "domain": "connect.epicgames.dev",
                    "process": "EpicGamesLauncher.exe",
                    "remote_ip": "104.18.0.1",
                    "remote_port": 443,
                    "protocol": "tls",
                    "layer": "dpi",
                    "health": "needs_fix",
                    "socket_status": "16KB_STALL",
                    "stall_age_sec": 10.0,
                    "has_decision": True,
                }
            ],
        ),
    ):
        asyncio.run(monitor.auto_heal_connections(backend, max_domains_per_tick=1, timeout=1.0))

    st2 = Storage(db_path)
    dec_after = next(
        (d for d in st2.get_decisions(net_key, active_only=False) if d.domain in ("connect.epicgames.dev", "epicgames.dev") and d.protocol == Protocol.TLS),
        None,
    )
    st2.close()
    assert dec_after is not None
    assert dec_after.layer != "direct", "16kb_stall MUST NOT seal domain back into direct on <16KB reply"
    for call in backend.apply_dpi_route_hot_reload.call_args_list:
        assert call.kwargs.get("layer") != "direct"
