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


def test_allow_insecure_parsing_and_ip_sni_auto_enable(tmp_path: Path) -> None:
    import base64

    from netdoctor.config_gen import generate_xray_bridge_config
    from netdoctor.vpn import parse_single_uri, parse_subscription_payload

    # 1. vless:// variants
    n_vless_ai = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=example.org&type=xhttp&allowInsecure=1#VL1"
    )
    n_vless_in = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=example.org&type=xhttp&insecure=true#VL2"
    )
    n_vless_sn = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=example.org&type=xhttp&allow_insecure=1#VL3"
    )
    n_vless_ip_omitted = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.11:443?security=tls&sni=10.10.10.10&type=xhttp#VL-IP"
    )
    n_vless_ip_explicit_false = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.12:443?security=tls&sni=10.10.10.10&type=xhttp&insecure=0#VL-IP-Strict"
    )
    n_vless_dom_omitted = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=valid.example.org&type=xhttp#VL-DOM"
    )
    assert n_vless_ai and n_vless_ai.raw_outbound["tls"].get("insecure") is True
    assert n_vless_in and n_vless_in.raw_outbound["tls"].get("insecure") is True
    assert n_vless_sn and n_vless_sn.raw_outbound["tls"].get("insecure") is True
    assert n_vless_ip_omitted and "insecure" not in n_vless_ip_omitted.raw_outbound["tls"]
    assert n_vless_ip_explicit_false and n_vless_ip_explicit_false.raw_outbound["tls"].get("insecure") is False

    # 2. vmess:// variants
    vmess_payload = base64.b64encode(
        json.dumps(
            {
                "v": "2",
                "ps": "VM1",
                "add": "203.0.113.20",
                "port": "443",
                "id": "22222222-2222-2222-2222-222222222222",
                "tls": "tls",
                "sni": "vm.example.org",
                "allow_insecure": "true",
            }
        ).encode("utf-8")
    ).decode("ascii")
    n_vmess = parse_single_uri(f"vmess://{vmess_payload}")
    assert n_vmess and n_vmess.raw_outbound["tls"].get("insecure") is True

    # 3. trojan:// variants
    n_trojan = parse_single_uri(
        "trojan://secret@203.0.113.30:443?security=tls&sni=tr.example.org&allow_insecure=1#TR1"
    )
    assert n_trojan and n_trojan.raw_outbound["tls"].get("insecure") is True

    # 4. JSON subscriptions (sing-box outbounds with allowInsecure / allow_insecure + Xray last_config)
    sub_json = json.dumps(
        {
            "outbounds": [
                {
                    "type": "trojan",
                    "tag": "JSON-SB-AI",
                    "server": "203.0.113.40",
                    "server_port": 443,
                    "password": "pw",
                    "tls": {"enabled": True, "server_name": "js.example.org", "allowInsecure": True},
                },
                {
                    "type": "vless",
                    "tag": "JSON-SB-SN",
                    "server": "203.0.113.41",
                    "server_port": 443,
                    "uuid": "33333333-3333-3333-3333-333333333333",
                    "tls": {"enabled": True, "server_name": "js2.example.org", "allow_insecure": "1"},
                },
            ]
        }
    )
    json_nodes = parse_subscription_payload(sub_json, subscription_id="sub-json")
    assert len(json_nodes) == 2
    for jn in json_nodes:
        assert jn.raw_outbound["tls"].get("insecure") is True
        assert "allowInsecure" not in jn.raw_outbound["tls"]
        assert "allow_insecure" not in jn.raw_outbound["tls"]

    xray_json = json.dumps(
        [
            {
                "remarks": "XRAY-AI",
                "outbounds": [
                    {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "203.0.113.50",
                                    "port": 443,
                                    "users": [{"id": "44444444-4444-4444-4444-444444444444"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {"serverName": "xr.example.org", "allow_insecure": 1},
                        },
                    }
                ],
            }
        ]
    )
    xray_nodes = parse_subscription_payload(xray_json, subscription_id="sub-xr")
    assert len(xray_nodes) == 1
    assert xray_nodes[0].raw_outbound["tls"].get("insecure") is True

    # 5. Xray 26.x bridge config NEVER emits allowInsecure, and forwards pcs/vcn
    fake_pcs = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    n_vless_pinned = parse_single_uri(
        f"vless://11111111-1111-1111-1111-111111111111@203.0.113.13:443"
        f"?security=tls&sni=10.10.10.10&type=xhttp&pcs={fake_pcs}&vcn=cert.example.org#VL-PIN"
    )
    assert n_vless_pinned is not None
    assert n_vless_pinned.raw_outbound["tls"].get("pinnedPeerCertSha256") == fake_pcs
    assert n_vless_pinned.raw_outbound["tls"].get("verifyPeerCertByName") == "cert.example.org"

    xr_cfg, _ports = generate_xray_bridge_config(
        [n_vless_ai, n_vless_ip_omitted, n_vless_ip_explicit_false, n_vless_dom_omitted, n_vless_pinned, xray_nodes[0]]
    )
    xr_tls_outbounds = [
        ob["streamSettings"]["tlsSettings"]
        for ob in xr_cfg["outbounds"]
        if ob.get("streamSettings", {}).get("security") == "tls"
    ]
    assert len(xr_tls_outbounds) == 6
    for ts in xr_tls_outbounds:
        assert "allowInsecure" not in ts
    pinned_ts = [ts for ts in xr_tls_outbounds if ts.get("pinnedPeerCertSha256") == fake_pcs]
    assert len(pinned_ts) == 1
    assert pinned_ts[0].get("verifyPeerCertByName") == "cert.example.org"

    # 6. Native sing-box TLS outbound consistency (IP SNI auto-enables insecure, aliases & Xray-only fields stripped)
    native_ip_node = VpnNode(
        tag="Native-IP-TLS",
        protocol="trojan",
        server="203.0.113.60",
        server_port=443,
        raw_outbound={
            "type": "trojan",
            "tag": "Native-IP-TLS",
            "server": "203.0.113.60",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": True,
                "server_name": "10.10.10.10",
                "allowInsecure": 0,
                "pinnedPeerCertSha256": fake_pcs,
                "verifyPeerCertByName": "cert.example.org",
                "pcs": fake_pcs,
                "vcn": "cert.example.org",
            },
        },
    )
    # Explicit allowInsecure=0 keeps insecure off, and Xray-only TLS fields never leak into sing-box.json
    sb_strict = generate_singbox_config(
        decisions=[],
        vpn_nodes=[native_ip_node],
        output_path=tmp_path / "sb_strict.json",
        ruleset_dir=tmp_path / "rules_strict",
        enable_tun=False,
    )
    ob_strict = next(o for o in sb_strict["outbounds"] if o.get("tag") == "Native-IP-TLS")
    for forbidden_k in ("allowInsecure", "pinnedPeerCertSha256", "verifyPeerCertByName", "pcs", "vcn"):
        assert forbidden_k not in ob_strict["tls"]
    assert not ob_strict["tls"].get("insecure")

    native_ip_auto = VpnNode(
        tag="Native-IP-Auto",
        protocol="trojan",
        server="203.0.113.61",
        server_port=443,
        raw_outbound={
            "type": "trojan",
            "tag": "Native-IP-Auto",
            "server": "203.0.113.61",
            "server_port": 443,
            "password": "secret",
            "tls": {"enabled": True, "server_name": "10.10.10.10"},
        },
    )
    sb_auto = generate_singbox_config(
        decisions=[],
        vpn_nodes=[native_ip_auto],
        output_path=tmp_path / "sb_auto.json",
        ruleset_dir=tmp_path / "rules_auto",
        enable_tun=False,
    )
    ob_auto = next(o for o in sb_auto["outbounds"] if o.get("tag") == "Native-IP-Auto")
    assert ob_auto["tls"].get("insecure") is True


def test_bundle_tcp_vpn_overrides_rs_direct_and_keeps_udp_direct(tmp_path: Path) -> None:
    from netdoctor.core.bundles import AppBundle

    synth_bundle = AppBundle(
        id="synthgame",
        name="Synthetic Game",
        category="game",
        coupling="storefront",
        processes=["SynthLauncher.exe", "SynthGame.exe"],
        auth_domains=["synthgame.example", "synthauth.example"],
        download_cdn_domains=["dl.synthgame.example"],
        builtin=False,
    )
    real_bundles = load_bundles()
    real_bundle = next(b for b in real_bundles if b.category == "game" and b.auth_domains)
    all_bundles = [*real_bundles, synth_bundle]

    mode_map = {
        "synthgame": {"mode": "tcp_vpn_udp_direct"},
        real_bundle.id: {"mode": "tcp_vpn_udp_direct"},
    }
    br = compile_bundle_rules(all_bundles, mode_map)

    # Even with an unpinned direct decision and a pinned direct decision on an unrelated host:
    decs = [
        Decision(
            network_key="net1",
            domain="synthgame.example",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            pinned=False,
        ),
        Decision(
            network_key="net1",
            domain="pinned-override.example",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="direct",
            status="active",
            pinned=True,
        ),
    ]
    node = VpnNode(
        tag="Test-SS",
        protocol="ss",
        server="198.51.100.5",
        server_port=8388,
        raw_outbound={
            "type": "shadowsocks",
            "tag": "Test-SS",
            "server": "198.51.100.5",
            "server_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "dGVzdHBhc3N3b3JkMTIzNA==",
        },
    )
    rules_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    sb = generate_singbox_config(
        decisions=decs,
        vpn_nodes=[node],
        output_path=cfg_path,
        ruleset_dir=rules_dir,
        bundle_rules=br,
        bundles=all_bundles,
        routing_mode="vpn_first",
        cdn_games_direct=True,
        country_cc="ru",
        write_rulesets=True,
        enable_tun=False,
    )

    rs_direct = json.loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    rs_tcp_vpn = json.loads((rules_dir / "rs-bundles-tcp-vpn.json").read_text(encoding="utf-8"))
    direct_doms = {d for r in rs_direct.get("rules", []) for d in r.get("domain_suffix", [])}
    tcp_vpn_doms = {d for r in rs_tcp_vpn.get("rules", []) for d in r.get("domain_suffix", [])}
    tcp_vpn_procs = {p for r in rs_tcp_vpn.get("rules", []) for p in r.get("process_name", [])}

    assert "synthgame.example" in tcp_vpn_doms
    assert "synthauth.example" in tcp_vpn_doms
    assert "SynthGame.exe" in tcp_vpn_procs
    assert real_bundle.auth_domains[0].lower() in tcp_vpn_doms
    assert "synthgame.example" not in direct_doms
    assert "synthauth.example" not in direct_doms
    assert real_bundle.auth_domains[0].lower() not in direct_doms
    assert "pinned-override.example" in direct_doms

    rules = sb["route"]["rules"]
    idx_pinned_dir = next(
        i for i, r in enumerate(rules) if r.get("outbound") == "direct" and "pinned-override.example" in (r.get("domain_suffix") or [])
    )
    idx_tcp_vpn = next(
        i
        for i, r in enumerate(rules)
        if r.get("rule_set") == ["rs-bundles-tcp-vpn"]
        and r.get("network") == "tcp"
        and r.get("outbound") == "vpn-select"
    )
    idx_rs_direct = next(i for i, r in enumerate(rules) if "rs-direct" in (r.get("rule_set") or []))
    idx_apps_direct = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    idx_udp_direct = next(
        i
        for i, r in enumerate(rules)
        if r.get("rule_set") == ["rs-bundles-tcp-vpn"]
        and r.get("network") == "udp"
        and r.get("outbound") == "direct"
    )
    assert idx_pinned_dir < idx_tcp_vpn < idx_rs_direct < idx_apps_direct < idx_udp_direct

    dns_rules = sb["dns"]["rules"]
    assert any("rs-bundles-tcp-vpn" in (r.get("rule_set") or []) for r in dns_rules)

    sb_exe = Path("bin") / "sing-box.exe"
    if sb_exe.is_file():
        chk = subprocess.run([str(sb_exe), "check", "-c", str(cfg_path)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"sing-box check failed: {chk.stdout}\n{chk.stderr}"
        assert "WARN" not in (chk.stdout + chk.stderr)


def test_active_vpn_decision_atomically_escalates_bundle_and_respects_pins_and_dpi_only() -> None:
    from netdoctor.core.bundles import AppBundle

    game_b = AppBundle(
        id="synth_auto_game",
        name="Auto Game",
        category="game",
        processes=["AutoGame.exe"],
        auth_domains=["core-game.example", "auth-game.example"],
        download_cdn_domains=["dl-game.example"],
        builtin=False,
    )
    app_b = AppBundle(
        id="synth_auto_app",
        name="Auto App",
        category="app",
        processes=["AutoApp.exe"],
        auth_domains=["core-app.example", "auth-app.example"],
        download_cdn_domains=[],
        builtin=False,
    )
    pinned_b = AppBundle(
        id="synth_pinned_direct",
        name="Pinned Direct Game",
        category="game",
        processes=["PinnedGame.exe"],
        auth_domains=["pinned-core.example", "pinned-auth.example"],
        download_cdn_domains=[],
        builtin=False,
    )
    bundles = [game_b, app_b, pinned_b]
    br = compile_bundle_rules(
        bundles,
        {"synth_pinned_direct": {"mode": "direct_clean", "pinned": True}},
    )
    decs = [
        # Core domain of game_b -> escalates sibling auth-game.example into tcp_vpn_domains
        Decision(
            network_key="net1",
            domain="api.core-game.example",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=False,
        ),
        # Core domain of app_b -> escalates sibling auth-app.example into vpn_domains
        Decision(
            network_key="net1",
            domain="core-app.example",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=False,
        ),
        # Domain of pinned_b -> must NOT escalate because bundle is pinned direct
        Decision(
            network_key="net1",
            domain="pinned-core.example",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=False,
        ),
    ]

    # Hybrid / vpn_first
    payload_vpn = build_singbox_rulesets_payload(
        decs,
        bundle_rules=br,
        bundles=bundles,
        routing_mode="vpn_first",
        has_usable_vpn=True,
        country_cc="ru",
    )
    tv_doms = {d for r in payload_vpn["rs-bundles-tcp-vpn"] for d in r.get("domain_suffix", [])}
    vpn_doms = {d for r in payload_vpn["rs-vpn"] for d in r.get("domain_suffix", [])}
    dir_doms = {d for r in payload_vpn["rs-direct"] for d in r.get("domain_suffix", [])}
    assert {"core-game.example", "auth-game.example"} <= tv_doms
    assert {"core-app.example", "auth-app.example"} <= vpn_doms
    assert "core-game.example" not in dir_doms
    assert "auth-game.example" not in dir_doms
    assert "core-app.example" not in dir_doms
    assert "auth-app.example" not in dir_doms
    assert "pinned-auth.example" not in tv_doms
    assert "pinned-auth.example" not in vpn_doms

    # CDN-only VPN decision must NOT trigger whole-bundle escalation
    cdn_only_payload = build_singbox_rulesets_payload(
        [
            Decision(
                network_key="net1",
                domain="dl-game.example",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
                pinned=False,
            )
        ],
        bundle_rules={},
        bundles=[game_b],
        routing_mode="vpn_first",
        has_usable_vpn=True,
        country_cc="ru",
    )
    cdn_tv_doms = {d for r in cdn_only_payload["rs-bundles-tcp-vpn"] for d in r.get("domain_suffix", [])}
    assert not cdn_tv_doms

    # dpi_only mode (no VPN) -> safe no-op
    payload_dpi = build_singbox_rulesets_payload(
        decs,
        bundle_rules=br,
        bundles=bundles,
        routing_mode="dpi_only",
        has_usable_vpn=False,
        country_cc="ru",
    )
    dpi_tv_doms = {d for r in payload_dpi["rs-bundles-tcp-vpn"] for d in r.get("domain_suffix", [])}
    assert not dpi_tv_doms


def test_direct_clean_bundle_all_domains_pass_in_dpi_routes(tmp_path: Path) -> None:
    import yaml

    from netdoctor.config_gen import build_dpi_routes_and_palette, update_dpi_routes_atomic
    from netdoctor.models import Strategy

    eng = _make_engine(tmp_path)
    custom_bundles_path = tmp_path / "configs" / "bundles.yaml"
    real_bundles = load_bundles()
    real_direct_clean = next(b for b in real_bundles if b.default_mode == "direct_clean" and b.auth_domains)
    custom_bundles_path.write_text(
        yaml.safe_dump(
            {
                "bundles": [
                    real_direct_clean.model_dump(exclude={"builtin"}),
                    {
                        "id": "synth_clean",
                        "name": "Synth Clean Bundle",
                        "category": "game",
                        "coupling": "tight",
                        "default_mode": "direct_clean",
                        "processes": ["SynthClean.exe"],
                        "auth_domains": ["clean-auth.example", "clean-api.example"],
                        "download_cdn_domains": ["clean-dl.example"],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    eng.bundles_path = custom_bundles_path

    st = eng._get_storage()
    compiled = eng._compile_dynamic_routing_rules(st, "net-test", vpn_first=True)
    pass_set = set(compiled["pass_domains"])
    assert "clean-auth.example" in pass_set
    assert "clean-api.example" in pass_set
    assert "clean-dl.example" in pass_set
    for dom in real_direct_clean.auth_domains:
        assert dom.lower() in pass_set

    strats = {
        "strat-1": Strategy(id="strat-1", name="Test", protocol=Protocol.TLS, family="general", args_template=[]),
    }
    _pal, _pal_idx, routes, _ = build_dpi_routes_and_palette(
        [],
        strats,
        bundle_pass_domains=compiled["pass_domains"],
        is_vpn_first=True,
        country_cc="ru",
    )
    tsv_path, _ver_path, _ = update_dpi_routes_atomic(tmp_path / "configs", routes)
    tsv_lines = {
        line.split("\t", 1)[0]: line.split("\t", 1)[1]
        for line in tsv_path.read_text(encoding="utf-8").splitlines()
        if "\t" in line
    }
    for expected_pass in (
        "clean-auth.example",
        "clean-api.example",
        "clean-dl.example",
        *(d.lower() for d in real_direct_clean.auth_domains),
    ):
        assert tsv_lines.get(expected_pass) == "0", f"{expected_pass} must get VERDICT_PASS (0) in dpi_routes.tsv"
