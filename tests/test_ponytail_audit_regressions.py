"""Regression tests for root-cause fixes from the full-repo audit."""

from __future__ import annotations

import asyncio
import base64
import sqlite3
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from netdoctor.clash_api import ClashApiClient
from netdoctor.classifier import classify_probes
from netdoctor.config_gen import generate_singbox_config, generate_winws2_config
from netdoctor.core.calibration import calibrate_network
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.ruleset_server import RuleSetServer
from netdoctor.dynamics import _default_canary_probe, run_canary_cycle
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VerdictClass,
    VpnNode,
)
from netdoctor.orchestrators import VpnLayerOrchestrator, parse_custom_exclusions
from netdoctor.presets import compile_zapret_preset, merge_winws2_base_preset, parse_bat_to_winws2_text
from netdoctor.probes import _build_quic_initial_packet, _single_tls_handshake
from netdoctor.selector import CandidateEvaluation, DEFAULT_STRATEGIES, select_best_strategy
from netdoctor.storage import Storage
from netdoctor.updater import is_newer_version
from netdoctor.vpn import parse_single_uri, parse_subscription_payload


def test_config_gen_no_blanket_udp_without_cloud_ipsets_and_safe_wg_xhttp_placeholders(tmp_path: Path) -> None:
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    args, _ = generate_winws2_config(
        decisions=[],
        strategies=strategies,
        lists_dir=tmp_path / "empty_lists",
        game_filter=True,
        enable_game_udp_dpi=True,
    )
    assert "--filter-udp=1024-65535" not in args

    disabled_node = VpnNode(
        tag="Disabled-DE",
        protocol="vless",
        server="203.0.113.10",
        server_port=443,
        enabled=False,
        raw_outbound={"type": "vless", "tag": "Disabled-DE", "server": "203.0.113.10", "server_port": 443, "uuid": "u"},
    )
    placeholder_node = VpnNode(
        tag="⏳Истекает: 2026-12-01",
        protocol="vless",
        server="127.0.0.1",
        server_port=443,
        raw_outbound={"type": "vless", "tag": "⏳Истекает: 2026-12-01", "server": "127.0.0.1", "server_port": 443, "uuid": "u"},
    )
    cfg_none = generate_singbox_config(decisions=[], vpn_nodes=[disabled_node, placeholder_node])
    vpn_sel = next(o for o in cfg_none["outbounds"] if o["tag"] == "vpn-select")
    assert vpn_sel["outbounds"] == ["direct"]
    assert not any(o["tag"] == "vpn-auto" for o in cfg_none["outbounds"])

    xhttp_node = VpnNode(
        tag="XHTTP-Unbridged",
        protocol="vless",
        server="203.0.113.20",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "XHTTP-Unbridged",
            "server": "203.0.113.20",
            "server_port": 443,
            "uuid": "u",
            "transport": {"type": "xhttp", "path": "/x"},
        },
    )
    wg_node = VpnNode(
        tag="WG-StrAddr",
        protocol="wireguard",
        server="203.0.113.30",
        server_port=51820,
        raw_outbound={
            "type": "wireguard",
            "tag": "WG-StrAddr",
            "server": "203.0.113.30",
            "server_port": 51820,
            "address": "10.8.1.2/32",
            "private_key": "priv",
            "peer_public_key": "pub",
        },
    )
    cfg_mix = generate_singbox_config(
        decisions=[],
        vpn_nodes=[xhttp_node, wg_node],
        use_wireguard_endpoints=True,
    )
    assert not any(o.get("tag") == "XHTTP-Unbridged" for o in cfg_mix["outbounds"])
    wg_ep = next(ep for ep in cfg_mix["endpoints"] if ep["tag"] == "WG-StrAddr")
    assert wg_ep["address"] == ["10.8.1.2/32"]


def test_presets_unquote_bat_and_merge_keeps_wf_raw_parts_and_udp_pass(tmp_path: Path) -> None:
    bat = (
        '@echo off\n'
        'start "winws" %BIN%winws.exe --wf-tcp=80,443 --filter-tcp=443 '
        '--hostlist="%LISTS%list-general.txt" --dpi-desync=fake,fakedsplit '
        '--dpi-desync-fakedsplit-pattern=0x00 --dpi-desync-cutoff=n4\n'
    )
    converted = parse_bat_to_winws2_text(bat, preset_name="ALT")
    assert '--hostlist=lists/list-general.txt' in converted
    assert '"' not in converted
    assert "pattern=0x00" in converted
    assert "--out-range=-n4" in converted

    auto_args = [
        "--lua-init=@lua/zapret-lib.lua",
        "--wf-raw-part=@windivert.filter/discord_media.txt",
        "--filter-tcp=443",
        "--hostlist=lists/s1.txt",
        "--lua-desync=fake",
    ]
    base_args = [
        "--lua-init=@lua/zapret-lib.lua",
        "--wf-raw-part=@windivert.filter/stun.txt",
        "--wf-raw-part=@windivert.filter/wireguard.txt",
        "--filter-tcp=80,443-65535",
        "--hostlist=lists/exclude_base_preset_domains.txt",
        "--payload=tls_client_hello,http_req",
        "--lua-desync=pass",
        "--new",
        "--filter-udp=443",
        "--hostlist=lists/exclude_base_preset_domains.txt",
        "--payload=quic_initial",
        "--lua-desync=pass",
        "--new",
        "--filter-tcp=443",
        "--lua-desync=multisplit",
    ]
    merged = merge_winws2_base_preset(auto_args, base_args)
    assert "--wf-raw-part=@windivert.filter/discord_media.txt" in merged
    assert "--wf-raw-part=@windivert.filter/stun.txt" in merged
    assert "--wf-raw-part=@windivert.filter/wireguard.txt" in merged
    assert merged.count("--hostlist=lists/exclude_base_preset_domains.txt") == 2


def test_vpn_uri_parsing_legacy_ss_hy2_ports_colon_password_and_bom() -> None:
    ss_b64 = base64.b64encode(b"aes-256-gcm:secret123@198.51.100.5:8388").decode("ascii")
    ss_node = parse_single_uri(f"ss://{ss_b64}#LegacySS")
    assert ss_node is not None
    assert ss_node.server == "198.51.100.5"
    assert ss_node.server_port == 8388
    assert ss_node.raw_outbound["method"] == "aes-256-gcm"
    assert ss_node.raw_outbound["password"] == "secret123"

    hy2_node = parse_single_uri("hy2://user:pass@198.51.100.6:20000-30000?sni=example.org#Hop")
    assert hy2_node is not None
    assert hy2_node.raw_outbound["password"] == "user:pass"
    assert "20000:30000" in (hy2_node.raw_outbound.get("server_ports") or [])

    trojan_node = parse_single_uri("trojan://part1:part2@198.51.100.7:443#Tr")
    assert trojan_node is not None
    assert trojan_node.raw_outbound["password"] == "part1:part2"

    raw_sub = "\ufeff" + "\n".join(
        base64.b64encode(b"trojan://a:b@198.51.100.8:443#N1").decode("ascii")[i : i + 16]
        for i in range(0, 64, 16)
    )
    parsed_nodes = parse_subscription_payload(raw_sub)
    assert len(parsed_nodes) == 1 and parsed_nodes[0].server == "198.51.100.8"


def test_storage_pinned_preservation_isp_recovery_and_v2_migration(tmp_path: Path) -> None:
    db = tmp_path / "mig.db"
    # Seed a full DB then downgrade to v2 with an older bundle_modes table missing `pinned`
    st0 = Storage(db)
    st0.close()
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        DROP TABLE bundle_modes;
        CREATE TABLE bundle_modes (
            network_key TEXT NOT NULL,
            bundle_id TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'direct_clean',
            custom_processes_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (network_key, bundle_id)
        );
        PRAGMA user_version = 2;
        """
    )
    conn.close()

    st = Storage(db)
    try:
        cols = {r["name"] for r in st.conn.execute("PRAGMA table_info(bundle_modes)").fetchall()}
        assert "pinned" in cols

        net1 = NetworkFingerprint(asn=1234, kind=NetworkKind.HOME, isp="MyISP", gateway_mac="aa:bb:cc:dd:ee:ff")
        nk = st.upsert_network(net1)
        net_fallback = NetworkFingerprint(asn=0, kind=NetworkKind.HOME, isp="unknown", gateway_mac="aa:bb:cc:dd:ee:ff")
        assert st.upsert_network(net_fallback) == nk
        row = st.conn.execute("SELECT isp FROM networks WHERE network_key = ?", (nk,)).fetchone()
        assert row["isp"] == "MyISP"

        st.save_decision(Decision(network_key=nk, domain="discord.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True))
        st.save_decision(Decision(network_key=nk, domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", pinned=False))
        dec = next(d for d in st.get_decisions(nk) if d.domain == "discord.com")
        assert dec.pinned is True
    finally:
        st.close()


def test_calibration_no_base_dns_unbound_and_chatgpt_ai_decision(tmp_path: Path) -> None:
    st = Storage(tmp_path / "cal.db")
    try:
        async def _fake_base_probe(_srv: dict[str, Any]) -> dict[str, Any]:
            return {"ok": False, "rtt_ms": None}

        async def _fake_beacon(dom: str, _timeout: float) -> ProbesSummary:
            if dom == "chatgpt.com":
                return ProbesSummary(
                    dns=DnsProbeResult(system="ok", doh="ok", system_ips=["1.2.3.4"], doh_ips=["1.2.3.4"]),
                    tcp=TcpProbeResult(result="ok", target_ip="1.2.3.4"),
                    tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", http_status=403, geo_blocked=True),
                )
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", system_ips=["1.1.1.1"], doh_ips=["1.1.1.1"]),
                tcp=TcpProbeResult(result="ok", target_ip="1.1.1.1"),
                tls=TlsProbeResult(real_sni="ok", neutral_sni="ok"),
            )

        res = asyncio.run(
            calibrate_network(
                st,
                bin_dir=tmp_path / "bin",
                probe_fn=_fake_beacon,
                base_dns_probe_fn=_fake_base_probe,
            )
        )
        assert res["ok"] is True
    finally:
        st.close()


def test_orchestrator_cooldown_failed_switch_exclusions_and_dynamics_pinned(tmp_path: Path) -> None:
    parsed = parse_custom_exclusions("# comment line\nLeague of Legends.exe, example.org\n")
    assert "League of Legends.exe" in parsed["processes"]
    assert "comment" not in parsed["processes"]
    assert "example.org" in parsed["domains"]

    st = Storage(tmp_path / "dyn.db")
    try:
        net = NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="TestISP", gateway_mac="11:22:33:44:55:66")
        nk = st.upsert_network(net)
        st.save_decision(Decision(network_key=nk, domain="pinned.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True))
        summary = asyncio.run(run_canary_cycle(st, network=net, probe_fn=AsyncMock(return_value=False)))
        assert "pinned.example" not in summary["promoted"]
        dec = next(d for d in st.get_decisions(nk) if d.domain == "pinned.example")
        assert dec.layer == "vpn" and dec.pinned is True
    finally:
        st.close()

    # Clash API edge cases
    client = ClashApiClient()
    assert client.unwrap_proxies({"proxies": {"type": "Selector", "now": "A"}}) == {
        "proxies": {"type": "Selector", "now": "A"}
    }
    assert ClashApiClient._parse_delay_response(httpx.Response(200, json={"delay": 0}))["ok"] is False

    # Failed select_outbound must NOT close live sockets or mutate _active_node_tag
    orch = VpnLayerOrchestrator()
    orch._active_node_tag = "Node-A"
    fake_clash = AsyncMock()
    fake_clash.select_outbound = AsyncMock(return_value=False)
    fake_clash.close_connections_by_node = AsyncMock(return_value=3)
    fake_clash.get_proxies = AsyncMock(
        return_value={
            "vpn-select": {"type": "Selector", "now": "Node-A", "all": ["Node-A", "Node-B"]},
            "Node-A": {"type": "VLESS", "history": [{"delay": 0}]},
            "Node-B": {"type": "VLESS", "history": [{"delay": 50}]},
        }
    )
    fake_clash.get_connections = AsyncMock(return_value={"connections": []})
    fake_clash.measure_node_delay = AsyncMock(
        side_effect=lambda tag, **_kw: {"ok": tag == "Node-B", "delay_ms": 50.0 if tag == "Node-B" else None}
    )
    st2 = Storage(tmp_path / "vpn_fail.db")
    try:
        st2.save_subscription(
            "s1",
            "vless://u@1.1.1.1:443#Node-A",
            [
                VpnNode(tag="Node-A", protocol="vless", server="1.1.1.1", server_port=443, priority=10, raw_outbound={"type": "vless", "tag": "Node-A"}).model_dump(),
                VpnNode(tag="Node-B", protocol="vless", server="2.2.2.2", server_port=443, priority=1, raw_outbound={"type": "vless", "tag": "Node-B"}).model_dump(),
            ],
        )
        st2.set_vpn_selection_policy(mode="priority", priority_node="Node-B")
        res = asyncio.run(
            orch.reconcile_active_node(
                st2,
                nodes=st2.get_all_subscription_nodes(),
                clash_client=fake_clash,
                force=True,
            )
        )
        assert res["ok"] is False and res["action"] == "switch_failed"
        assert fake_clash.close_connections_by_node.await_count == 0
        assert orch._active_node_tag == "Node-A"
    finally:
        st2.close()


def test_probes_quic_rfc9001_tls_alert_classifier_selector_and_misc() -> None:
    pkt = _build_quic_initial_packet("youtube.com")
    assert len(pkt) >= 1200
    assert b"QUIC_INITIAL_SNI" not in pkt

    # A4 invariant: when tcp == "ok", NEVER classify as IP_BLOCK even when both SNIs fail -> SNI_DPI on DPI layer
    probes = ProbesSummary(
        dns=DnsProbeResult(system="ok", doh="ok", system_ips=["1.2.3.4"], doh_ips=["1.2.3.4"]),
        tcp=TcpProbeResult(result="ok", rtt_ms=15.0, target_ip="1.2.3.4"),
        tls=TlsProbeResult(real_sni="reset", neutral_sni="reset"),
        quic=QuicProbeResult(result="timeout"),
    )
    rep = classify_probes("blocked.example", probes, NetworkFingerprint(asn=1, kind=NetworkKind.HOME))
    assert VerdictClass.IP_BLOCK not in rep.verdicts
    assert VerdictClass.SNI_DPI in rep.verdicts
    assert any(a.layer == "dpi" for a in rep.recommended)

    # Selector ranks higher success_rate ahead of throughput within same tier
    s_flaky = Strategy(id="s_flaky", family="f1", protocol=Protocol.TLS, tier=2, args_template=["--a"])
    s_solid = Strategy(id="s_solid", family="f2", protocol=Protocol.TLS, tier=2, args_template=["--b"])

    async def _eval(_d: str, _ip: str, s: Strategy) -> CandidateEvaluation:
        if s.id == "s_flaky":
            return CandidateEvaluation(strategy=s, success_rate=0.67, throughput_kbps=1500.0, ttfb_ms=40.0)
        return CandidateEvaluation(strategy=s, success_rate=1.0, throughput_kbps=900.0, ttfb_ms=60.0)

    dec = asyncio.run(
        select_best_strategy(
            network_key="AS1:home:default",
            domain="example.com",
            ip="1.2.3.4",
            verdicts=[VerdictClass.SNI_DPI],
            candidates=[s_flaky, s_solid],
            evaluator=_eval,
            early_stop=False,
        )
    )
    assert dec.strategy_id == "s_solid"

    # SemVer 4-part, +build, numeric pre-release
    assert is_newer_version("1.2.3.4", "1.2.3") is True
    assert is_newer_version("1.2.3+build1", "1.2.2") is True
    assert is_newer_version("1.2.3-rc10", "1.2.3-rc2") is True

    # RuleSetServer binds cleanly without SO_REUSEADDR hijacking
    srv = RuleSetServer(preferred_port=0)
    try:
        url = srv.start()
        assert url.startswith("http://127.0.0.1:")
    finally:
        srv.stop()
