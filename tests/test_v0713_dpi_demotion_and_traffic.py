"""Regression tests for v0.7.13: 64KB demotion guard, FQDN VPN priority, Game Filter default, auto tcp_vpn/dpi, winws2-udp stats."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from netdoctor.api.server import ApiContext
from netdoctor.clash_api import classify_clash_connection
from netdoctor.config_gen import (
    build_dpi_routes_and_palette,
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_udp_config,
)
from netdoctor.core.bundles import load_bundles, resolve_auto_escalated_bundle_rules
from netdoctor.core.demotion import (
    BYTES_THRESHOLD,
    HTTP_PROBE_READ_LIMIT,
    MIN_CDN_MATCH_BYTES,
    AdaptiveDemotionManager,
    _evaluate_probe_with_vpn_ref,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, Protocol, Strategy, VpnNode
from netdoctor.storage import Storage

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = REPO_ROOT / "bin"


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


def test_demotion_rejects_short_404_and_requires_64kb_body(tmp_path: Path) -> None:
    assert HTTP_PROBE_READ_LIMIT == 65536
    assert MIN_CDN_MATCH_BYTES == 65536

    # Helper directly rejects short 404 (< 64 KB) without calling vpn_ref
    called = False

    def _ref():
        nonlocal called
        called = True
        return {"ok": False, "status_code": 404, "latency_ms": 120.0, "bytes_read": 65536}

    accepted, used_ref = _evaluate_probe_with_vpn_ref(
        {"ok": False, "status_code": 404, "latency_ms": 110.0, "bytes_read": 1536, "body_head": "not found"},
        max_latency_ms=2200.0,
        get_vpn_ref=_ref,
        host="rr2---sn-aj5go5-5p.googlevideo.com",
    )
    assert accepted is False
    assert used_ref is False
    assert called is False

    # Full AdaptiveDemotionManager flow: 1.5 KB 404 on direct/DPI must NOT demote to demoted_dpi
    db_path = str(tmp_path / "demotion_64k.db")
    st = Storage(db_path)
    mgr = AdaptiveDemotionManager(db_path=db_path)
    nk = "AS1:home"
    t0 = 1_700_000_000.0
    host = "rr2---sn-aj5go5-5p.googlevideo.com"
    try:
        st.upsert_vpn_usage_batch(
            [{"host": host, "bytes_delta": BYTES_THRESHOLD + 4096, "visits_delta": 4, "updated_at": t0}]
        )
        res = mgr.probe_and_demote_host(
            host,
            storage=st,
            network_key=nk,
            direct_probe_fn=lambda _h: {
                "ok": False,
                "status_code": 404,
                "latency_ms": 120.0,
                "bytes_read": 1536,
                "body_head": "404 Not Found",
            },
            dpi_probe_fn=lambda _h, _s: {
                "ok": False,
                "status_code": 404,
                "latency_ms": 140.0,
                "bytes_read": 1536,
                "body_head": "404 Not Found",
            },
            vpn_probe_fn=lambda _h: {
                "ok": False,
                "status_code": 404,
                "latency_ms": 180.0,
                "bytes_read": 1536,
                "body_head": "404 Not Found",
            },
            now=t0,
        )
        assert res["action"] == "vpn_verified"
        assert res["action"] not in ("demoted_dpi", "demoted_direct")
        row = st.get_vpn_usage(host)
        assert row is not None
        assert row["status"] == "vpn_verified"
        assert row["cooldown_until"] > t0
    finally:
        st.close()


def test_exact_fqdn_in_rs_vpn_overrides_parent_suffix_in_rs_direct_and_passes_singbox_check(
    tmp_path: Path,
) -> None:
    parent = "googlevideo.com"
    shard = "rr2---sn-aj5go5-5p.googlevideo.com"
    decisions = [
        Decision(
            network_key="net1",
            domain=parent,
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fake_1",
            status="offloaded",
            pinned=False,
        ),
        Decision(
            network_key="net1",
            domain=shard,
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=False,
        ),
    ]
    payload = build_singbox_rulesets_payload(
        decisions,
        routing_mode="vpn_first",
        has_usable_vpn=True,
        cdn_games_direct=True,
        country_cc="ru",
    )
    rs_direct_doms = {d for r in payload["rs-direct"] for d in r.get("domain_suffix", [])}
    rs_vpn_exact = {d for r in payload["rs-vpn"] for d in r.get("domain", [])}
    rs_vpn_suffix = {d for r in payload["rs-vpn"] for d in r.get("domain_suffix", [])}
    assert parent in rs_direct_doms
    assert parent not in rs_vpn_suffix
    assert shard in rs_vpn_exact

    rules_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    node = VpnNode(
        tag="NL-Test",
        protocol="shadowsocks",
        server="198.51.100.5",
        server_port=8388,
        raw_outbound={
            "type": "shadowsocks",
            "tag": "NL-Test",
            "server": "198.51.100.5",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "test-password",
        },
    )
    generate_singbox_config(
        decisions,
        [node],
        cfg_path,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        country_cc="ru",
        cdn_games_direct=True,
    )
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    route_rules = cfg["route"]["rules"]
    dns_rules = cfg["dns"]["rules"]

    exact_route_idx = next(
        i for i, r in enumerate(route_rules) if shard in (r.get("domain") or []) and r.get("outbound") == "vpn-select"
    )
    direct_route_idx = next(
        i
        for i, r in enumerate(route_rules)
        if "rs-direct" in (r.get("rule_set") or []) and r.get("outbound") == "direct"
    )
    assert exact_route_idx < direct_route_idx

    exact_dns_idx = next(i for i, r in enumerate(dns_rules) if shard in (r.get("domain") or []))
    direct_dns_idx = next(i for i, r in enumerate(dns_rules) if "rs-direct" in (r.get("rule_set") or []))
    assert exact_dns_idx < direct_dns_idx

    sb_exe = BIN_DIR / "sing-box.exe"
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(cfg_path)], capture_output=True, text=True)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr or proc.stdout}"
        assert "WARN" not in (proc.stderr or "")


def test_game_filter_default_on_winws2_udp_and_respects_explicit_zero(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    fast_snap = eng.get_fast_status_snapshot()
    assert fast_snap["game_filter"] is True

    full_snap = eng.get_status_snapshot()
    assert full_snap["game_filter"] is True

    eng.set_game_filter(False)
    assert eng.get_fast_status_snapshot()["game_filter"] is False
    assert eng.get_status_snapshot()["game_filter"] is False

    strats = {
        "quic_fake": Strategy(
            id="quic_fake",
            name="QUIC fake",
            protocol=Protocol.QUIC,
            family="quic",
            args_template=["--lua-desync=fake:blob=fake_default_quic:repeats=6"],
        )
    }
    lists_dir = tmp_path / "lists_udp"
    udp_on = generate_winws2_udp_config(
        decisions=[],
        strategies=strats,
        lists_dir=lists_dir,
        vpn_server_ips=["198.51.100.20"],
        bin_dir=BIN_DIR,
        enable_game_udp_first_packet=True,
    )
    assert "--wf-udp-out=443,1024-65535" in udp_on
    assert "--filter-udp=19294-19344,50000-50100" in udp_on
    assert "--filter-udp=1024-19293,19345-49999,50101-65535" in udp_on
    assert "--filter-udp=1024-65535" not in udp_on
    assert any(a.startswith("--ipset-exclude=") for a in udp_on)
    excl_text = (lists_dir / "exclude_vpn_ips.txt").read_text(encoding="utf-8")
    assert "198.51.100.20" in excl_text
    assert "192.168.0.0/16" in excl_text
    assert "10.0.0.0/8" in excl_text

    # Without VPN server IPs, LAN CIDRs still produce --ipset-exclude
    lists_no_vpn = tmp_path / "lists_udp_no_vpn"
    udp_no_vpn = generate_winws2_udp_config(
        decisions=[],
        strategies=strats,
        lists_dir=lists_no_vpn,
        vpn_server_ips=[],
        bin_dir=BIN_DIR,
        enable_game_udp_first_packet=True,
    )
    assert any(a.startswith("--ipset-exclude=") for a in udp_no_vpn)
    assert "127.0.0.0/8" in (lists_no_vpn / "exclude_vpn_ips.txt").read_text(encoding="utf-8")

    udp_off = generate_winws2_udp_config(
        decisions=[],
        strategies=strats,
        lists_dir=lists_dir,
        vpn_server_ips=["198.51.100.20"],
        bin_dir=BIN_DIR,
        enable_game_udp_first_packet=False,
    )
    assert "--wf-udp-out=443,19294-19344,50000-50100" in udp_off
    assert "--filter-udp=1024-19293,19345-49999,50101-65535" not in udp_off
    assert "--filter-udp=1024-65535" not in udp_off


def test_game_bundle_auto_mode_dpi_and_tcp_vpn_escalation_and_dpi_only(tmp_path: Path) -> None:
    bundles = load_bundles()
    epic = next(b for b in bundles if b.id == "epic")
    riot = next(b for b in bundles if b.id == "riot")
    assert "epicgames.dev" in epic.auth_domains
    assert "pvp.net" in riot.auth_domains

    # 1) Working active DPI on game auth domain stays in rs-direct + dpi_routes > 0 (not VPN, not VERDICT_PASS)
    dpi_dec = Decision(
        network_key="net1",
        domain="api.epicgames.dev",
        protocol=Protocol.TLS,
        layer="dpi",
        strategy_id="tls_fake_1",
        status="active",
        pinned=False,
    )
    payload_dpi = build_singbox_rulesets_payload(
        [dpi_dec],
        bundles=bundles,
        routing_mode="vpn_first",
        has_usable_vpn=True,
        cdn_games_direct=True,
        country_cc="ru",
    )
    rs_direct_dpi = {d for r in payload_dpi["rs-direct"] for d in r.get("domain_suffix", [])}
    rs_vpn_dpi = {d for r in payload_dpi["rs-vpn"] for d in r.get("domain_suffix", [])}
    assert "api.epicgames.dev" in rs_direct_dpi
    assert "api.epicgames.dev" not in rs_vpn_dpi

    strats = {
        "tls_fake_1": Strategy(
            id="tls_fake_1",
            name="TLS fake",
            protocol=Protocol.TLS,
            family="tls",
            args_template=["--lua-desync=fake:repeats=4"],
        )
    }
    _, palette, routes, _ = build_dpi_routes_and_palette([dpi_dec], strats, bundle_pass_domains=["epicgames.dev"])
    assert palette["tls_fake_1"] >= 1
    assert routes["api.epicgames.dev"] == palette["tls_fake_1"]

    # 2) ip_block / Decision(layer="vpn") on game auth domain escalates bundle TCP (domains + processes) to tcp_vpn
    eng = _make_engine(tmp_path)
    st = eng._get_storage()
    nk = "net1"
    vpn_dec = Decision(
        network_key=nk,
        domain="connect.epicgames.dev",
        protocol=Protocol.TLS,
        layer="vpn",
        strategy_id="vpn-select",
        status="active",
        pinned=False,
    )
    st.save_decision(vpn_dec)

    esc = resolve_auto_escalated_bundle_rules(bundles, [vpn_dec], has_usable_vpn=True)
    assert "epic" in esc["escalated_bundle_ids"]
    assert "epicgames.dev" in esc["tcp_vpn_domains"]
    assert "FortniteClient-Win64-Shipping.exe" in esc["tcp_vpn_processes"]
    assert "EasyAntiCheat_EOS.exe" not in esc["tcp_vpn_processes"]

    compiled = eng._compile_dynamic_routing_rules(st, nk, vpn_first=True)
    assert "epicgames.dev" in compiled["tcp_vpn_domains"]
    assert "epicgames.com" in compiled["tcp_vpn_domains"]
    assert "FortniteClient-Win64-Shipping.exe" in compiled["tcp_vpn_processes"]
    assert "EasyAntiCheat_EOS.exe" not in compiled["tcp_vpn_processes"]
    assert "FortniteClient-Win64-Shipping.exe" not in compiled["vpn_processes"]

    payload_esc = build_singbox_rulesets_payload(
        [vpn_dec],
        bundle_rules=compiled,
        bundles=bundles,
        routing_mode="vpn_first",
        has_usable_vpn=True,
        cdn_games_direct=True,
        country_cc="ru",
    )
    tcp_vpn_procs = {p for r in payload_esc["rs-bundles-tcp-vpn"] for p in r.get("process_name", [])}
    tcp_vpn_doms = {d for r in payload_esc["rs-bundles-tcp-vpn"] for d in r.get("domain_suffix", [])}
    assert "FortniteClient-Win64-Shipping.exe" in tcp_vpn_procs
    assert "epicgames.dev" in tcp_vpn_doms
    assert "EasyAntiCheat_EOS.exe" not in tcp_vpn_procs

    # 3) In dpi_only mode (vpn_first=False), auto-mode stays safely on DPI + Game Filter with no tcp_vpn escalation
    compiled_dpi = eng._compile_dynamic_routing_rules(st, nk, vpn_first=False)
    assert "FortniteClient-Win64-Shipping.exe" not in compiled_dpi["tcp_vpn_processes"]
    assert "epicgames.dev" not in compiled_dpi["tcp_vpn_domains"]


def test_classify_clash_connection_and_sample_traffic_count_winws2_udp_as_dpi() -> None:
    discord_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "162.159.130.234", "destinationPort": "19329"},
    }
    discord_conn_2 = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "66.22.244.10", "destinationPort": "50050"},
    }
    game_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "34.120.55.12", "destinationPort": "9020"},
    }
    lan_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "192.168.1.50", "destinationPort": "9020"},
    }
    dns_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "8.8.8.8", "destinationPort": "53"},
    }
    ntp_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "162.159.200.1", "destinationPort": "123"},
    }
    quic_conn = {
        "chains": ["direct"],
        "rule": "final",
        "metadata": {"network": "udp", "destinationIP": "142.250.74.78", "destinationPort": "443"},
    }

    assert classify_clash_connection(discord_conn, winws2_udp_active=True, game_filter=False) == ("dpi", "winws2-udp")
    assert classify_clash_connection(discord_conn_2, winws2_udp_active=True, game_filter=False) == ("dpi", "winws2-udp")
    assert classify_clash_connection(game_conn, winws2_udp_active=True, game_filter=False)[0] == "direct"
    assert classify_clash_connection(game_conn, winws2_udp_active=True, game_filter=True) == ("dpi", "winws2-udp")
    assert classify_clash_connection(discord_conn, winws2_udp_active=False, game_filter=True)[0] == "direct"
    assert classify_clash_connection(lan_conn, winws2_udp_active=True, game_filter=True)[0] == "direct"
    assert classify_clash_connection(dns_conn, winws2_udp_active=True, game_filter=True)[0] == "direct"
    assert classify_clash_connection(ntp_conn, winws2_udp_active=True, game_filter=True)[0] == "direct"
    assert classify_clash_connection(quic_conn, winws2_udp_active=True, game_filter=True)[0] == "direct"

    # End-to-end sample_traffic check
    fake_clash = SimpleNamespace(
        get_connections_sync=lambda: {
            "connections": [
                {
                    "id": "u1",
                    "chains": ["direct"],
                    "rule": "final",
                    "upload": 2048,
                    "download": 4096,
                    "metadata": {
                        "network": "udp",
                        "destinationIP": "34.120.55.12",
                        "destinationPort": "9020",
                    },
                },
                {
                    "id": "u2",
                    "chains": ["direct"],
                    "rule": "final",
                    "upload": 512,
                    "download": 512,
                    "metadata": {
                        "network": "udp",
                        "destinationIP": "8.8.8.8",
                        "destinationPort": "53",
                    },
                },
            ]
        }
    )
    fake_engine = SimpleNamespace(clash_api=fake_clash, _dpi_routes_cache={}, _last_game_udp_dpi=True)
    ctx = ApiContext(engine=fake_engine, api_token="tok")
    sample = ctx.sample_traffic(
        running=True,
        snap={
            "stack_mode": "hybrid",
            "game_filter": True,
            "processes": {"winws2-udp": {"running": True}},
        },
    )
    assert sample["layers"]["dpi"] == 1
    assert sample["layers"]["direct"] == 1
    assert sample["layer_bytes"]["dpi"] >= 6144
