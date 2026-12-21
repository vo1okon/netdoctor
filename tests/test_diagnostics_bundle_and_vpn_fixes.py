"""Tests for diagnostics bundle/scrubber, GUI telemetry helpers, VPN fixes, and Stage-2 routing rules."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import zipfile
from pathlib import Path
from unittest.mock import patch

import psutil
import pytest

from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_xray_bridge_config,
    needs_xray_bridge,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import get_ai_cluster_domains
from netdoctor.diagnostics_bundle import build_diagnostics_bundle, scrub_secrets
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator, format_clash_chain_and_rule
from netdoctor.storage import Storage


def _create_test_db(db_path: Path) -> None:
    st = Storage(db_path)
    try:
        st.set_setting("tg_ws_secret", "MY_SUPER_SECRET_TG_HEX_99999")
        st.set_setting("custom_sub_url", "https://sub.example.invalid/token/FAKE_SUB_TOKEN_12345")
        st.set_setting("vpn_selection_mode", "priority")
        st.save_decision(
            Decision(
                network_key="net1",
                domain="gstatic.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_test",
                status="active",
                pinned=False,
            )
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "Node-A",
                "subscription_id": "sub1",
                "cb_state": "closed",
                "consecutive_fails": 0,
                "ewma_rtt_ms": 120.0,
                "protocol_ok": True,
                "egress_country": "FI",
                "effective_geo": "FI",
                "geo_ru_tainted": False,
                "last_error": "",
            }
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "Node-B",
                "subscription_id": "sub1",
                "cb_state": "closed",
                "consecutive_fails": 0,
                "ewma_rtt_ms": None,
                "protocol_ok": True,
                "egress_country": "",
                "effective_geo": "",
                "geo_ru_tainted": False,
                "last_error": "transient_timeout",
            }
        )
    finally:
        st.close()


def test_diagnostics_bundle_contents_and_strict_scrubber(tmp_path: Path) -> None:
    win_user = os.environ.get("USERNAME") or Path.home().name or "TestUser"
    fake_uuid = "11111111-2222-3333-4444-555555555555"
    fake_password = "SUPER_SECRET_PASSWORD_XYZ"
    fake_priv = "PRIVATE_KEY_ABCDEF_999"
    fake_pub = "PUBLIC_KEY_UVWXYZ_888"
    fake_sid = "deadbeefcafebabe"
    fake_vless = f"vless://{fake_uuid}@1.2.3.4:443?security=reality&pbk={fake_pub}&sid={fake_sid}#MyNode"
    fake_sub = "https://panel.secret.example/sub/SUB_URL_SECRET_777"

    cfg_dir = tmp_path / "configs"
    rules_dir = cfg_dir / "rules"
    logs_dir = tmp_path / "logs"
    rep_dir = tmp_path / "reports"
    rules_dir.mkdir(parents=True)
    logs_dir.mkdir(parents=True)

    (cfg_dir / "sing-box.json").write_text(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "Node-A",
                        "uuid": fake_uuid,
                        "password": fake_password,
                        "private_key": fake_priv,
                        "tls": {
                            "reality": {
                                "public_key": fake_pub,
                                "short_id": fake_sid,
                            }
                        },
                    },
                    {"type": "selector", "tag": "vpn-select", "outbounds": ["Node-A"], "default": "Node-A"},
                    {"type": "selector", "tag": "vpn-ai", "outbounds": ["Node-A"], "default": "Node-A"},
                ],
                "route": {"rules": [{"protocol": ["tls", "http"], "outbound": "vpn-select"}]},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (cfg_dir / "xray.json").write_text(
        json.dumps({"sub_url": fake_sub, "path": f"C:\\Users\\{win_user}\\AppData\\xray.json"}),
        encoding="utf-8",
    )
    (cfg_dir / "dpi_routes.tsv").write_text("example.com\tdpi\ts1\n", encoding="utf-8")
    (cfg_dir / "winws2_tcp_preset.txt").write_text(f"--hostlist=C:\\Users\\{win_user}\\list.txt\n", encoding="utf-8")
    (rules_dir / "rs-direct.json").write_text('{"version":3,"rules":[]}', encoding="utf-8")
    (rules_dir / "geosite-ru.srs").write_bytes(b"\x00\x01\x02BINARY")

    (logs_dir / "netdoctor.log").write_text(
        f"2026-12-20 12:00:00 WARNING [netdoctor.vpn] failed {fake_vless} path=C:\\Users\\{win_user}\\file.txt\n",
        encoding="utf-8",
    )
    (logs_dir / "sing-box.log").write_text(
        f"ERROR outbound failed for C:\\Users\\{win_user}\\app.exe\n",
        encoding="utf-8",
    )
    (logs_dir / "supervisor_state.json").write_text(
        json.dumps({"processes": {"sing-box": {"running": True, "pid": 1234}, "xray": {"running": True, "pid": 5678}}}),
        encoding="utf-8",
    )

    db_path = tmp_path / "netdoctor.db"
    _create_test_db(db_path)

    zip_path = build_diagnostics_bundle(
        tmp_path,
        user_comment="Gemini не открывается",
        db_path=db_path,
        configs_dir=cfg_dir,
        logs_dir=logs_dir,
        reports_dir=rep_dir,
    )
    assert zip_path.is_file()
    assert zip_path.name.startswith("netdoctor_report_") and zip_path.suffix == ".zip"

    forbidden = [
        fake_uuid,
        fake_password,
        fake_priv,
        fake_pub,
        fake_sid,
        "vless://",
        fake_sub,
        "MY_SUPER_SECRET_TG_HEX_99999",
        "FAKE_SUB_TOKEN_12345",
        f"Users\\{win_user}",
        f"Users/{win_user}",
    ]
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        assert "SUMMARY.md" in names
        assert "db_snapshot.json" in names
        assert "configs/sing-box.json" in names
        assert "configs/xray.json" in names
        assert "configs/dpi_routes.tsv" in names
        assert "configs/winws2_tcp_preset.txt" in names
        assert "configs/rules/rs-direct.json" in names
        assert "configs/rules/geosite-ru.srs" not in names
        assert "logs/netdoctor.log" in names
        assert "logs/sing-box.log" in names
        assert "logs/supervisor_state.json" in names

        for member in names:
            content = zf.read(member).decode("utf-8", errors="replace")
            for secret in forbidden:
                assert secret not in content, f"Secret {secret!r} leaked in {member}"

        summary = zf.read("SUMMARY.md").decode("utf-8")
        assert "Gemini не открывается" in summary
        assert "transient_timeout: 1" in summary
        assert "Total: 2" in summary
        assert "vpn-ai" in summary

        db_snap = json.loads(zf.read("db_snapshot.json").decode("utf-8"))
        assert db_snap["settings"]["tg_ws_secret"] == "***REDACTED***"
        assert db_snap["settings"]["custom_sub_url"] == "***REDACTED***"
        assert len(db_snap["vpn_node_health"]) == 2


def test_scrub_secrets_windows_path_and_uris() -> None:
    raw = (
        r'{"path":"C:\\Users\\Alice\\netdoctor","uri":"happ://crypt/abc","sub_url":"https://x.test/s"}'
    )
    cleaned = scrub_secrets(raw, extra_usernames=("Alice",))
    assert "Alice" not in cleaned
    assert "happ://" not in cleaned
    assert "https://x.test/s" not in cleaned
    assert "<USER>" in cleaned
    assert "***REDACTED***" in cleaned


def test_vpn_first_rule_order_quic_vpn_ai_and_unpinned_isolation(tmp_path: Path) -> None:
    vpn_nodes = [
        VpnNode(
            tag="Fast-NL",
            protocol="vless",
            server="1.1.2.2",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "Fast-NL", "server": "1.1.2.2", "server_port": 443, "uuid": "u1"},
        ),
        VpnNode(
            tag="🇪🇺 🤖 AI",
            protocol="vless",
            server="3.3.4.4",
            server_port=8443,
            raw_outbound={"type": "vless", "tag": "🇪🇺 🤖 AI", "server": "3.3.4.4", "server_port": 8443, "uuid": "u2"},
        ),
    ]
    decisions = [
        Decision(network_key="k", domain="gstatic.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="active", pinned=False),
        Decision(network_key="k", domain="play.googleapis.com", protocol=Protocol.TLS, layer="direct", strategy_id=None, status="active", pinned=False),
        Decision(network_key="k", domain="www.googleapis.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="active", pinned=False),
        Decision(network_key="k", domain="mybank-custom.example", protocol=Protocol.TLS, layer="direct", strategy_id=None, status="active", pinned=True),
    ]

    rs_payload = build_singbox_rulesets_payload(
        decisions,
        has_usable_vpn=True,
        routing_mode="vpn_first",
    )
    direct_suffixes = set((rs_payload["rs-direct"][0]["domain_suffix"]) if rs_payload["rs-direct"] else [])
    assert "gstatic.com" not in direct_suffixes
    assert "play.googleapis.com" not in direct_suffixes
    assert "www.googleapis.com" not in direct_suffixes
    assert "mybank-custom.example" in direct_suffixes

    ai_suffixes = set(rs_payload["rs-ai"][0]["domain_suffix"])
    assert set(get_ai_cluster_domains()).issubset(ai_suffixes)

    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        clean_egress_tags={"🇪🇺 🤖 AI"},
    )

    # vpn-ai selector exists and picks the clean_egress/AI node
    ob_by_tag = {o["tag"]: o for o in cfg["outbounds"]}
    assert ob_by_tag["vpn-ai"]["type"] == "selector"
    assert ob_by_tag["vpn-ai"]["default"] == "🇪🇺 🤖 AI"

    # dns-ai exists with detour vpn-ai, and rs-apps-direct is NOT in dns.rules
    dns_by_tag = {s["tag"]: s for s in cfg["dns"]["servers"]}
    assert dns_by_tag["dns-ai"]["detour"] == "vpn-ai"
    for dr in cfg["dns"]["rules"]:
        rs = dr.get("rule_set") or []
        assert "rs-apps-direct" not in rs
    assert any(dr.get("rule_set") == ["rs-ai"] and dr.get("server") == "dns-ai" for dr in cfg["dns"]["rules"])

    # QUIC reject strictly ABOVE rs-ai and rs-vpn, strictly BELOW geosite-ru/rs-direct and rs-apps-direct
    rules = cfg["route"]["rules"]
    idx_apps_direct = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    idx_ru_direct = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["geosite-ru", "rs-direct"])
    idx_quic = next(i for i, r in enumerate(rules) if r.get("protocol") == "quic" and r.get("action") == "reject")
    idx_udp443 = next(i for i, r in enumerate(rules) if r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" and not r.get("rule_set"))
    idx_ai = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-ai"])
    idx_vpn = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-vpn"])
    idx_catchall = next(i for i, r in enumerate(rules) if isinstance(r.get("protocol"), list) and r.get("outbound") == "vpn-select")

    assert idx_apps_direct < idx_ru_direct < idx_quic < idx_udp443 < idx_ai < idx_vpn < idx_catchall
    assert rules[idx_ai]["outbound"] == "vpn-ai"
    assert rules[idx_catchall]["protocol"] == ["tls", "http"]
    assert "quic" not in rules[idx_catchall]["protocol"]


def test_format_clash_chain_and_rule_telemetry() -> None:
    route_d, rule_d, net_d = format_clash_chain_and_rule(
        {
            "chains": ["🇪🇺 🤖 AI", "vpn-select"],
            "rule": "rule_set",
            "rulePayload": "rs-ai",
            "metadata": {"network": "tcp", "destinationIP": "104.18.32.47", "destinationPort": "443"},
        }
    )
    assert route_d == "🇪🇺 🤖 AI (vpn-select)"
    assert rule_d == "rule_set=rs-ai"
    assert net_d == "TCP 104.18.32.47:443"

    r2, ru2, n2 = format_clash_chain_and_rule(
        {
            "chains": ["direct"],
            "rule": "rule_set=[geosite-ru rs-direct] => route(direct)",
            "rulePayload": "",
            "metadata": {"network": "udp", "destinationIP": "77.88.8.8", "destinationPort": "53"},
        }
    )
    assert r2 == "direct"
    assert ru2 == "rule_set=[geosite-ru rs-direct] => route(direct)"
    assert n2 == "UDP 77.88.8.8:53"


def test_block3_vpn_fixes_xray_bridge_trojan_and_fingerprint() -> None:
    trojan_xhttp = VpnNode(
        tag="Trojan-XHTTP",
        protocol="trojan",
        server="t.example.com",
        server_port=443,
        raw_outbound={
            "type": "trojan",
            "tag": "Trojan-XHTTP",
            "server": "t.example.com",
            "server_port": 443,
            "password": "pw",
            "tls": {"enabled": True, "server_name": "t.example.com", "utls": {"enabled": True, "fingerprint": "firefox"}},
            "transport": {"type": "xhttp", "path": "/xh"},
        },
    )
    assert needs_xray_bridge(trojan_xhttp) is True
    xcfg, ports = generate_xray_bridge_config([trojan_xhttp], base_port=28100)
    assert "Trojan-XHTTP" in ports
    ob = next(o for o in xcfg["outbounds"] if o["protocol"] != "freedom")
    assert ob["protocol"] == "trojan"
    assert ob["streamSettings"]["tlsSettings"]["fingerprint"] == "firefox"


def test_block3_xray_port_allocator_no_port_stealing_and_full_health_check(tmp_path: Path) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    eng._running_xray_bridge_ports = {"Node-Existing": 18250}
    with patch.object(eng, "_collect_processes_state", return_value={"xray": {"running": True, "pid": 4242}}):
        alloc = eng._xray_port_allocator()
        assert getattr(alloc, "_accepts_tag", False) is True
        # Existing owner keeps 18250
        assert alloc("Node-Existing", 18250, set()) == 18250
        # New node requesting 18250 MUST NOT steal Node-Existing's running port
        assert alloc("Node-New", 18250, set()) != 18250

        xray_cfg = tmp_path / "xray.json"
        xray_cfg.write_text(
            json.dumps(
                {
                    "inbounds": [
                        {"protocol": "socks", "port": 18250},
                        {"protocol": "socks", "port": 18251},
                    ]
                }
            ),
            encoding="utf-8",
        )

        class _FakeConn:
            def __init__(self, port: int) -> None:
                self.status = psutil.CONN_LISTEN
                self.laddr = type("A", (), {"port": port})()

        class _FakeProc:
            def __init__(self, _pid: int) -> None:
                pass

            def net_connections(self, kind: str = "tcp"):
                return [_FakeConn(18250)]

        with patch("netdoctor.core.engine.psutil.Process", _FakeProc):
            # Missing port 18251 MUST fail health check
            assert eng._check_xray_bridge_tcp_healthy(xray_cfg) is False


def test_block3_phase2_top_n_uses_phase1_ping_ms(tmp_path: Path) -> None:
    st = Storage(tmp_path / "netdoctor.db")
    try:
        orch = VpnLayerOrchestrator()
        nodes = [
            {"tag": f"N{i}", "protocol": "vless", "server": f"198.51.100.{i + 1}", "server_port": 443, "enabled": True}
            for i in range(4)
        ]
        # N3 is fastest (15ms), N0 is slowest (900ms); top_n=2 should pick N3 & N2
        rtts = {"198.51.100.1": 900.0, "198.51.100.2": 500.0, "198.51.100.3": 80.0, "198.51.100.4": 15.0}
        e2e_seen: list[str] = []

        async def _tcp_probe(node: dict):
            return True, rtts[node["server"]], "ok"

        async def _e2e_probe(node: dict):
            e2e_seen.append(node["tag"])
            return {"ok": True, "ping_ms": 20.0, "probe_result": "ok", "egress_country": "FI"}

        asyncio.run(
            orch.probe_vpn_nodes(
                nodes,
                storage=st,
                tcp_probe_fn=_tcp_probe,
                e2e_probe_fn=_e2e_probe,
                e2e_top_n=2,
            )
        )
        assert set(e2e_seen) == {"N3", "N2"}
    finally:
        st.close()


def test_diagnostics_bundle_v051_scrubs_xray_cyrillic_wg_hy_long_line_and_mac(tmp_path: Path) -> None:
    cyr_user = "Максим"
    cyr_escaped = json.dumps(cyr_user, ensure_ascii=True)[1:-1]
    space_user = "John Doe"
    fake_vless_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    fake_pub = "XRAY_REALITY_PUB_KEY_999"
    fake_sid = "a1b2c3d4e5f60718"
    fake_priv = "XRAY_PRIVATE_KEY_777"
    fake_clash_secret = "CLASH_API_SECRET_55555"
    fake_psk = "WG_PRE_SHARED_KEY_111"
    fake_peer_pub = "WG_PEER_PUB_KEY_222"
    fake_auth_str = "HY1_AUTH_STR_333"
    fake_obfs = "HY1_OBFS_SECRET_444"
    fake_auth_key = "TS_AUTH_KEY_555"
    fake_passphrase = "SSH_PRIV_PASSPHRASE_666"
    fake_sub_url = "https://panel.provider.invalid/sub/SUPER_SECRET_SUB_TOKEN_987654"
    fake_long_secret = "LONG_LINE_SECRET_TOKEN_ZYXWVU_42"
    fake_mac = "aa:bb:cc:dd:ee:ff"
    fake_net_key = f"AS12345:home:{fake_mac}"

    cfg_dir = tmp_path / "configs"
    rules_dir = cfg_dir / "rules"
    logs_dir = tmp_path / "logs"
    rep_dir = tmp_path / "reports"
    rules_dir.mkdir(parents=True)
    logs_dir.mkdir(parents=True)

    # Real generate_xray_bridge_config() output with id, publicKey, shortId.
    node = VpnNode(
        tag="Reality-Test",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "Reality-Test",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": fake_vless_id,
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "example.com",
                "reality": {"enabled": True, "public_key": fake_pub, "short_id": fake_sid},
            },
        },
    )
    xray_cfg, _ = generate_xray_bridge_config([node])
    vless_ob = next(ob for ob in xray_cfg["outbounds"] if ob.get("protocol") == "vless")
    vless_ob.setdefault("streamSettings", {}).setdefault("realitySettings", {})["privateKey"] = fake_priv
    (cfg_dir / "xray.json").write_text(json.dumps(xray_cfg, indent=2), encoding="utf-8")

    # sing-box.json with WG / Hy1 / Tailscale / SSH keys.
    (cfg_dir / "sing-box.json").write_text(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "wireguard",
                        "tag": "wg1",
                        "private_key": fake_priv,
                        "pre_shared_key": fake_psk,
                        "peer_public_key": fake_peer_pub,
                    },
                    {
                        "type": "hysteria",
                        "tag": "hy1",
                        "auth_str": fake_auth_str,
                        "obfs": fake_obfs,
                    },
                    {
                        "type": "ssh",
                        "tag": "ssh1",
                        "private_key_passphrase": fake_passphrase,
                        "auth_key": fake_auth_key,
                    },
                ],
                "route": {"rules": []},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Real supervisor_state.json written with ensure_ascii=True containing Cyrillic username & clash_api_secret.
    sup_state = {
        "processes": {
            "sing-box": {
                "running": True,
                "pid": 4321,
                "cmd": [f"C:\\Users\\{cyr_user}\\netdoctor\\bin\\sing-box.exe", "-c", f"C:\\Users\\{space_user}\\sb.json"],
            }
        },
        "runtime_meta": {"clash_api_secret": fake_clash_secret},
    }
    (logs_dir / "supervisor_state.json").write_text(json.dumps(sup_state, ensure_ascii=True), encoding="utf-8")

    # Log line >220 chars with secret at the tail, plus bare subscription URL and new URI schemes.
    long_pad = "x" * 235
    (logs_dir / "netdoctor.log").write_text(
        "\n".join(
            [
                f"2026-12-21 12:00:00 ERROR [netdoctor.vpn] {long_pad} password={fake_long_secret}",
                f"2026-12-21 12:00:01 WARNING [httpx] ConnectError fetching {fake_sub_url}",
                "2026-12-21 12:00:02 WARNING [netdoctor.vpn] bad wg://secret1@1.2.3.4:51820 hysteria://auth@5.6.7.8:443 socks5://u:p@9.9.9.9:1080 hiddify://import/abc",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "netdoctor.db"
    st = Storage(db_path)
    try:
        st.save_subscription("sub1", fake_sub_url, [])
        st.set_setting(f"base_dns_id:{fake_net_key}", "quad9")
        st.save_decision(
            Decision(
                network_key=fake_net_key,
                domain="example.org",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="s1",
                status="active",
            )
        )
    finally:
        st.close()

    with patch("netdoctor.diagnostics_bundle._collect_local_usernames", return_value=[space_user, cyr_user]):
        zip_path = build_diagnostics_bundle(
            tmp_path,
            db_path=db_path,
            configs_dir=cfg_dir,
            logs_dir=logs_dir,
            reports_dir=rep_dir,
        )

    forbidden = [
        cyr_user,
        cyr_escaped,
        space_user,
        fake_vless_id,
        fake_pub,
        fake_sid,
        fake_priv,
        fake_clash_secret,
        fake_psk,
        fake_peer_pub,
        fake_auth_str,
        fake_obfs,
        fake_auth_key,
        fake_passphrase,
        fake_sub_url,
        fake_long_secret,
        fake_mac,
        "wg://",
        "hysteria://",
        "socks5://",
        "hiddify://",
    ]
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            content = zf.read(member).decode("utf-8", errors="replace")
            for secret in forbidden:
                assert secret not in content, f"Secret {secret!r} leaked in {member}"
        db_snap = json.loads(zf.read("db_snapshot.json").decode("utf-8"))
        masked_keys = [d["network_key"] for d in db_snap["decisions"]]
        assert masked_keys and masked_keys[0].startswith("AS12345:home:") and fake_mac not in masked_keys[0]
        assert len(masked_keys[0].split(":")[-1]) == 8
        assert any(k.startswith("base_dns_id:AS12345:home:") and fake_mac not in k for k in db_snap["settings"])


def test_subscription_url_host_added_to_dns_local(tmp_path: Path) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub-provider.example.org/token/abc123",
            [
                {
                    "tag": "Node-1",
                    "protocol": "vless",
                    "server": "198.51.100.5",
                    "server_port": 443,
                    "enabled": True,
                    "raw_outbound": {
                        "type": "vless",
                        "tag": "Node-1",
                        "server": "198.51.100.5",
                        "server_port": 443,
                        "uuid": "11111111-2222-3333-4444-555555555555",
                    },
                }
            ],
        )
    finally:
        st.close()

    applied = eng.trigger_apply_configs()
    sb_cfg = json.loads(Path(applied["singbox_config"]).read_text(encoding="utf-8"))
    dns_rules = sb_cfg["dns"]["rules"]
    local_suffixes = [
        d
        for r in dns_rules
        if isinstance(r, dict) and r.get("server") == "dns-local"
        for d in (r.get("domain_suffix") or [])
    ]
    assert "sub-provider.example.org" in local_suffixes
