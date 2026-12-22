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
    TELEGRAM_CIDRS,
    TG_WS_CLOUDFLARE_CIDRS,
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


def test_no_direct_proc_in_dns_games_ruleset_ipv4_strategy_and_ai_domains(tmp_path: Path) -> None:
    vpn_nodes = [
        VpnNode(
            tag="DE-1",
            protocol="vless",
            server="198.51.100.10",
            server_port=443,
            enabled=True,
            raw_outbound={"type": "vless", "tag": "DE-1", "server": "198.51.100.10", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
        )
    ]
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        telegram_mode="mtproto",
        enable_ipv6_tun=False,
        bundle_rules={
            "direct_processes": ["anygame.exe"],
            "direct_path_regexes": [r"(?i)^e:\\games\\anygame.*"],
        },
    )

    # No direct-app process_name / process_path_regex placebo rules in dns.rules
    dns_rules = cfg["dns"]["rules"]
    for dr in dns_rules:
        assert "rs-apps-direct" not in (dr.get("rule_set") or [])
        assert "anygame.exe" not in (dr.get("process_name") or [])
        assert r"(?i)^e:\\games\\anygame.*" not in (dr.get("process_path_regex") or [])

    # geosite-category-games registered and routed to dns-local strictly after rs-ai and rs-vpn
    rs_tags = {rs["tag"] for rs in cfg["route"]["rule_set"]}
    assert "geosite-category-games" in rs_tags
    idx_ai_dns = next(i for i, dr in enumerate(dns_rules) if dr.get("rule_set") == ["rs-ai"])
    idx_vpn_dns = next(i for i, dr in enumerate(dns_rules) if "rs-vpn" in (dr.get("rule_set") or []))
    idx_games_dns = next(
        i for i, dr in enumerate(dns_rules) if dr.get("rule_set") == ["geosite-category-games"] and dr.get("server") == "dns-local"
    )
    assert idx_ai_dns < idx_vpn_dns < idx_games_dns

    # IPv4-only strategy when tun-in captures IPv4 only (prevents Teredo IPv6 leaks)
    assert cfg["dns"]["strategy"] == "ipv4_only"

    # Gemini session companion domains are isolated in ai_google / rs-ai
    ai_doms = set(get_ai_cluster_domains())
    for dom in ("play.google.com", "www.googleapis.com", "lh3.googleusercontent.com", "www.gstatic.com"):
        assert dom in ai_doms

    rules = cfg["route"]["rules"]
    all_rule_procs = {p.lower() for r in rules for p in (r.get("process_name") or ())}
    assert "python.exe" not in all_rule_procs
    assert "pythonw.exe" not in all_rule_procs

    tg_dc_rule = next(
        r
        for r in rules
        if not r.get("process_name")
        and not r.get("process_path_regex")
        and r.get("outbound") == "vpn-select"
        and set(TELEGRAM_CIDRS) <= set(r.get("ip_cidr") or [])
    )
    assert tg_dc_rule["inbound"] == ["tun-in"]
    for cf_cidr in TG_WS_CLOUDFLARE_CIDRS:
        assert cf_cidr not in tg_dc_rule["ip_cidr"]


def test_tg_ws_proxy_runs_in_both_dpi_only_and_vpn_first(tmp_path: Path) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    tg_script = eng.bin_dir / "tg-ws-proxy" / "proxy" / "tg_ws_proxy.py"
    tg_script.parent.mkdir(parents=True, exist_ok=True)
    tg_script.write_text("pass\n", encoding="utf-8")

    # Without VPN (dpi_only / no_vpn) -> tg-ws-proxy runs
    assert eng._should_run_tg_ws_proxy() is True
    specs_no_vpn = eng._build_stack_specs([], tmp_path / "sb.json")
    assert any(name == "tg-ws-proxy" for name, _, _ in specs_no_vpn)

    # With active VPN (vpn_first) -> tg-ws-proxy STILL runs so 127.0.0.1:<port> stays alive
    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example.invalid/s",
            [{"tag": "DE-1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "enabled": True, "raw_outbound": {"type": "vless", "tag": "DE-1", "server": "198.51.100.1", "server_port": 443, "uuid": "1"}}],
        )
    finally:
        st.close()
    assert eng._should_run_tg_ws_proxy() is True
    specs_vpn = eng._build_stack_specs([], tmp_path / "sb.json")
    assert any(name == "tg-ws-proxy" for name, _, _ in specs_vpn)

    # Transparent mode -> tg-ws-proxy is NOT started
    st = Storage(eng.db_path)
    try:
        st.set_setting("telegram_mode", "transparent")
    finally:
        st.close()
    assert eng._should_run_tg_ws_proxy() is False
    specs_tr = eng._build_stack_specs([], tmp_path / "sb.json")
    assert not any(name == "tg-ws-proxy" for name, _, _ in specs_tr)


def test_unconditional_evacuation_of_already_ru_tainted_select_and_ai(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
            "https://sub.example.invalid/s",
            [
                {"tag": "FI-Tainted", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "enabled": True, "raw_outbound": {"type": "vless", "tag": "FI-Tainted", "server": "198.51.100.1", "server_port": 443, "uuid": "1"}},
                {"tag": "DE-Clean", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "enabled": True, "raw_outbound": {"type": "vless", "tag": "DE-Clean", "server": "198.51.100.2", "server_port": 443, "uuid": "2"}},
            ],
        )
        # Flag ALREADY True in DB before probe (geo_changed will be False)
        st.upsert_vpn_node_health(
            {
                "node_tag": "FI-Tainted",
                "cb_state": "closed",
                "ewma_rtt_ms": 50.0,
                "protocol_ok": 1,
                "egress_country": "RU",
                "effective_geo": "RU",
                "geo_ru_tainted": 1,
            }
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "DE-Clean",
                "cb_state": "closed",
                "ewma_rtt_ms": 120.0,
                "protocol_ok": 1,
                "egress_country": "DE",
                "effective_geo": "DE",
                "geo_ru_tainted": 0,
            }
        )
    finally:
        st.close()

    selected: list[tuple[str, str]] = []
    closed_nodes: list[str] = []
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(eng, "_sync_singbox_vpn_selector", lambda **kw: None)
    monkeypatch.setattr(
        eng.clash_api,
        "get_proxies_sync",
        lambda: {
            "vpn-select": {"type": "Selector", "now": "vpn-auto", "all": ["vpn-auto", "FI-Tainted", "DE-Clean"]},
            "vpn-auto": {"type": "URLTest", "now": "FI-Tainted", "all": ["FI-Tainted", "DE-Clean"]},
            "vpn-ai": {"type": "Selector", "now": "FI-Tainted", "all": ["FI-Tainted", "DE-Clean"]},
            "FI-Tainted": {"type": "VLESS"},
            "DE-Clean": {"type": "VLESS"},
        },
    )
    monkeypatch.setattr(eng.clash_api, "select_outbound_sync", lambda sel, tgt: (selected.append((sel, tgt)) or True))
    monkeypatch.setattr(eng.clash_api, "close_connections_by_node_sync", lambda tag: (closed_nodes.append(tag) or 1))
    monkeypatch.setattr(eng.clash_api, "close_connections_for_ai_sync", lambda *a, **kw: 1)

    async def _fake_check_health(nodes, **_kw):
        return {
            "nodes": [
                {"tag": "FI-Tainted", "alive": True, "geo_ru_tainted": True, "egress_country": "RU", "effective_geo": "RU"},
                {"tag": "DE-Clean", "alive": True, "geo_ru_tainted": False, "egress_country": "DE", "effective_geo": "DE"},
            ],
            "alive_count": 2,
            "best_node": "DE-Clean",
            "best_ping_ms": 120.0,
            "tg_proxy_alive": True,
        }

    monkeypatch.setattr(eng.orchestrator.vpn, "check_health", _fake_check_health)
    eng.probe_all_vpn_nodes()
    assert ("vpn-select", "DE-Clean") in selected
    assert ("vpn-ai", "DE-Clean") in selected
    assert "FI-Tainted" in closed_nodes


def test_vpn_auto_and_ut_exclude_ru_tainted_and_quarantined_with_safe_fallback(tmp_path: Path) -> None:
    import subprocess

    def _mk(tag: str, server: str, region: str = "eu", prio: int = 100) -> VpnNode:
        return VpnNode(
            tag=tag,
            protocol="vless",
            server=server,
            server_port=443,
            subscription_id="sub1",
            region=region,
            priority=prio,
            enabled=True,
            raw_outbound={
                "type": "vless",
                "tag": tag,
                "server": server,
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
            },
        )

    nodes = [
        _mk("DE-Clean", "198.51.100.1", region="eu", prio=100),
        _mk("FI-Tainted", "198.51.100.2", region="eu", prio=10),
        _mk("NL-Open", "198.51.100.3", region="eu", prio=20),
        _mk("RU-Moscow", "198.51.100.4", region="ru", prio=5),
    ]

    # Mixed nodes: vpn-auto and ut-* exclude geo_ru_tainted, quarantined, and RU;
    # vpn-select keeps FI-Tainted for manual choice but never defaults to it in priority mode.
    cfg_mixed = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        ruleset_dir=None,
        geo_ru_tainted_tags={"FI-Tainted"},
        quarantined_tags={"NL-Open"},
        vpn_selection_mode="priority",
        preferred_vpn_node="FI-Tainted",
    )
    obs_mixed = {o["tag"]: o for o in cfg_mixed["outbounds"]}
    assert obs_mixed["vpn-auto"]["outbounds"] == ["DE-Clean"]
    assert obs_mixed["ut-sub1-eu"]["outbounds"] == ["DE-Clean"]
    assert "FI-Tainted" in obs_mixed["vpn-select"]["outbounds"]
    assert obs_mixed["vpn-select"]["default"] not in ("FI-Tainted", "NL-Open", "RU-Moscow")
    assert obs_mixed["vpn-select"]["default"] == "vpn-auto"

    # Fallback tier 1: only RU-tainted active node + quarantined non-RU node -> fall back to non-RU ignoring cb_state.
    cfg_fb1 = generate_singbox_config(
        decisions=[],
        vpn_nodes=[nodes[1], nodes[2], nodes[3]],
        ruleset_dir=None,
        geo_ru_tainted_tags={"FI-Tainted"},
        quarantined_tags={"NL-Open"},
    )
    obs_fb1 = {o["tag"]: o for o in cfg_fb1["outbounds"]}
    assert obs_fb1["vpn-auto"]["outbounds"] == ["NL-Open"]
    assert obs_fb1["ut-sub1-eu"]["outbounds"] == ["NL-Open"]

    # Fallback tier 2: all non-RU nodes are geo_ru_tainted -> never emit empty outbounds: [].
    cfg_fb2 = generate_singbox_config(
        decisions=[],
        vpn_nodes=[nodes[0], nodes[1]],
        ruleset_dir=None,
        geo_ru_tainted_tags={"DE-Clean", "FI-Tainted"},
    )
    obs_fb2 = {o["tag"]: o for o in cfg_fb2["outbounds"]}
    assert obs_fb2["vpn-auto"]["outbounds"]
    assert obs_fb2["ut-sub1-eu"]["outbounds"]
    for grp in cfg_fb2["outbounds"]:
        if grp.get("type") == "urltest":
            assert len(grp.get("outbounds") or []) >= 1

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        for name, cfg in (("mixed.json", cfg_mixed), ("fb1.json", cfg_fb1), ("fb2.json", cfg_fb2)):
            p = tmp_path / name
            p.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            proc = subprocess.run([str(sb_exe), "check", "-c", str(p)], capture_output=True, text=True, timeout=15)
            assert proc.returncode == 0, f"{name}: {proc.stderr}"


def test_vpn_first_config_has_zero_smartdns_tails(tmp_path: Path) -> None:
    vpn_nodes = [
        VpnNode(
            tag="DE-1",
            protocol="vless",
            server="198.51.100.10",
            server_port=443,
            enabled=True,
            raw_outbound={
                "type": "vless",
                "tag": "DE-1",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
            },
        )
    ]
    fake_catalog = {
        "xbox": {
            "id": "xbox",
            "name": "Xbox DNS",
            "ip": "176.99.11.77",
            "doh_url": "https://xbox-dns.ru/dns-query",
            "category": "ai_bypass",
            "badges": ["DoH"],
            "alive": True,
            "proxy_valid": True,
        }
    }
    cfg = generate_singbox_config(
        decisions=[
            Decision(
                network_key="AS1:home:d",
                domain="gemini.google.com",
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="smartdns:xbox",
                status="active",
            )
        ],
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb_vpn_first.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        smartdns_domains=["gemini.google.com"],
        smartdns_available=True,
        primary_is_smartdns=True,
        dns_catalog=fake_catalog,
    )
    server_tags = [str(s.get("tag") or "") for s in cfg["dns"]["servers"]]
    assert not any(t.startswith("dns-smartdns") for t in server_tags)
    for dr in cfg["dns"]["rules"]:
        serialized = json.dumps(dr, ensure_ascii=False).lower()
        assert "smartdns" not in serialized
    rs_tags = [str(rs.get("tag") or "") for rs in cfg["route"]["rule_set"]]
    assert not any(t.startswith("rs-smartdns") for t in rs_tags)


def test_split_real_ru_egress_vs_google_only_geoip_ru(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from netdoctor.gui import classify_vpn_node_display
    from netdoctor.orchestrators import select_best_ai_node
    from netdoctor.vpn import is_ai_ru_tainted, is_egress_ru_tainted

    de_google_ru = {
        "node_tag": "DE-GoogleRU",
        "cb_state": "closed",
        "ewma_rtt_ms": 130.0,
        "protocol_ok": 1,
        "egress_country": "DE",
        "effective_geo": "DE",
        "geo_ru_tainted": 0,
        "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
    }
    legacy_auto2 = {
        "node_tag": "Auto-2",
        "cb_state": "closed",
        "ewma_rtt_ms": 150.0,
        "protocol_ok": 1,
        "egress_country": "RU",
        "effective_geo": "RU",
        "geo_ru_tainted": 1,
        "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
    }
    fi_real_ru = {
        "node_tag": "FI-RealRU",
        "cb_state": "closed",
        "ewma_rtt_ms": 95.0,
        "protocol_ok": 1,
        "egress_country": "RU",
        "effective_geo": "RU",
        "geo_ru_tainted": 1,
        "target_caps": {"clean_egress": False, "clean_egress_reason": "egress_geo=RU"},
    }
    nl_ai_ok = {
        "node_tag": "NL-Clean",
        "cb_state": "closed",
        "ewma_rtt_ms": 210.0,
        "protocol_ok": 1,
        "egress_country": "NL",
        "effective_geo": "NL",
        "geo_ru_tainted": 0,
        "target_caps": {"clean_egress": True, "clean_egress_reason": "gemini_ok(AU)"},
    }

    assert is_egress_ru_tainted(de_google_ru) is False
    assert is_ai_ru_tainted(de_google_ru) is True
    assert is_egress_ru_tainted(legacy_auto2) is False
    assert is_ai_ru_tainted(legacy_auto2) is True
    assert is_egress_ru_tainted(fi_real_ru) is True
    assert is_ai_ru_tainted(fi_real_ru) is True
    assert is_egress_ru_tainted(nl_ai_ok) is False
    assert is_ai_ru_tainted(nl_ai_ok) is False

    # GUI shows live foreign Google-GeoIP=RU node as green with neat AI label, not RU-exit.
    lbl, row_tag, _tier = classify_vpn_node_display(
        {
            "tag": "DE-GoogleRU",
            "protocol": "vless",
            "server": "198.51.100.1",
            "server_port": 443,
            "region": "eu",
            "alive": True,
            "ping_ms": 130.0,
            "egress_country": "DE",
            "effective_geo": "DE",
            "geo_ru_tainted": 0,
            "clean_egress": False,
            "clean_egress_reason": "gemini_google_geo=RU",
        }
    )
    assert row_tag == "ok"
    assert "AI блок" in lbl
    assert "Google GeoIP=RU" in lbl
    assert "RU-выход" not in lbl

    raw_nodes = [
        {"tag": "DE-GoogleRU", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "DE-GoogleRU", "server": "198.51.100.1", "server_port": 443, "uuid": "1"}},
        {"tag": "Auto-2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "Auto-2", "server": "198.51.100.2", "server_port": 443, "uuid": "2"}},
        {"tag": "FI-RealRU", "protocol": "vless", "server": "198.51.100.3", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "FI-RealRU", "server": "198.51.100.3", "server_port": 443, "uuid": "3"}},
        {"tag": "NL-Clean", "protocol": "vless", "server": "198.51.100.4", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "NL-Clean", "server": "198.51.100.4", "server_port": 443, "uuid": "4"}},
    ]
    hmap = {r["node_tag"]: r for r in (de_google_ru, legacy_auto2, fi_real_ru, nl_ai_ok)}

    # apply_configs includes DE-GoogleRU & Auto-2 in vpn-auto, excludes FI-RealRU, and keeps vpn-ai on NL-Clean.
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        st.save_subscription("sub1", "https://sub.example.invalid/s", raw_nodes)
        for rec in hmap.values():
            st.upsert_vpn_node_health(rec)
    finally:
        st.close()

    eng.trigger_apply_configs()
    cfg = json.loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    obs = {o["tag"]: o for o in cfg["outbounds"]}
    assert "DE-GoogleRU" in obs["vpn-auto"]["outbounds"]
    assert "Auto-2" in obs["vpn-auto"]["outbounds"]
    assert "NL-Clean" in obs["vpn-auto"]["outbounds"]
    assert "FI-RealRU" not in obs["vpn-auto"]["outbounds"]
    assert obs["vpn-ai"]["default"] == "NL-Clean"

    picked_ai, _ = select_best_ai_node(raw_nodes, hmap)
    assert picked_ai == "NL-Clean"

    # Evacuation: DE-GoogleRU does NOT evacuate vpn-select, DOES evacuate vpn-ai when unpinned.
    selected: list[tuple[str, str]] = []
    px_google_ru = {
        "vpn-select": {"type": "Selector", "now": "DE-GoogleRU", "all": ["vpn-auto", "DE-GoogleRU", "Auto-2", "FI-RealRU", "NL-Clean"]},
        "vpn-ai": {"type": "Selector", "now": "DE-GoogleRU", "all": ["vpn-auto", "DE-GoogleRU", "Auto-2", "FI-RealRU", "NL-Clean"]},
        "DE-GoogleRU": {"type": "VLESS"},
        "Auto-2": {"type": "VLESS"},
        "FI-RealRU": {"type": "VLESS"},
        "NL-Clean": {"type": "VLESS"},
    }
    monkeypatch.setattr(eng.clash_api, "get_proxies_sync", lambda: px_google_ru)
    monkeypatch.setattr(eng.clash_api, "select_outbound_sync", lambda sel, tgt: (selected.append((sel, tgt)) or True))
    monkeypatch.setattr(eng.clash_api, "close_connections_by_node_sync", lambda _t: 1)
    monkeypatch.setattr(eng.clash_api, "close_connections_for_ai_sync", lambda *a, **kw: 1)

    sw = eng._evacuate_ru_tainted_selectors(raw_nodes, hmap, {"mode": "auto", "priority_node": "", "ai_node": ""}, px_google_ru)
    assert "vpn-select" not in sw
    assert sw.get("vpn-ai") == "NL-Clean"

    # Evacuation: FI-RealRU evacuates BOTH vpn-select and vpn-ai when unpinned.
    selected.clear()
    px_real_ru = {
        "vpn-select": {"type": "Selector", "now": "FI-RealRU", "all": ["vpn-auto", "DE-GoogleRU", "Auto-2", "FI-RealRU", "NL-Clean"]},
        "vpn-ai": {"type": "Selector", "now": "FI-RealRU", "all": ["vpn-auto", "DE-GoogleRU", "Auto-2", "FI-RealRU", "NL-Clean"]},
        "DE-GoogleRU": {"type": "VLESS"},
        "Auto-2": {"type": "VLESS"},
        "FI-RealRU": {"type": "VLESS"},
        "NL-Clean": {"type": "VLESS"},
    }
    sw2 = eng._evacuate_ru_tainted_selectors(raw_nodes, hmap, {"mode": "auto", "priority_node": "", "ai_node": ""}, px_real_ru)
    assert sw2.get("vpn-select") == "NL-Clean"
    assert sw2.get("vpn-ai") == "NL-Clean"


def test_manual_preferred_ai_node_never_evacuated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    raw_nodes = [
        {"tag": "AI-Pinned", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "AI-Pinned", "server": "198.51.100.1", "server_port": 443, "uuid": "1"}},
        {"tag": "NL-Other", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "region": "eu", "enabled": True, "raw_outbound": {"type": "vless", "tag": "NL-Other", "server": "198.51.100.2", "server_port": 443, "uuid": "2"}},
    ]
    hmap = {
        "AI-Pinned": {
            "node_tag": "AI-Pinned",
            "cb_state": "closed",
            "egress_country": "FI",
            "effective_geo": "FI",
            "geo_ru_tainted": 0,
            "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
        },
        "NL-Other": {
            "node_tag": "NL-Other",
            "cb_state": "closed",
            "egress_country": "NL",
            "effective_geo": "NL",
            "geo_ru_tainted": 0,
            "target_caps": {"clean_egress": True, "clean_egress_reason": "gemini_ok(AU)"},
        },
    }
    st = Storage(eng.db_path)
    try:
        st.save_subscription("sub1", "https://sub.example.invalid/s", raw_nodes)
        for rec in hmap.values():
            st.upsert_vpn_node_health(rec)
        st.set_setting("preferred_ai_node", "AI-Pinned")
    finally:
        st.close()

    selected: list[tuple[str, str]] = []
    px = {
        "vpn-select": {"type": "Selector", "now": "NL-Other", "all": ["AI-Pinned", "NL-Other"]},
        "vpn-ai": {"type": "Selector", "now": "AI-Pinned", "all": ["AI-Pinned", "NL-Other"]},
        "AI-Pinned": {"type": "VLESS"},
        "NL-Other": {"type": "VLESS"},
    }
    monkeypatch.setattr(eng.clash_api, "select_outbound_sync", lambda sel, tgt: (selected.append((sel, tgt)) or True))
    monkeypatch.setattr(eng.clash_api, "close_connections_by_node_sync", lambda _t: 1)
    monkeypatch.setattr(eng.clash_api, "close_connections_for_ai_sync", lambda *a, **kw: 1)

    sw = eng._evacuate_ru_tainted_selectors(raw_nodes, hmap, {"mode": "auto", "priority_node": "", "ai_node": "AI-Pinned"}, px)
    assert "vpn-ai" not in sw
    assert selected == []

    # Even if a probe would timeout or report gemini_google_geo=RU, reconcile_active_node("vpn-ai") leaves manual AI pinned.
    class _FakeClash:
        async def get_proxies(self):
            return px

        async def select_outbound(self, sel: str, tgt: str) -> bool:
            selected.append((sel, tgt))
            return True

        async def measure_node_delay(self, *a, **kw):
            return {"ok": False, "error": "ConnectTimeout"}

        async def close_connections_by_node(self, _t: str) -> int:
            return 0

    st2 = Storage(eng.db_path)
    try:
        res_ai = asyncio.run(
            eng.orchestrator.vpn.reconcile_active_node(
                st2, raw_nodes, clash_client=_FakeClash(), selector_tag="vpn-ai", force=True  # type: ignore[arg-type]
            )
        )
    finally:
        st2.close()
    assert res_ai["action"] == "keep_manual_ai"
    assert res_ai["selected"] == "AI-Pinned"
    assert selected == []

    # Also verify reconcile_active_node("vpn-select") does NOT evacuate AI-Pinned (gemini_google_geo=RU).
    px_main = {
        "vpn-select": {"type": "Selector", "now": "vpn-auto", "all": ["vpn-auto", "AI-Pinned", "NL-Other"]},
        "vpn-auto": {"type": "URLTest", "now": "AI-Pinned", "all": ["AI-Pinned", "NL-Other"]},
        "AI-Pinned": {"type": "VLESS"},
        "NL-Other": {"type": "VLESS"},
    }

    class _FakeClashMain(_FakeClash):
        async def get_proxies(self):
            return px_main

        async def measure_node_delay(self, *a, **kw):
            return {"ok": True, "delay_ms": 120.0}

    st3 = Storage(eng.db_path)
    try:
        res_main = asyncio.run(
            eng.orchestrator.vpn.reconcile_active_node(
                st3, raw_nodes, clash_client=_FakeClashMain(), selector_tag="vpn-select", force=True  # type: ignore[arg-type]
            )
        )
    finally:
        st3.close()
    assert res_main["action"] == "keep_auto"
    assert res_main["selected"] == "AI-Pinned"
    assert selected == []


def test_youtube_vpn_ipv4_only_and_cluster_escalation_with_ipv6_tun(tmp_path: Path) -> None:
    vpn_nodes = [
        VpnNode(
            tag="Fast-NL",
            protocol="vless",
            server="1.1.2.2",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "Fast-NL", "server": "1.1.2.2", "server_port": 443, "uuid": "u1"},
        ),
    ]
    decisions = [
        Decision(network_key="k", domain="youtube.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", status="active", pinned=False),
        Decision(network_key="k", domain="googlevideo.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="active", pinned=False),
    ]
    rs_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=vpn_nodes,
        output_path=tmp_path / "sb.json",
        ruleset_dir=rs_dir,
        routing_mode="vpn_first",
        enable_ipv6_tun=True,
    )
    assert cfg["dns"]["final"] == "dns-vpn"
    assert cfg["dns"]["strategy"] == "ipv4_only"

    rs_vpn = json.loads((rs_dir / "rs-vpn.json").read_text(encoding="utf-8"))
    rs_vpn_doms = set(rs_vpn["rules"][0]["domain_suffix"])
    assert {"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com"} <= rs_vpn_doms

    sniff_rule = next(r for r in cfg["route"]["rules"] if r.get("action") == "sniff")
    assert sniff_rule["timeout"] == "300ms"


def test_hosts_sinkhole_entries_filtered(tmp_path: Path) -> None:
    from netdoctor.orchestrators import parse_windows_hosts_file

    hosts_file = tmp_path / "hosts"
    hosts_file.write_text(
        "0.0.0.0 a.adobestats.io\n"
        "127.0.0.1 b.adobestats.io\n"
        ":: c.adobestats.io\n"
        "::1 d.adobestats.io\n"
        "45.10.20.30 valid-unlocker.example\n",
        encoding="utf-8",
    )
    parsed = parse_windows_hosts_file(hosts_file)
    assert parsed["domains"] == ["valid-unlocker.example"]
