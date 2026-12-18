"""Tests for universal QUIC rejection, mismatched direct socket flushing, behavioral stalled_udp->VPN fallback, and real sing-box check."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import httpx

from netdoctor.clash_api import ClashApiClient
from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.storage import Storage


def _sample_vpn_nodes() -> list[VpnNode]:
    return [
        VpnNode(
            tag="EU-1",
            name="EU-1",
            protocol="vless",
            server="198.51.100.1",
            server_port=443,
            raw_outbound={"type": "vless", "server": "198.51.100.1", "server_port": 443, "uuid": "u"},
        )
    ]


def _make_mock_clash_client(connections: list[dict[str, Any]], deleted_ids: list[str]) -> ClashApiClient:
    state = [dict(c) for c in connections]

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/connections":
            return httpx.Response(200, json={"connections": list(state)})
        if request.method == "DELETE" and request.url.path.startswith("/connections/"):
            conn_id = request.url.path.split("/connections/", 1)[1]
            deleted_ids.append(conn_id)
            state[:] = [c for c in state if str(c.get("id")) != conn_id]
            return httpx.Response(204)
        return httpx.Response(404)

    client = ClashApiClient(controller_addr="127.0.0.1:19090", secret="test-secret")
    client._sync_client = httpx.Client(base_url=client.base_url, transport=httpx.MockTransport(_handler))
    return client


def test_universal_rs_quic_reject_for_dpi_decisions_autobundles_and_catalog(tmp_path: Path) -> None:
    decisions = [
        Decision(
            network_key="AS1:home:",
            domain="bar.example",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_fake",
        )
    ]
    bundle_rules = {
        "dpi_auth_domains": ["foo.example"],
        "vpn_domains": ["baz.example"],
        "tcp_vpn_domains": [],
    }
    payload = build_singbox_rulesets_payload(
        decisions=decisions,
        bundle_rules=bundle_rules,
        quic_blocked_domains=None,
    )
    rs_domains = {d for rule in payload["rs-quic-reject"] for d in rule.get("domain_suffix", [])}
    assert {"bar.example", "foo.example", "baz.example"}.issubset(rs_domains)
    assert {"discord.com", "discord.gg", "discordapp.com", "discordapp.net"}.issubset(rs_domains)

    # Remote rulesets mode: rs-quic-reject (UDP 443 reject) must precede rs-bundles-direct, rs-bundles-vpn, and rs-vpn.
    cfg_remote = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=_sample_vpn_nodes(),
        output_path=tmp_path / "sb_remote.json",
        bundle_rules=bundle_rules,
        ruleset_base_url="http://127.0.0.1:19191/rulesets",
    )
    rules_r = cfg_remote["route"]["rules"]
    idx_quic_r = next(
        i
        for i, r in enumerate(rules_r)
        if r.get("rule_set") == ["rs-quic-reject"]
        and r.get("network") == "udp"
        and r.get("port") == 443
        and r.get("action") == "reject"
    )
    idx_bundle_dir = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-bundles-direct"])
    idx_bundle_vpn = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-bundles-vpn"])
    idx_vpn = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-vpn"])
    assert idx_quic_r < idx_bundle_dir < idx_bundle_vpn < idx_vpn

    # Inline mode: both catalog and dynamic DPI/bundle domains are in the UDP 443 reject rule.
    cfg_inline = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=_sample_vpn_nodes(),
        output_path=tmp_path / "sb_inline.json",
        bundle_rules=bundle_rules,
        ruleset_base_url=None,
    )
    inline_quic_rule = next(
        r
        for r in cfg_inline["route"]["rules"]
        if r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
    )
    assert {"bar.example", "foo.example", "baz.example", "discord.com"}.issubset(
        set(inline_quic_rule["domain_suffix"])
    )


def test_flush_mismatched_direct_connections_for_arbitrary_autobundle(tmp_path: Path) -> None:
    db_path = tmp_path / "flush.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bundles_path=Path("configs/bundles.yaml").resolve(),
    )
    created = eng.add_custom_bundle("AppFoo", "app_foo.exe", mode="direct_dpi")
    st = Storage(db_path)
    try:
        nk, _, _, _ = eng._resolve_network_info(st)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="foo.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_fake",
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="vpn-target.example",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
            )
        )
        st.set_bundle_mode(nk, created["id"], "direct_dpi")
    finally:
        st.close()

    # 1. include_dpi=False (periodic monitor): closes direct VPN target + stale DPI QUIC UDP:443, preserves healthy DPI TCP
    conns_periodic = [
        {
            "id": "c-vpn-direct",
            "chains": ["direct"],
            "metadata": {"host": "vpn-target.example", "process": "chrome.exe", "network": "tcp", "destinationPort": "443"},
        },
        {
            "id": "c-dpi-quic",
            "chains": ["direct"],
            "metadata": {"host": "sub.foo.example", "process": "app_foo.exe", "network": "udp", "destinationPort": "443"},
        },
        {
            "id": "c-dpi-tcp-ok",
            "chains": ["direct"],
            "metadata": {"host": "sub.foo.example", "process": "app_foo.exe", "network": "tcp", "destinationPort": "443"},
        },
        {
            "id": "c-already-vpn",
            "chains": ["vpn-select", "EU-1"],
            "metadata": {"host": "vpn-target.example", "process": "chrome.exe", "network": "tcp", "destinationPort": "443"},
        },
        {
            "id": "c-unrelated",
            "chains": ["direct"],
            "metadata": {"host": "clean.example", "process": "cs2.exe", "network": "udp", "destinationPort": "27015"},
        },
    ]
    deleted_periodic: list[str] = []
    mock_periodic = _make_mock_clash_client(conns_periodic, deleted_periodic)
    closed_periodic = eng.flush_mismatched_direct_connections(clash_client=mock_periodic, include_dpi=False)
    assert closed_periodic == 2
    assert set(deleted_periodic) == {"c-vpn-direct", "c-dpi-quic"}

    # 2. include_dpi=True (rule apply / sing-box reload): also flushes direct DPI sockets so client reconnects cleanly
    deleted_full: list[str] = []
    mock_full = _make_mock_clash_client(conns_periodic, deleted_full)
    closed_full = eng.flush_mismatched_direct_connections(clash_client=mock_full, include_dpi=True)
    assert closed_full == 3
    assert set(deleted_full) == {"c-vpn-direct", "c-dpi-quic", "c-dpi-tcp-ok"}


def test_behavioral_stalled_udp_fallback_and_real_singbox_check(tmp_path: Path) -> None:
    db_path = tmp_path / "stalled_udp.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=100, kind=NetworkKind.HOME, isp="MGTS"))
        eng = NetdoctorEngine(
            db_path=db_path,
            configs_dir=tmp_path / "configs",
            lists_dir=tmp_path / "lists",
            logs_dir=tmp_path / "logs",
            bundles_path=Path("configs/bundles.yaml").resolve(),
        )
        # Arbitrary process app_foo.exe (not present in any YAML) experiences total UDP drop:
        # 1st hit stays pending (hysteresis), 2nd confirmation hit enters stalled_udp_vpn with TTL.
        with eng.orchestrator.monitor._lock:
            eng.orchestrator.monitor._last_stalled_direct_procs["app_foo.exe"] = {
                "stalled_udp": 1,
                "stalled_16kb": 0,
                "healthy_udp": 0,
                "healthy_tcp": 0,
                "healthy": 0,
            }
        compiled_first = eng._compile_dynamic_routing_rules(st, nk)
        assert compiled_first["stalled_udp_vpn_processes"] == []
        compiled = eng._compile_dynamic_routing_rules(st, nk)
    finally:
        st.close()

    assert compiled["stalled_udp_vpn_processes"] == ["app_foo.exe"]

    # With usable VPN node: non-53/non-443 UDP for app_foo.exe routes to vpn-select; cs2.exe stays untouched
    sb_cfg_path = tmp_path / "sb_stalled_udp.json"
    cfg_vpn = generate_singbox_config(
        decisions=[],
        vpn_nodes=_sample_vpn_nodes(),
        output_path=sb_cfg_path,
        bundle_rules=compiled,
        ruleset_base_url="http://127.0.0.1:19191/rulesets",
    )
    rules = cfg_vpn["route"]["rules"]
    idx_dir = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-bundles-direct"])
    idx_stalled = next(
        i
        for i, r in enumerate(rules)
        if r.get("network") == "udp"
        and r.get("outbound") == "vpn-select"
        and r.get("process_name") == ["app_foo.exe"]
        and r.get("port_range") == ["1:52", "54:442", "444:65535"]
    )
    assert idx_dir < idx_stalled
    assert not any("cs2.exe" in (r.get("process_name") or []) for r in rules)

    # Without usable VPN node: no stalled_udp vpn-select rule is emitted
    cfg_novpn = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        output_path=tmp_path / "sb_stalled_novpn.json",
        bundle_rules=compiled,
        ruleset_base_url="http://127.0.0.1:19191/rulesets",
    )
    assert not any(
        r.get("outbound") == "vpn-select" and r.get("port_range") for r in cfg_novpn["route"]["rules"]
    )

    # Real sing-box.exe check validates the generated config with port_range + rs-quic-reject
    singbox_exe = Path("bin/sing-box.exe")
    assert singbox_exe.is_file(), "bin/sing-box.exe must exist to verify config syntax"
    proc = subprocess.run(
        [str(singbox_exe), "check", "-c", str(sb_cfg_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"sing-box check failed: {proc.stdout}\n{proc.stderr}"
