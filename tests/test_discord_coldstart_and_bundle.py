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

    # Remote rulesets mode: rs-quic-reject (UDP 443 reject) strictly precedes rs-apps-direct so direct_dpi apps cannot leak QUIC.
    cfg_remote = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=_sample_vpn_nodes(),
        output_path=tmp_path / "sb_remote.json",
        bundle_rules=bundle_rules,
        ruleset_dir=tmp_path / "rules",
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
    idx_bundle_dir = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-apps-direct"])
    idx_bundle_vpn = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-apps-vpn"])
    idx_vpn = next(i for i, r in enumerate(rules_r) if r.get("rule_set") == ["rs-vpn"])
    assert idx_quic_r < idx_bundle_dir < idx_bundle_vpn < idx_vpn

    # Inline mode: both catalog and dynamic DPI/bundle domains are in the UDP 443 reject rule.
    cfg_inline = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=_sample_vpn_nodes(),
        output_path=tmp_path / "sb_inline.json",
        bundle_rules=bundle_rules,
        ruleset_dir=None,
    )
    inline_quic_rule = next(
        r
        for r in cfg_inline["route"]["rules"]
        if r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
    )
    assert {"bar.example", "foo.example", "baz.example", "discord.com"}.issubset(
        set(inline_quic_rule["domain_suffix"])
    )


