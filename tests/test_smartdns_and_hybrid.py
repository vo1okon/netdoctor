"""Targeted tests for SmartDNS catalog, Proxy Validation, auto-failover, DB migration v8, and tcp_vpn_udp_direct."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import netdoctor.orchestrators as orch_mod
from netdoctor.cli import app as cli_app
from netdoctor.config_gen import generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.ruleset_server import DEFAULT_RULESET_TAGS, RuleSetServer
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    Protocol,
    StallProbeResult,
    TcpProbeResult,
    VpnNode,
)
from netdoctor.storage import CURRENT_DB_VERSION, Storage


def _seed_hybrid_db(db_path: Path, *, with_vpn: bool = True) -> str:
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        if with_vpn:
            st.save_subscription(
                "sub1",
                "https://example.invalid/sub",
                [
                    VpnNode(
                        tag="FI-1",
                        protocol="vless",
                        server="198.51.100.11",
                        server_port=443,
                        raw_outbound={"type": "vless", "tag": "FI-1", "server": "198.51.100.11", "server_port": 443},
                    ).model_dump()
                ],
            )
        return nk
    finally:
        st.close()


def test_smartdns_catalog_cleanup_and_proxy_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = {s["id"]: s for s in orch_mod.BUILTIN_DNS_CATALOG}
    for dead_id in ("comss_east", "comss_west", "zapret_dns", "astracat", "geohide", "geohide_us", "dns_ai", "xbox_dns"):
        assert dead_id not in catalog
    assert {"comss_dns", "malw_link", "malw_link_2", "bezmezhau", "geohide_eu"} <= set(catalog)

    orch = orch_mod.DnsLayerOrchestrator()

    # Reject direct Cloudflare egress IPs even if TCP/TLS succeed
    monkeypatch.setattr(
        orch_mod,
        "probe_dns",
        lambda *a, **kw: asyncio.sleep(0, result=DnsProbeResult(doh="ok", doh_ips=["8.6.112.0"])),
    )
    monkeypatch.setattr(
        orch_mod,
        "probe_tcp",
        lambda *a, **kw: asyncio.sleep(0, result=TcpProbeResult(result="ok", rtt_ms=15.0)),
    )
    monkeypatch.setattr(orch_mod, "_single_tls_handshake", lambda *a, **kw: asyncio.sleep(0, result=("ok", 20.0)))
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *a, **kw: asyncio.sleep(0, result=StallProbeResult(result="ok", bytes_read=4096, http_status=200)),
    )
    res_cf = asyncio.run(
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["comss_dns"], baseline_ips={"172.64.155.209"})
    )
    assert res_cf["ok"] is False
    assert res_cf["proxy_valid"] is False

    # Reject HTTP 403/451/geo_block even on non-CF IP
    monkeypatch.setattr(
        orch_mod,
        "probe_dns",
        lambda *a, **kw: asyncio.sleep(0, result=DnsProbeResult(doh="ok", doh_ips=["48.102.233.174"])),
    )
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *a, **kw: asyncio.sleep(
            0, result=StallProbeResult(result="ok", bytes_read=5000, http_status=403, geo_block_detected=True)
        ),
    )
    res_403 = asyncio.run(
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["malw_link"], baseline_ips={"172.64.155.209"})
    )
    assert res_403["ok"] is False
    assert res_403["proxy_valid"] is False

    # Accept real proxy IP passing HTTP 200 without geo-block
    monkeypatch.setattr(
        orch_mod,
        "probe_stall",
        lambda *a, **kw: asyncio.sleep(0, result=StallProbeResult(result="ok", bytes_read=4096, http_status=200)),
    )
    res_ok = asyncio.run(
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["malw_link"], baseline_ips={"172.64.155.209"})
    )
    assert res_ok["ok"] is True
    assert res_ok["proxy_valid"] is True


def test_smartdns_auto_failover_pool_and_vpn_ai_fallback_singbox_check(tmp_path: Path) -> None:
    db_path = tmp_path / "failover.db"
    _seed_hybrid_db(db_path, with_vpn=True)
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )

    # Phase 1: comss_dns fails Proxy Validation, malw_link passes -> dns-smartdns selects malw_link
    async def probe_malw_wins(domain: str, srv: dict[str, Any]) -> dict[str, Any]:
        if srv["id"] == "malw_link":
            return {
                "dns_id": srv["id"],
                "name": srv["name"],
                "ip": srv["ip"],
                "category": srv.get("category"),
                "ok": True,
                "doh_ok": True,
                "proxy_valid": True,
                "is_proxy_ip": True,
                "rtt_ms": 42.0,
            }
        return {
            "dns_id": srv["id"],
            "name": srv["name"],
            "ip": srv["ip"],
            "category": srv.get("category"),
            "ok": False,
            "doh_ok": False,
            "proxy_valid": False,
            "is_proxy_ip": False,
            "rtt_ms": None,
        }

    res1 = eng.check_and_failover_smartdns_sync(force=True, probe_fn=probe_malw_wins)
    assert res1["ok"] is True
    assert res1["active_id"] == "malw_link"
    assert res1["fallback_to_vpn_ai"] is False

    sb1 = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    srvs1 = {s["tag"]: s for s in sb1["dns"]["servers"]}
    assert srvs1["dns-smartdns"]["server"] == "179.254.166.171"
    assert any(r.get("domain_suffix") and "chatgpt.com" in r["domain_suffix"] and r.get("server") == "dns-smartdns" for r in sb1["dns"]["rules"])

    # Phase 2: ALL SmartDNS fail -> dns-smartdns removed, rs-smartdns routes via dns-vpn + vpn-ai
    async def probe_all_dead(domain: str, srv: dict[str, Any]) -> dict[str, Any]:
        return {
            "dns_id": srv["id"],
            "name": srv["name"],
            "ip": srv["ip"],
            "category": srv.get("category"),
            "ok": False,
            "doh_ok": False,
            "proxy_valid": False,
            "is_proxy_ip": False,
            "rtt_ms": None,
        }

    res2 = eng.check_and_failover_smartdns_sync(force=True, probe_fn=probe_all_dead)
    assert res2["ok"] is False
    assert res2["active_id"] is None
    assert res2["fallback_to_vpn_ai"] is True

    sb2_path = tmp_path / "configs" / "sing-box.json"
    sb2 = json.loads(sb2_path.read_text(encoding="utf-8"))
    assert not any(s["tag"] == "dns-smartdns" for s in sb2["dns"]["servers"])
    assert any(r.get("domain_suffix") and "chatgpt.com" in r["domain_suffix"] and r.get("server") == "dns-vpn" for r in sb2["dns"]["rules"])
    assert any(r.get("domain_suffix") and "chatgpt.com" in r["domain_suffix"] and r.get("outbound") == "vpn-ai" for r in sb2["route"]["rules"])

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb2_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"


def test_db_migration_v8_normalizes_legacy_smartdns_decisions(tmp_path: Path) -> None:
    db_file = tmp_path / "mig8.db"
    st = Storage(db_file)
    nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
    st.save_decision(Decision(network_key=nk, domain="chatgpt.com", protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_east", fallback_strategies=["dns:comss_dns"]))
    st.save_decision(Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="dns:comss_dns"))
    st.save_decision(Decision(network_key=nk, domain="custom-non-ai.example", protocol=Protocol.TLS, layer="dns", strategy_id="dns:libredns"))
    st.close()

    conn = sqlite3.connect(db_file)
    with conn:
        conn.execute("PRAGMA user_version = 7")
    conn.close()

    st2 = Storage(db_file)
    try:
        assert st2.get_schema_version() == CURRENT_DB_VERSION == 8
        decs = {d.domain: d for d in st2.get_decisions(nk)}
        assert decs["chatgpt.com"].strategy_id == "smartdns"
        assert decs["chatgpt.com"].fallback_strategies == []
        assert decs["claude.ai"].strategy_id == "smartdns"
        assert decs["custom-non-ai.example"].strategy_id == "dns:libredns"
    finally:
        st2.close()


def test_tcp_vpn_udp_direct_cli_ruleset_server_and_singbox_check(tmp_path: Path) -> None:
    assert "rs-bundles-tcp-vpn" in DEFAULT_RULESET_TAGS
    srv = RuleSetServer(preferred_port=0)
    base_url = srv.start()
    try:
        import urllib.request

        with urllib.request.urlopen(f"{base_url}/rs-bundles-tcp-vpn.json", timeout=3.0) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["rules"] == []
    finally:
        srv.stop()

    db_path = tmp_path / "siege.db"
    _seed_hybrid_db(db_path, with_vpn=True)

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "bundle-mode",
            "ubisoft",
            "tcp_vpn_udp_direct",
            "--db",
            str(db_path),
            "--configs-dir",
            str(tmp_path / "configs"),
            "--lists-dir",
            str(tmp_path / "lists"),
            "--logs-dir",
            str(tmp_path / "logs"),
            "--bin-dir",
            str(tmp_path / "bin"),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "ubisoft" in res.output and "tcp_vpn_udp_direct" in res.output

    sb_path = tmp_path / "configs" / "sing-box.json"
    sb_cfg = json.loads(sb_path.read_text(encoding="utf-8"))
    rules = sb_cfg["route"]["rules"]
    assert any(r.get("process_name") and "RainbowSix.exe" in r["process_name"] and r.get("network") == "tcp" and r.get("outbound") == "vpn-select" for r in rules)
    assert any(r.get("process_name") and "RainbowSix.exe" in r["process_name"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" for r in rules)
    assert any(r.get("process_name") and "RainbowSix.exe" in r["process_name"] and r.get("network") == "udp" and r.get("outbound") == "direct" for r in rules)

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"
