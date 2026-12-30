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
from netdoctor.config_gen import DEFAULT_RULESET_TAGS, write_singbox_rulesets_atomic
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
    for dead_id in ("comss_east", "comss_west", "zapret_dns", "astracat", "geohide", "geohide_eu", "geohide_us", "malw_link", "dns_ai", "bezmezhau", "yandex", "yandex_safe", "yandex_family"):
        assert dead_id not in catalog
    assert {"comss_dns", "malw_link_2", "xbox_dns"} <= set(catalog)

    orch = orch_mod.DnsLayerOrchestrator()

    # Reject IPs overlapping or in same /24 as real DoH baseline even if TCP/TLS succeed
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
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["comss_dns"], baseline_ips={"8.6.112.5"})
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
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["malw_link_2"], baseline_ips={"172.64.155.209"})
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
        orch.probe_dns_server_for_domain("chatgpt.com", catalog["malw_link_2"], baseline_ips={"172.64.155.209"})
    )
    assert res_ok["ok"] is True
    assert res_ok["proxy_valid"] is True


def test_smartdns_auto_failover_pool_and_vpn_fallback_singbox_check(tmp_path: Path) -> None:
    db_path = tmp_path / "failover.db"
    _seed_hybrid_db(db_path, with_vpn=True)
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )

    # Phase 1: comss_dns fails Proxy Validation, malw_link_2 passes -> dns-smartdns selects malw_link_2
    async def probe_malw_wins(domain: str, srv: dict[str, Any]) -> dict[str, Any]:
        if srv["id"] == "malw_link_2":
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

    # Phase 0: In VPN-first mode, SmartDNS is disabled and traffic routes via dns-vpn + catch-all vpn-select
    res0 = eng.check_and_failover_smartdns_sync(force=True, probe_fn=probe_malw_wins)
    assert res0["skipped"] == "vpn_first_mode"
    eng.trigger_apply_configs()
    sb0 = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    assert sb0["dns"]["final"] == "dns-vpn"
    assert not any(s["tag"].startswith("dns-smartdns") for s in sb0["dns"]["servers"])
    assert any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in sb0["route"]["rules"])

    # Phase 1 (dpi_only / no_vpn mode): comss_dns fails Proxy Validation, malw_link passes -> dns-smartdns selects malw_link
    st_mode = Storage(db_path)
    try:
        st_mode.set_setting("stack_mode", "dpi_only")
    finally:
        st_mode.close()

    res1 = eng.check_and_failover_smartdns_sync(force=True, probe_fn=probe_malw_wins)
    assert res1["ok"] is True
    assert res1["active_id"] == "malw_link_2"
    assert res1["fallback_to_vpn"] is False

    sb1 = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    srvs1 = {s["tag"]: s for s in sb1["dns"]["servers"]}
    assert srvs1["dns-smartdns"]["server"] == "164.5.224.81"
    rs_sd_all_doms = set()
    for rs_file in (tmp_path / "configs" / "rules").glob("rs-smartdns*.json"):
        rs_body = json.loads(rs_file.read_text(encoding="utf-8"))
        for r in rs_body.get("rules") or ():
            rs_sd_all_doms.update(r.get("domain_suffix") or ())
    assert "chatgpt.com" in rs_sd_all_doms
    assert any(
        str(r.get("server") or "").startswith("dns-smartdns")
        and any(str(t).startswith("rs-smartdns") for t in (r.get("rule_set") or ()))
        for r in sb1["dns"]["rules"]
    )

    # Phase 2: ALL SmartDNS fail -> dns-smartdns removed, decision escalates to vpn-select for VPN-first mode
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
    assert res2["fallback_to_vpn"] is True

    sb2_path = tmp_path / "configs" / "sing-box.json"
    sb2 = json.loads(sb2_path.read_text(encoding="utf-8"))
    assert not any(s["tag"].startswith("dns-smartdns") for s in sb2["dns"]["servers"])

    st_hyb = Storage(db_path)
    try:
        st_hyb.set_setting("stack_mode", "hybrid")
    finally:
        st_hyb.close()
    eng.trigger_apply_configs()
    sb_vpn = json.loads(sb2_path.read_text(encoding="utf-8"))
    assert sb_vpn["dns"]["final"] == "dns-vpn"
    assert not any(s["tag"].startswith("dns-smartdns") for s in sb_vpn["dns"]["servers"])
    assert any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in sb_vpn["route"]["rules"])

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
        assert st2.get_schema_version() == CURRENT_DB_VERSION
        decs = {d.domain: d for d in st2.get_decisions(nk)}
        assert decs["chatgpt.com"].strategy_id == "smartdns"
        assert decs["chatgpt.com"].fallback_strategies == []
        assert decs["claude.ai"].strategy_id == "smartdns"
        assert decs["custom-non-ai.example"].strategy_id == "dns:libredns"
    finally:
        st2.close()


def test_tcp_vpn_udp_direct_cli_ruleset_server_and_singbox_check(tmp_path: Path) -> None:
    assert "rs-bundles-tcp-vpn" in DEFAULT_RULESET_TAGS
    paths, _, _ = write_singbox_rulesets_atomic(tmp_path / "rules_chk", {})
    assert json.loads(paths["rs-bundles-tcp-vpn"].read_text(encoding="utf-8")) == {"version": 3, "rules": []}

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
    rs_tv = json.loads((tmp_path / "configs" / "rules" / "rs-bundles-tcp-vpn.json").read_text(encoding="utf-8"))
    assert any("RainbowSix.exe" in (r.get("process_name") or []) for r in rs_tv["rules"])
    assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "tcp" and r.get("outbound") == "vpn-select" for r in rules)
    assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" for r in rules)
    assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "udp" and r.get("outbound") == "direct" for r in rules)

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"


def test_live_doh_failover_independent_cache_and_gstatic_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from netdoctor.storage import normalize_domain_etld1

    assert normalize_domain_etld1("fonts.gstatic.com") == "fonts.gstatic.com"
    assert normalize_domain_etld1("gemini.gstatic.com") == "gemini.gstatic.com"

    orch = orch_mod.DnsLayerOrchestrator()

    async def fake_probe_doh(_client: Any, _wire: bytes, doh_url: str, timeout: float = 2.5) -> tuple[bool, float | None]:
        # Even if filtered controld_adblock responds faster, auto-selection must skip filtered servers and pick unfiltered DoH.
        if "freedns.controld.com/p2" in doh_url:
            return True, 5.0
        if "freedns.controld.com/p0" in doh_url:
            return True, 18.0
        return False, None

    monkeypatch.setattr(orch, "_probe_doh_realtime", fake_probe_doh)
    chosen = asyncio.run(orch.select_live_doh_server(preferred=None, timeout=2.0))
    assert chosen["id"] == "controld_free"
    assert chosen["ip"] == "76.76.2.0"
    assert chosen["alive"] is True

    # Auto mode must also reject filtered base_dns (e.g. adguard), while manual mode (allow_filtered_preferred=True) permits it.
    async def fake_probe_both_alive(_client: Any, _wire: bytes, doh_url: str, timeout: float = 2.5) -> tuple[bool, float | None]:
        if "dns.adguard-dns.com" in doh_url:
            return True, 8.0
        if "freedns.controld.com/p0" in doh_url:
            return True, 18.0
        return False, None

    monkeypatch.setattr(orch, "_probe_doh_realtime", fake_probe_both_alive)
    adguard_dns = next(s for s in orch.get_all_dns_servers() if s["id"] == "adguard")
    chosen_auto = asyncio.run(orch.select_live_doh_server(preferred=adguard_dns, base_dns=adguard_dns, timeout=2.0))
    assert chosen_auto["id"] == "controld_free"
    chosen_manual = asyncio.run(
        orch.select_live_doh_server(preferred=adguard_dns, base_dns=adguard_dns, timeout=2.0, allow_filtered_preferred=True)
    )
    assert chosen_manual["id"] == "adguard"
    assert chosen_manual["alive"] is True
    monkeypatch.setattr(orch, "_probe_doh_realtime", fake_probe_doh)

    # Engine with poisoned active_dns_id='bezmezhau' replaces it with clean unfiltered live DoH (in no_vpn/dpi_only mode for SmartDNS rules)
    db_path = tmp_path / "doh_heal.db"
    nk = _seed_hybrid_db(db_path, with_vpn=True)
    st = Storage(db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
        st.set_setting("active_dns_id", "bezmezhau")
        st.save_decision(Decision(network_key=nk, domain="custom-site.example", protocol=Protocol.TLS, layer="dns", strategy_id="dns:google"))
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    eng._smartdns_healthy = True
    monkeypatch.setattr(eng.orchestrator.dns, "_probe_doh_realtime", fake_probe_doh)
    flushed: list[bool] = []
    monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: (flushed.append(True), {"ok": True})[1])
    eng.trigger_apply_configs()

    sb_cfg = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    assert "independent_cache" not in sb_cfg["dns"]
    assert sb_cfg["dns"]["servers"][0]["tag"] == "dns-doh"
    assert sb_cfg["dns"]["servers"][0]["server"] == "76.76.2.0"

    # dns-smartdns / rs-smartdns rule must precede ordinary per-domain dns-google rule
    dns_rules = sb_cfg["dns"]["rules"]
    idx_smart = next(i for i, r in enumerate(dns_rules) if r.get("rule_set") == ["rs-smartdns"] or "chatgpt.com" in (r.get("domain_suffix") or []))
    idx_per_dns = next(i for i, r in enumerate(dns_rules) if r.get("server") == "dns-google")
    assert idx_smart < idx_per_dns

    # Failover flushes Windows DNS cache so stale proxy IPs do not leak
    async def dead_sd(_dom: str, srv: dict[str, Any]) -> dict[str, Any]:
        return {"dns_id": srv["id"], "name": srv["name"], "ip": srv["ip"], "category": srv.get("category"), "ok": False, "proxy_valid": False}

    eng.check_and_failover_smartdns_sync(force=True, probe_fn=dead_sd)
    assert len(flushed) >= 1
