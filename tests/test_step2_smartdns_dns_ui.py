from __future__ import annotations

import asyncio
import inspect
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

import netdoctor.orchestrators as orch_mod
from netdoctor.config_gen import generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.storage import Storage


def _node() -> VpnNode:
    return VpnNode(
        tag="DE-1",
        display_name="DE-1",
        subscription_id="sub1",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        region="eu",
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": "DE-1",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "198.51.100.10"},
        },
    )


def test_engine_generates_real_dns_smartdns_servers_and_sync_off_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "step2_smartdns.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.set_setting("stack_mode", "dpi_only")
        st.set_setting("active_dns_id", "quad9")
        st.set_setting(f"base_dns_id:{nk}", "quad9")
        st.set_setting("dns_selection_mode", "auto")
        st.save_subscription("sub1", "https://example.invalid/sub", [_node().model_dump()])
        st.save_decision(
            Decision(network_key=nk, domain="deepl.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:comss_dns")
        )
        st.save_decision(
            Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:malw_link_2")
        )
        st.save_decision(
            Decision(network_key=nk, domain="chatgpt.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:xbox_dns")
        )
    finally:
        st.close()

    empty_hosts = {"domains": [], "proxy_ips": [], "domain_to_ips": {}, "path": ""}
    import netdoctor.core.engine as engine_mod

    monkeypatch.setattr(orch_mod, "parse_windows_hosts_file", lambda *a, **kw: empty_hosts)
    monkeypatch.setattr(engine_mod, "parse_windows_hosts_file", lambda *a, **kw: empty_hosts)

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )

    async def fake_probe_doh(_client: Any, _wire: bytes, doh_url: str, timeout: float = 2.5) -> tuple[bool, float | None]:
        return ("quad9.net" in doh_url), (18.0 if "quad9.net" in doh_url else None)

    monkeypatch.setattr(eng.orchestrator.dns, "_probe_doh_realtime", fake_probe_doh)
    eng._cached_dns_pings["quad9"] = {
        **next(s for s in orch_mod.BUILTIN_DNS_CATALOG if s["id"] == "quad9"),
        "alive": True,
        "ping_ms": 18.0,
    }

    # Even before check_and_failover_smartdns_sync runs (_smartdns_healthy is None),
    # active smartdns:<provider> decisions generate real dns-smartdns-<id> servers and rules!
    eng.trigger_apply_configs()
    sb_path = tmp_path / "configs" / "sing-box.json"
    sb_cfg = json.loads(sb_path.read_text(encoding="utf-8"))

    srv_by_tag = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert "dns-smartdns-comss_dns" in srv_by_tag
    assert "dns-smartdns-malw_link_2" in srv_by_tag
    assert "dns-smartdns-xbox_dns" in srv_by_tag
    assert srv_by_tag["dns-smartdns-comss_dns"]["server"] == "91.107.124.176"
    assert srv_by_tag["dns-smartdns-malw_link_2"]["server"] == "164.5.224.81"
    assert srv_by_tag["dns-smartdns-xbox_dns"]["server"] == "111.88.96.54"
    # Identical base_dns and active_dns should not emit duplicate dns-base
    assert "dns-base" not in srv_by_tag
    assert {"rule_set": ["rs-smartdns-comss_dns"], "server": "dns-smartdns-comss_dns"} in sb_cfg["dns"]["rules"]
    assert {"rule_set": ["rs-smartdns-malw_link_2"], "server": "dns-smartdns-malw_link_2"} in sb_cfg["dns"]["rules"]
    assert {"rule_set": ["rs-smartdns-xbox_dns"], "server": "dns-smartdns-xbox_dns"} in sb_cfg["dns"]["rules"]

    # In dpi_only mode, VPN outbounds are omitted even if subscription nodes exist
    assert not any(o["tag"] == "vpn-auto" for o in sb_cfg["outbounds"])

    # Global SmartDNS disable -> no dns-smartdns-* servers; in VPN-first mode DNS goes via dns-vpn + catch-all vpn-select
    eng.set_smartdns_enabled(False)
    sb_off = json.loads(sb_path.read_text(encoding="utf-8"))
    assert not any(s["tag"].startswith("dns-smartdns") for s in sb_off["dns"]["servers"])

    st_hyb = Storage(db_path)
    try:
        st_hyb.set_setting("stack_mode", "hybrid")
    finally:
        st_hyb.close()
    eng.trigger_apply_configs()
    sb_vpn = json.loads(sb_path.read_text(encoding="utf-8"))
    assert sb_vpn["dns"]["final"] == "dns-vpn"
    assert not any(s["tag"].startswith("dns-smartdns") for s in sb_vpn["dns"]["servers"])
    assert not any(str(rs.get("tag") or "").startswith("rs-smartdns") for rs in sb_vpn["route"]["rule_set"])
    assert any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in sb_vpn["route"]["rules"])
    # Anti-flapping vpn-auto check (hybrid mode)
    out_by_tag = {o["tag"]: o for o in sb_vpn["outbounds"]}
    assert out_by_tag["vpn-auto"]["interval"] == "10m"
    assert out_by_tag["vpn-auto"]["tolerance"] == 200

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr


def test_honest_doh_selection_never_persists_dead_cloudflare_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orch = orch_mod.DnsLayerOrchestrator()

    async def all_fail(_client: Any, _wire: bytes, _doh_url: str, timeout: float = 2.5) -> tuple[bool, float | None]:
        return False, None

    monkeypatch.setattr(orch, "_probe_doh_realtime", all_fail)
    offline = asyncio.run(orch.select_live_doh_server(preferred=None, timeout=1.0))
    assert offline["alive"] is False
    assert offline["id"] != "cloudflare"  # non-blocked unfiltered DoH preferred over blocked 1.1.1.1

    db_path = tmp_path / "offline_doh.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.set_setting("active_dns_id", "adguard")
        st.set_setting(f"base_dns_id:{nk}", "adguard")
        st.set_setting("dns_selection_mode", "auto")
    finally:
        st.close()

    empty_hosts = {"domains": [], "proxy_ips": [], "domain_to_ips": {}, "path": ""}
    import netdoctor.core.engine as engine_mod

    monkeypatch.setattr(orch_mod, "parse_windows_hosts_file", lambda *a, **kw: empty_hosts)
    monkeypatch.setattr(engine_mod, "parse_windows_hosts_file", lambda *a, **kw: empty_hosts)

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(eng.orchestrator.dns, "_probe_doh_realtime", all_fail)
    eng.trigger_apply_configs()

    st2 = Storage(db_path)
    try:
        # Must NOT overwrite DB setting with an unverified/dead fallback
        assert st2.get_setting("active_dns_id") == "adguard"
    finally:
        st2.close()


def test_tab_dns_clean_no_legacy_ai_references() -> None:
    src_eng = inspect.getsource(NetdoctorEngine)
    for dead_sym in ("roll_ai_dns_batch_sync", "on_roll_all_ai_dns", "smart_dns_pill", "✦ SmartDNS (ИИ)"):
        assert dead_sym not in src_eng
