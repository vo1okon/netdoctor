from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

import netdoctor.orchestrators as orch_mod
from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.core.engine import NetdoctorEngine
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
from netdoctor.probes import _parse_http_head_meta
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import CURRENT_DB_VERSION, Storage
from netdoctor.vpn import is_geo_ru_tainted, probe_google_geo_via_proxy


def _make_vless_node(tag: str, server: str, region: str = "eu") -> VpnNode:
    return VpnNode(
        tag=tag,
        display_name=tag,
        subscription_id="sub1",
        protocol="vless",
        server=server,
        server_port=443,
        region=region,
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": server},
        },
    )


def test_db_v10_to_v11_migration_and_geo_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "geo_v10.db"
    st = Storage(db_file)
    st.close()

    conn = sqlite3.connect(db_file)
    with conn:
        conn.execute("PRAGMA user_version = 10")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vpn_node_health_legacy (
                node_tag TEXT PRIMARY KEY,
                subscription_id TEXT NOT NULL DEFAULT 'default',
                cb_state TEXT NOT NULL DEFAULT 'closed',
                consecutive_fails INTEGER NOT NULL DEFAULT 0,
                quarantined_until TEXT DEFAULT '',
                ewma_rtt_ms REAL,
                protocol_ok INTEGER NOT NULL DEFAULT 1,
                egress_ip TEXT DEFAULT '',
                egress_country TEXT DEFAULT '',
                target_caps_json TEXT DEFAULT '{}',
                last_error TEXT DEFAULT '',
                last_checked_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute("DROP TABLE vpn_node_health")
        conn.execute("ALTER TABLE vpn_node_health_legacy RENAME TO vpn_node_health")
    conn.close()

    st2 = Storage(db_file)
    try:
        assert st2.get_schema_version() == CURRENT_DB_VERSION == 14
        st2.upsert_vpn_node_health(
            {
                "node_tag": "🇵🇱 польшa ^^",
                "effective_geo": "ru",
                "geo_checked_at": "2026-12-07T12:00:00+03:00",
            }
        )
        hmap = st2.get_vpn_node_health_map()
        rec = hmap["🇵🇱 польшa ^^"]
        assert rec["effective_geo"] == "RU"
        assert rec["geo_ru_tainted"] is True
        assert rec["geo_checked_at"] == "2026-12-07T12:00:00+03:00"
        assert is_geo_ru_tainted(rec) is True
    finally:
        st2.close()


def test_probe_google_geo_via_proxy_parses_gl_and_soft_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeStreamResp:
        def __init__(self, status_code: int, text: str) -> None:
            self.status_code = status_code
            self._text = text

        async def __aenter__(self) -> "_FakeStreamResp":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def aiter_text(self):
            yield self._text

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        def stream(self, method: str, url: str, **kwargs: Any) -> _FakeStreamResp:
            return _FakeStreamResp(200, '{"INNERTUBE_CONTEXT_GL":"RU","hl":"en"}')

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    assert asyncio.run(probe_google_geo_via_proxy("http://127.0.0.1:2081")) == "RU"

    class _FailingClient(_FakeClient):
        def stream(self, method: str, url: str, **kwargs: Any) -> _FakeStreamResp:
            raise httpx.ConnectTimeout("timed out")

    monkeypatch.setattr(httpx, "AsyncClient", _FailingClient)
    assert asyncio.run(probe_google_geo_via_proxy("http://127.0.0.1:2081")) is None


def test_vpn_auto_excludes_polish_node_with_effective_geo_ru_and_fallback_when_all_tainted(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    nodes = [
        _make_vless_node("🇵🇱 польшa ^^", "212.23.222.227", region="eu"),
        _make_vless_node("🇳🇱 нидерланды", "95.179.10.10", region="eu"),
        _make_vless_node("🇷🇺 москва", "185.10.10.10", region="ru"),
    ]
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        ruleset_dir=None,
        geo_ru_tainted_tags={"🇵🇱 польшa ^^"},
    )
    outbounds = {o["tag"]: o for o in cfg["outbounds"]}
    assert outbounds["vpn-auto"]["outbounds"] == ["🇳🇱 нидерланды"]
    assert "🇵🇱 польшa ^^" not in outbounds["vpn-auto"]["outbounds"]
    # Manual selector keeps the tainted node for explicit user choice
    assert "🇵🇱 польшa ^^" in outbounds["vpn-select"]["outbounds"]
    assert "🇳🇱 нидерланды" in outbounds["vpn-select"]["outbounds"]

    # When ALL non-RU-by-tag nodes are geo_ru_tainted, vpn-auto must NOT be empty
    with caplog.at_level(logging.WARNING):
        cfg_all_tainted = generate_singbox_config(
            decisions=[],
            vpn_nodes=nodes,
            ruleset_dir=None,
            geo_ru_tainted_tags={"🇵🇱 польшa ^^", "🇳🇱 нидерланды"},
        )
    out_all = {o["tag"]: o for o in cfg_all_tainted["outbounds"]}
    assert out_all["vpn-auto"]["outbounds"] == ["🇵🇱 польшa ^^", "🇳🇱 нидерланды"]
    assert any("Google-GeoIP tainted" in r.message for r in caplog.records)

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        cfg_path = tmp_path / "sb_geo.json"
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        proc = subprocess.run([str(sb_exe), "check", "-c", str(cfg_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr


def test_dns_catalog_roles_and_clean_unfiltered_auto_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog = {s["id"]: s for s in orch_mod.BUILTIN_DNS_CATALOG}
    assert len(catalog) == 35
    for sid, srv in catalog.items():
        assert srv["role"] in ("standard", "smartdns"), sid
        assert isinstance(srv["filtered"], bool), sid

    for filt_id in ("yandex_safe", "yandex_family", "cf_security", "adguard", "controld_adblock"):
        assert catalog[filt_id]["role"] == "standard"
        assert catalog[filt_id]["filtered"] is True
    for sd_id in ("comss_dns", "malw_link", "malw_link_2", "geohide_eu"):
        assert catalog[sd_id]["role"] == "smartdns"
        assert catalog[sd_id]["filtered"] is False

    orch = orch_mod.DnsLayerOrchestrator()

    async def fake_probe_doh(_client: Any, _wire: bytes, doh_url: str, timeout: float = 2.5) -> tuple[bool, float | None]:
        # Make filtered resolvers appear fastest; auto mode must still ignore them
        if any(h in doh_url for h in ("safe.dot.dns.yandex.net", "family.dot.dns.yandex.net", "security.cloudflare-dns.com", "dns.adguard-dns.com", "freedns.controld.com/p2")):
            return True, 2.0
        if "doh.dns.sb" in doh_url:
            return True, 24.0
        return False, None

    monkeypatch.setattr(orch, "_probe_doh_realtime", fake_probe_doh)
    chosen = asyncio.run(orch.select_live_doh_server(preferred=None, timeout=2.0))
    assert chosen["id"] == "dnssb"
    assert chosen["filtered"] is False

    async def fake_roll_probe(srv: dict[str, Any]) -> dict[str, Any]:
        rtt = 3.0 if srv["id"] in ("yandex_safe", "yandex_family", "cf_security") else 22.0
        return {"dns_id": srv["id"], "server": srv, "ok": srv["id"] in ("yandex_safe", "cf_security", "dnssb"), "doh_ok": True, "rtt_ms": rtt}

    roll = asyncio.run(orch.roll_base_dns(probe_fn=fake_roll_probe))
    assert roll["selected"] is not None
    assert roll["selected"]["id"] == "dnssb"

    # Engine in auto mode repairs stored yandex_safe to clean unfiltered DoH and keeps dns-vpn/dns-local intact
    db_path = tmp_path / "dns_roles.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.set_setting("active_dns_id", "yandex_safe")
        st.set_setting(f"base_dns_id:{nk}", "yandex_safe")
        st.set_setting("dns_selection_mode", "auto")
        st.save_subscription("sub1", "https://example.invalid/sub", [_make_vless_node("🇩🇪 DE", "1.2.3.4", "eu").model_dump()])
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(eng.orchestrator.dns, "_probe_doh_realtime", fake_probe_doh)
    eng.trigger_apply_configs()
    sb_cfg = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    srvs = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert srvs["dns-doh"]["server"] == "185.222.222.222"
    assert srvs["dns-local"]["type"] == "local"
    assert srvs["dns-vpn"]["detour"] == "vpn-select"


def test_differential_smartdns_pool_cf_403_challenge_and_per_provider_rulesets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify _parse_http_head_meta distinguishes CF antibot 403 from geoblock 403/451
    cf_raw = (
        b"HTTP/1.1 403 Forbidden\r\n"
        b"Server: cloudflare\r\n"
        b"cf-mitigated: challenge\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<html><title>Just a moment...</title></html>"
    )
    cf_meta = _parse_http_head_meta(cf_raw)
    assert cf_meta["http_status"] == 403
    assert cf_meta["cf_challenge"] is True
    assert cf_meta["geo_block"] is False

    geo_raw = (
        b"HTTP/1.1 403 Forbidden\r\n"
        b"Server: cloudflare\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"Sorry, this service is not available in your country."
    )
    geo_meta = _parse_http_head_meta(geo_raw)
    assert geo_meta["geo_block"] is True
    assert geo_meta["cf_challenge"] is False

    # 2. Differential SmartDNS probe tests
    orch = orch_mod.DnsLayerOrchestrator()
    catalog = {s["id"]: s for s in orch.get_all_dns_servers()}

    async def fake_query_doh_pinned(domain: str, ip: str, sni: str, **_kw: Any) -> list[str]:
        if domain == "gemini.google.com" and ip == "91.107.124.176":
            return ["142.250.74.78"]  # same /24 as real Google IP -> must be rejected immediately!
        if domain == "claude.ai" and ip == "91.107.124.176":
            return ["45.90.10.10"]
        if domain == "chatgpt.com" and ip == "179.254.166.171":
            return ["48.102.233.174"]
        return []

    async def fake_probe_tcp(ip: str, port: int = 443, timeout: float = 1.8) -> TcpProbeResult:
        if ip.startswith("142.250."):
            raise AssertionError("Differential filter should reject same-/24 IP before TCP probe!")
        return TcpProbeResult(result="ok", rtt_ms=15.0, target_ip=ip)

    async def fake_tls(ip: str, port: int, sni: str, verify: bool = False, timeout: float = 2.0) -> tuple[str, float | None]:
        return "ok", 18.0

    async def fake_stall(ip: str, sni: str, **_kw: Any) -> StallProbeResult:
        if sni == "claude.ai":
            return StallProbeResult(result="ok", bytes_read=1024, http_status=403, cf_challenge=True, geo_block_detected=False)
        if sni == "chatgpt.com":
            return StallProbeResult(result="ok", bytes_read=2048, http_status=200, geo_block_detected=False)
        return StallProbeResult(result="ok", bytes_read=512, http_status=451, geo_block_detected=True)

    monkeypatch.setattr(orch_mod, "_query_doh_pinned_ip", fake_query_doh_pinned)
    monkeypatch.setattr(orch_mod, "probe_tcp", fake_probe_tcp)
    monkeypatch.setattr(orch_mod, "_single_tls_handshake", fake_tls)
    monkeypatch.setattr(orch_mod, "probe_stall", fake_stall)

    res_gemini = asyncio.run(
        orch.probe_dns_server_for_domain(
            "gemini.google.com",
            catalog["comss_dns"],
            baseline_ips={"142.250.74.14"},
            require_proxy_validation=True,
        )
    )
    assert res_gemini["ok"] is False
    assert res_gemini["proxy_valid"] is False

    res_claude = asyncio.run(
        orch.probe_dns_server_for_domain(
            "claude.ai",
            catalog["comss_dns"],
            baseline_ips={"104.18.10.10"},
            require_proxy_validation=True,
        )
    )
    assert res_claude["ok"] is True
    assert res_claude["proxy_valid"] is True

    # 3. Per-provider SmartDNS allocation + VPN escalation + rulesets + dpi_routes.tsv + sing-box check
    decisions = [
        Decision(network_key="net1", domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:comss_dns"),
        Decision(network_key="net1", domain="chatgpt.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:malw_link"),
        Decision(network_key="net1", domain="gemini.google.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
    ]
    payload = build_singbox_rulesets_payload(
        decisions,
        dns_catalog=catalog,
        smartdns_available=True,
        has_usable_vpn=True,
        routing_mode="no_vpn",
    )
    assert "claude.ai" in payload["rs-smartdns-comss_dns"][0]["domain_suffix"]
    assert "chatgpt.com" in payload["rs-smartdns-malw_link"][0]["domain_suffix"]
    assert "gemini.google.com" in payload["rs-vpn"][0]["domain_suffix"]
    assert "claude.ai" not in (payload["rs-smartdns"][0]["domain_suffix"] if payload["rs-smartdns"] else [])

    sb_cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[_make_vless_node("🇳🇱 NL", "95.179.10.10", "eu")],
        dns_catalog=catalog,
        ruleset_dir=tmp_path / "rules",
        smartdns_available=True,
        routing_mode="no_vpn",
    )
    dns_srvs = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert dns_srvs["dns-smartdns-comss_dns"]["server"] == "91.107.124.176"
    assert dns_srvs["dns-smartdns-malw_link"]["server"] == "179.254.166.171"
    rs_tags = {r["tag"] for r in sb_cfg["route"]["rule_set"]}
    assert {"rs-smartdns-comss_dns", "rs-smartdns-malw_link"} <= rs_tags
    assert {"rule_set": ["rs-smartdns-comss_dns"], "server": "dns-smartdns-comss_dns", "strategy": "ipv4_only"} in sb_cfg["dns"]["rules"]
    assert {"rule_set": ["rs-smartdns-malw_link"], "server": "dns-smartdns-malw_link", "strategy": "ipv4_only"} in sb_cfg["dns"]["rules"]

    sb_cfg_vpn = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[_make_vless_node("🇳🇱 NL", "95.179.10.10", "eu")],
        dns_catalog=catalog,
        ruleset_dir=tmp_path / "rules_vpn",
        smartdns_available=True,
    )
    assert sb_cfg_vpn["dns"]["final"] == "dns-vpn"
    assert "rs-vpn" in {r["tag"] for r in sb_cfg_vpn["route"]["rule_set"]}

    _args, _pal, routes = generate_winws2_tcp_config(
        decisions=decisions,
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
        configs_dir=tmp_path / "configs",
    )
    assert routes["claude.ai"] == 0
    assert routes["chatgpt.com"] == 0

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        sb_path = tmp_path / "sb_multi_smartdns.json"
        sb_path.write_text(json.dumps(sb_cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr
