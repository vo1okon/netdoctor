"""Stage 2 tests: 2-mode routing (VPN-first + Split-DNS vs Default-ON DPI), unified CDN registry, and layer-aware test history."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from netdoctor.clash_api import ClashApiClient
from netdoctor.config_gen import (
    DEFAULT_RULESET_TAGS,
    build_singbox_rulesets_payload,
    ensure_geosite_ru_ruleset,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.core.app_graph import SHARED_CDN_DOMAINS
from netdoctor.core.engine import DEFAULT_STRATEGIES, NetdoctorEngine
from netdoctor.core.services import (
    get_multi_tenant_cdn_suffixes,
    get_ru_direct_domains,
    is_multi_tenant_cdn_host,
)
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.storage import CURRENT_DB_VERSION, Storage, normalize_domain_etld1

_SINGBOX_EXE = Path("bin/sing-box.exe")


def _sample_vless_node(tag: str = "FI-1") -> VpnNode:
    return VpnNode(
        tag=tag,
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        region="fi",
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    )


def _sample_decisions() -> list[Decision]:
    return [
        Decision(
            network_key="AS1:home:",
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_multisplit_pos2",
            status="active",
        ),
        Decision(
            network_key="AS1:home:",
            domain="openai.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        ),
        Decision(
            network_key="AS1:home:",
            domain="unpinned-direct.example",
            protocol=Protocol.TLS,
            layer="direct",
            status="active",
        ),
    ]


def test_vpn_first_singbox_structure_and_order(tmp_path: Path) -> None:
    rs_dir = tmp_path / "rules"
    cfg_path = tmp_path / "sing-box.json"
    br = {
        "direct_processes": ["Game.exe"],
        "vpn_processes": ["Browser.exe"],
        "direct_domains": ["mycdn.example"],
        "dpi_auth_domains": ["discord.com"],
        "vpn_domains": ["patreon.com"],
    }
    cfg = generate_singbox_config(
        _sample_decisions(),
        vpn_nodes=[_sample_vless_node()],
        output_path=cfg_path,
        ruleset_dir=rs_dir,
        bundle_rules=br,
        smartdns_available=True,
        routing_mode="vpn_first",
    )

    dns_servers = {s["tag"]: s for s in cfg["dns"]["servers"]}
    assert "dns-vpn" in dns_servers
    assert dns_servers["dns-vpn"]["type"] == "https"
    assert dns_servers["dns-vpn"]["detour"] == "vpn-select"
    assert not any(tag.startswith("dns-smartdns") for tag in dns_servers)
    assert cfg["dns"]["final"] == "dns-vpn"

    dns_rules = cfg["dns"]["rules"]
    assert any(
        r.get("server") == "dns-local"
        and set(r.get("rule_set") or ()) == {"geosite-ru"}
        for r in dns_rules
    )
    assert any(
        r.get("server") == "dns-doh"
        and set(r.get("rule_set") or ()) == {"rs-direct"}
        for r in dns_rules
    )
    assert not any(
        r.get("server") == "dns-local" and "rs-direct" in (r.get("rule_set") or ())
        for r in dns_rules
    )
    assert not any(
        str(r.get("server") or "").startswith("dns-smartdns") for r in dns_rules
    )

    route_rules = cfg["route"]["rules"]
    def _idx(pred) -> int:
        for i, r in enumerate(route_rules):
            if pred(r):
                return i
        raise AssertionError("rule not found")

    i_probe = _idx(lambda r: r.get("inbound") == ["vpn-probe-in"] and r.get("outbound") == "vpn-probe")
    i_sniff = _idx(lambda r: r.get("action") == "sniff")
    i_hijack = _idx(lambda r: r.get("action") == "hijack-dns")
    i_priv = _idx(lambda r: r.get("ip_is_private") is True and r.get("outbound") == "direct")
    i_apps_dir = _idx(lambda r: r.get("rule_set") == ["rs-apps-direct"] and r.get("outbound") == "direct")
    i_apps_vpn = _idx(lambda r: r.get("rule_set") == ["rs-apps-vpn"] and r.get("outbound") == "vpn-select")
    i_ru_dir = _idx(lambda r: r.get("rule_set") == ["geosite-ru", "rs-direct"] and r.get("outbound") == "direct")
    i_quic_rej = _idx(lambda r: r.get("protocol") == "quic" and r.get("action") == "reject")
    i_ai = _idx(lambda r: r.get("rule_set") == ["rs-ai"] and r.get("outbound") == "vpn-select")
    i_rs_vpn = _idx(lambda r: r.get("rule_set") == ["rs-vpn"] and r.get("outbound") == "vpn-select")
    i_catchall = _idx(lambda r: r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select")

    assert i_probe < i_sniff < i_hijack < i_priv < i_ru_dir < i_ai < i_rs_vpn < i_apps_dir < i_apps_vpn < i_quic_rej < i_catchall
    assert route_rules[i_sniff]["timeout"] == "300ms"
    assert route_rules[i_sniff]["port"] == [53, 80, 443, 2053, 2083, 2087, 2096, 8080, 8443]
    assert cfg["route"]["final"] == "direct"

    # Only pinned DPI/direct_dpi decisions, direct_cdn clusters, and bundle direct_domains sit in rs-direct in vpn_first.
    rs_direct = json.loads((rs_dir / "rs-direct.json").read_text(encoding="utf-8"))
    rs_direct_doms = set(rs_direct["rules"][0]["domain_suffix"])
    assert {"discord.com", "mycdn.example", "steamcontent.com"}.issubset(rs_direct_doms)
    assert "unpinned-direct.example" not in rs_direct_doms


def test_geosite_ru_offline_fallback_and_singbox_check_both_modes(tmp_path: Path) -> None:
    if not _SINGBOX_EXE.is_file():
        pytest.skip("bin/sing-box.exe not available")

    # 1. VPN-first with real binary configs/rules/geosite-ru.srs (if present)
    rs_vpn = tmp_path / "rules_vpn"
    rs_vpn.mkdir()
    real_srs = Path("configs/rules/geosite-ru.srs")
    if real_srs.is_file():
        shutil.copy2(real_srs, rs_vpn / "geosite-ru.srs")
        fmt, path = ensure_geosite_ru_ruleset(rs_vpn)
        assert fmt == "binary"
        assert path.name == "geosite-ru.srs"
    else:
        fmt, path = ensure_geosite_ru_ruleset(rs_vpn)
        assert fmt == "source"
        assert path.name == "geosite-ru.json"

    cfg_vpn = tmp_path / "vpn_first.json"
    generate_singbox_config(
        _sample_decisions(),
        vpn_nodes=[_sample_vless_node()],
        output_path=cfg_vpn,
        ruleset_dir=rs_vpn,
        bundle_rules={"direct_processes": ["Game.exe"], "vpn_processes": ["Browser.exe"], "dpi_auth_domains": ["discord.com"]},
        routing_mode="vpn_first",
    )
    r1 = subprocess.run([str(_SINGBOX_EXE), "check", "-c", str(cfg_vpn)], capture_output=True, text=True)
    assert r1.returncode == 0, f"vpn_first failed: {r1.stderr}\n{r1.stdout}"
    assert r1.stderr.strip() == ""

    # 2. No-VPN with offline fallback geosite-ru.json (no .srs present)
    rs_novpn = tmp_path / "rules_novpn"
    fmt2, path2 = ensure_geosite_ru_ruleset(rs_novpn)
    assert fmt2 == "source"
    data2 = json.loads(path2.read_text(encoding="utf-8"))
    assert data2["version"] == 3
    assert {"ru", "su", "xn--p1ai"}.issubset(set(data2["rules"][0]["domain_suffix"]))

    cfg_novpn = tmp_path / "no_vpn.json"
    novpn_obj = generate_singbox_config(
        _sample_decisions(),
        vpn_nodes=[],
        output_path=cfg_novpn,
        ruleset_dir=rs_novpn,
        smartdns_available=True,
        routing_mode="no_vpn",
    )
    assert novpn_obj["dns"]["final"] == "dns-doh"
    assert {"rule_set": ["geosite-ru", "rs-direct"], "server": "dns-local"} in novpn_obj["dns"]["rules"]
    assert not any(r.get("protocol") == ["tls", "http", "quic"] for r in novpn_obj["route"]["rules"])
    r2 = subprocess.run([str(_SINGBOX_EXE), "check", "-c", str(cfg_novpn)], capture_output=True, text=True)
    assert r2.returncode == 0, f"no_vpn failed: {r2.stderr}\n{r2.stdout}"
    assert r2.stderr.strip() == ""


def test_no_vpn_default_on_dpi_strategy1_and_compact_ru_exclusions(tmp_path: Path) -> None:
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    decs = _sample_decisions()
    cfg_dir = tmp_path / "cfg"
    args_novpn, palette_idx, routes = generate_winws2_tcp_config(
        decisions=decs,
        strategies=strategies,
        lists_dir=tmp_path / "lists",
        configs_dir=cfg_dir,
        vpn_server_ips=["198.51.100.10"],
        exclude_domains=["vpn.example.org"],
        isp_best_tls="tls_multisplit_pos2",
        default_on_dpi=True,
    )
    assert "--lua-desync=pass:strategy=1" not in args_novpn
    assert palette_idx["tls_multisplit_pos2"] == 1
    assert any(":strategy=1" in tok and "pass" not in tok for tok in args_novpn)

    tsv_lines = [
        ln for ln in (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii").splitlines() if "\t" in ln
    ]
    assert len(tsv_lines) < 500
    assert routes["ru"] == 0
    assert routes["su"] == 0
    assert routes["xn--p1ai"] == 0
    assert routes["sberbank.ru"] == 0
    assert routes["gosuslugi.ru"] == 0
    assert routes["vk.com"] == 0
    assert routes["vpn.example.org"] == 0

    # Mode «С VPN» keeps pass on strategy=1.
    args_vpn, palette_vpn, _ = generate_winws2_tcp_config(
        decisions=decs,
        strategies=strategies,
        lists_dir=tmp_path / "lists_vpn",
        configs_dir=tmp_path / "cfg_vpn",
        default_on_dpi=False,
    )
    assert "--lua-desync=pass:strategy=1" in args_vpn
    assert all(v >= 2 for v in palette_vpn.values())


def test_smartdns_skipped_in_vpn_first_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "nd.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(tmp_path / "nd.db")
    try:
        st.save_subscription("sub1", "vless://test", [_sample_vless_node().model_dump()])
        st.set_setting("stack_mode", "hybrid")
    finally:
        st.close()

    called = False

    async def _boom(**_kwargs):
        nonlocal called
        called = True
        return {"ok": True}

    monkeypatch.setattr(eng.orchestrator.dns, "validate_and_select_smartdns", _boom)
    res = eng.check_and_failover_smartdns_sync(force=True)
    assert res["checked"] is False
    assert res["skipped"] == "vpn_first_mode"
    assert called is False


def test_clash_api_flushes_dns_only_on_vpn_select(monkeypatch: pytest.MonkeyPatch) -> None:
    flushes: list[int] = []
    monkeypatch.setattr("netdoctor.clash_api._flush_windows_dns_cache_quiet", lambda: flushes.append(1))
    client = ClashApiClient("127.0.0.1:19090", flush_dns_on_switch=True)
    fake_http = MagicMock()
    fake_http.put.return_value = MagicMock(status_code=204)
    fake_http.is_closed = False
    client._sync_client = fake_http

    assert client.select_outbound_sync("vpn-probe", "FI-1") is True
    assert flushes == []
    assert client.select_outbound_sync("vpn-select", "FI-1") is True
    assert flushes == [1]


def test_unified_cdn_registry_and_no_split_removed(tmp_path: Path) -> None:
    suffixes = get_multi_tenant_cdn_suffixes()
    assert {"googleapis.com", "cloudfront.net", "amazonaws.com", "akamaitechnologies.com", "gstatic.com", "fastly.net"}.issubset(suffixes)
    assert suffixes.issubset(SHARED_CDN_DOMAINS)
    assert is_multi_tenant_cdn_host("d111111abcdef8.cloudfront.net") is True
    assert is_multi_tenant_cdn_host("fonts.gstatic.com") is True
    assert normalize_domain_etld1("fonts.gstatic.com") == "fonts.gstatic.com"
    assert normalize_domain_etld1("d111111abcdef8.cloudfront.net") == "d111111abcdef8.cloudfront.net"
    assert "ru" in get_ru_direct_domains()

    import netdoctor.core.services as services_mod
    assert not hasattr(services_mod, "is_no_split_cluster_domain")
    assert "no_split:" not in Path("configs/services.yaml").read_text(encoding="utf-8")

    # Unpinned dpi decision does NOT enter rs-direct in vpn_first; pinned dpi does.
    decs = [
        Decision(network_key="AS1:home:", domain="discord.gg", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        Decision(network_key="AS1:home:", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2", pinned=True),
    ]
    payload = build_singbox_rulesets_payload(decs, routing_mode="vpn_first")
    assert "rs-apps-direct" in DEFAULT_RULESET_TAGS
    assert "rs-apps-vpn" in DEFAULT_RULESET_TAGS
    assert "rs-direct" in DEFAULT_RULESET_TAGS
    assert "discord.com" in payload["rs-direct"][0]["domain_suffix"]
    assert "discord.com" not in payload["rs-vpn"][0]["domain_suffix"]


def test_domain_tests_layer_migration_and_filtered_stats(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v13.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE domain_tests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network_key TEXT NOT NULL,
            domain TEXT NOT NULL,
            service_group TEXT NOT NULL DEFAULT '',
            preset_id TEXT NOT NULL DEFAULT '',
            strategy_id TEXT NOT NULL DEFAULT '',
            ok INTEGER NOT NULL,
            status_code INTEGER,
            latency_ms REAL,
            stage TEXT NOT NULL DEFAULT 'https',
            error TEXT NOT NULL DEFAULT '',
            tested_at TEXT NOT NULL
        );
        INSERT INTO domain_tests (network_key, domain, ok, latency_ms, stage, tested_at)
        VALUES ('AS1:home:', 'example.com', 0, 500.0, 'https', '2026-01-01T00:00:00+00:00');
        PRAGMA user_version = 13;
        """
    )
    conn.commit()
    conn.close()

    st = Storage(db_path)
    try:
        assert st.get_schema_version() == CURRENT_DB_VERSION
        cols = {str(r["name"]) for r in st.conn.execute("PRAGMA table_info(domain_tests)").fetchall()}
        assert "layer" in cols
        # Existing legacy row preserved.
        old_rows = st.conn.execute("SELECT domain, ok, layer FROM domain_tests").fetchall()
        assert len(old_rows) == 1
        assert old_rows[0]["domain"] == "example.com"
        assert old_rows[0]["layer"] == ""

        # Record failed DPI run and passing VPN run.
        st.record_domain_test("AS1:home:", "example.com", ok=False, layer="dpi", latency_ms=900.0)
        st.record_domain_test("AS1:home:", "example.com", ok=True, layer="vpn", latency_ms=120.0)

        vpn_stats = st.get_domain_test_stats("AS1:home:", domain_layers={"example.com": "vpn"})
        assert vpn_stats["example.com"]["total_runs"] == 1
        assert vpn_stats["example.com"]["success_rate"] == 100.0
        assert vpn_stats["example.com"]["last_layer"] == "vpn"

        dpi_stats = st.get_domain_test_stats("AS1:home:", domain_layers={"example.com": "dpi"})
        assert dpi_stats["example.com"]["total_runs"] == 1
        assert dpi_stats["example.com"]["success_rate"] == 0.0
        assert dpi_stats["example.com"]["last_layer"] == "dpi"

        # Switching to direct (no tests yet on direct) must not show stale dpi/vpn rate.
        direct_stats = st.get_domain_test_stats("AS1:home:", domain_layers={"example.com": "direct"})
        assert "example.com" not in direct_stats
    finally:
        st.close()
