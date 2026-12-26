"""Comprehensive tests for Netdoctor v0.6.0 core architecture (GeoRegion, PolicyEngine, StrategyRanker, Hygiene)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.core.geo_region import BUILTIN_GEOIP_RU_PATH, GeoRegionManager, is_valid_geoip_srs
from netdoctor.core.policy_engine import BROWSER_PROCESS_NAMES, PolicyEngine
from netdoctor.core.services import (
    BUILTIN_CATALOG_VERSION,
    get_direct_cdn_domains,
    get_geo_vpn_domains,
    get_service_specs,
    is_service_active_for_country,
    load_service_catalog,
)
from netdoctor.core.strategy_ranker import StrategyRanker
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.orchestrators import parse_windows_hosts_file
from netdoctor.storage import Storage

REPO_ROOT = Path(__file__).resolve().parents[1]
SING_BOX_EXE = REPO_ROOT / "bin" / "sing-box.exe"


def _make_vpn_node(tag: str = "node-nl-1") -> VpnNode:
    return VpnNode(
        tag=tag,
        protocol="shadowsocks",
        server="203.0.113.10",
        server_port=443,
        raw_outbound={
            "type": "shadowsocks",
            "tag": tag,
            "server": "203.0.113.10",
            "server_port": 443,
            "method": "2022-blake3-aes-128-gcm",
            "password": "MDEyMzQ1Njc4OWFiY2RlZg==",
        },
    )


def _rule_index(rules: list[dict], predicate) -> int:
    for idx, r in enumerate(rules):
        if predicate(r):
            return idx
    return -1


# ---------------------------------------------------------------- GeoRegion & regions


def test_bundled_geoip_ru_srs_valid_and_passes_singbox_check(tmp_path: Path) -> None:
    assert BUILTIN_GEOIP_RU_PATH.is_file()
    assert is_valid_geoip_srs(BUILTIN_GEOIP_RU_PATH)
    data = BUILTIN_GEOIP_RU_PATH.read_bytes()
    assert len(data) > 64 and data[:3] == b"SRS"

    rules_dir = tmp_path / "rules"
    mgr = GeoRegionManager(rules_dir=rules_dir)
    deployed = mgr.get_valid_geoip_srs_path("ru")
    assert deployed is not None and deployed.is_file()
    assert is_valid_geoip_srs(deployed)

    cfg_path = tmp_path / "sing-box.json"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_vpn_node()],
        output_path=cfg_path,
        enable_tun=False,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        country_cc="ru",
        geoip_local_srs_path=deployed,
        local_country_action="direct",
    )
    rs_tags = {rs["tag"]: rs for rs in cfg["route"]["rule_set"]}
    assert "geoip-local" in rs_tags
    assert rs_tags["geoip-local"]["type"] == "local"
    assert rs_tags["geoip-local"]["format"] == "binary"
    assert rs_tags["geoip-local"]["path"] == str(deployed)

    if SING_BOX_EXE.is_file():
        res = subprocess.run([str(SING_BOX_EXE), "check", "-c", str(cfg_path)], capture_output=True, text=True)
        assert res.returncode == 0, f"sing-box check failed: {res.stderr or res.stdout}"


def test_missing_geoip_zz_srs_omitted_and_passes_singbox_check(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    mgr = GeoRegionManager(rules_dir=rules_dir)
    assert mgr.get_valid_geoip_srs_path("zz") is None

    cfg_path = tmp_path / "sing-box-zz.json"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_vpn_node()],
        output_path=cfg_path,
        enable_tun=False,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        country_cc="zz",
        geoip_local_srs_path=rules_dir / "geoip-zz.srs",
        local_country_action="direct",
    )
    rs_tags = {rs["tag"] for rs in cfg["route"]["rule_set"]}
    assert "geoip-local" not in rs_tags
    assert "geosite-ru" not in rs_tags
    assert all(rs["type"] == "local" for rs in cfg["route"]["rule_set"])

    if SING_BOX_EXE.is_file():
        res = subprocess.run([str(SING_BOX_EXE), "check", "-c", str(cfg_path)], capture_output=True, text=True)
        assert res.returncode == 0, f"sing-box check failed: {res.stderr or res.stdout}"


def test_services_catalog_v3_regions_spotify_vs_steam_cdn() -> None:
    cat = load_service_catalog()
    assert cat["catalog_version"] >= 3
    assert BUILTIN_CATALOG_VERSION >= 3
    assert cat["catalog_version"] == BUILTIN_CATALOG_VERSION

    specs = {s.id: s for s in get_service_specs()}
    assert specs["steam_cdn"].regions == ("*",)
    assert "RU" in specs["spotify"].regions
    assert is_service_active_for_country(specs["steam_cdn"], "ru")
    assert is_service_active_for_country(specs["steam_cdn"], "kz")
    assert is_service_active_for_country(specs["spotify"], "ru")
    assert not is_service_active_for_country(specs["spotify"], "kz")

    assert "spotify.com" in get_geo_vpn_domains(country_cc="ru")
    assert "spotify.com" not in get_geo_vpn_domains(country_cc="kz")
    assert "steamcontent.com" in get_direct_cdn_domains(country_cc="ru")
    assert "steamcontent.com" in get_direct_cdn_domains(country_cc="kz")

    ru_payload = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="ru")
    kz_payload = build_singbox_rulesets_payload([], has_usable_vpn=True, routing_mode="vpn_first", country_cc="kz")
    ru_vpn = {d for r in ru_payload["rs-vpn"] for d in r.get("domain_suffix", ())}
    kz_vpn = {d for r in kz_payload["rs-vpn"] for d in r.get("domain_suffix", ())}
    ru_direct = {d for r in ru_payload["rs-direct"] for d in r.get("domain_suffix", ())}
    kz_direct = {d for r in kz_payload["rs-direct"] for d in r.get("domain_suffix", ())}

    assert "spotify.com" in ru_vpn
    assert "spotify.com" not in kz_vpn
    assert "steamcontent.com" in ru_direct
    assert "steamcontent.com" in kz_direct


def test_singbox_rule_ordering_geoip_local_and_local_tld_dns(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    mgr = GeoRegionManager(rules_dir=rules_dir)
    srs = mgr.get_valid_geoip_srs_path("ru")
    assert srs is not None

    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_vpn_node()],
        output_path=tmp_path / "sb.json",
        enable_tun=False,
        ruleset_dir=rules_dir,
        write_rulesets=True,
        routing_mode="vpn_first",
        country_cc="ru",
        geoip_local_srs_path=srs,
        local_country_action="direct",
    )
    route_rules = cfg["route"]["rules"]
    idx_apps_direct = _rule_index(route_rules, lambda r: "rs-apps-direct" in (r.get("rule_set") or ()))
    idx_quic = _rule_index(route_rules, lambda r: "rs-quic-reject" in (r.get("rule_set") or ()))
    idx_apps_vpn = _rule_index(route_rules, lambda r: "rs-apps-vpn" in (r.get("rule_set") or ()))
    idx_ai = _rule_index(route_rules, lambda r: "rs-ai" in (r.get("rule_set") or ()))
    idx_vpn = _rule_index(route_rules, lambda r: "rs-vpn" in (r.get("rule_set") or ()))
    idx_geoip = _rule_index(route_rules, lambda r: "geoip-local" in (r.get("rule_set") or ()))

    assert 0 <= idx_apps_direct < idx_quic < idx_apps_vpn
    assert idx_ai >= 0 and idx_vpn >= 0 and idx_geoip >= 0
    assert idx_geoip > idx_ai
    assert idx_geoip > idx_vpn

    dns_rules = cfg["dns"]["rules"]
    idx_dns_doh = _rule_index(dns_rules, lambda r: "rs-doh" in (r.get("rule_set") or ()))
    idx_dns_vpn = _rule_index(dns_rules, lambda r: "rs-vpn" in (r.get("rule_set") or ()))
    idx_dns_ru = _rule_index(dns_rules, lambda r: ".ru" in (r.get("domain_suffix") or ()))
    assert idx_dns_doh >= 0 and idx_dns_vpn >= 0 and idx_dns_ru >= 0
    assert idx_dns_ru > idx_dns_doh
    assert idx_dns_ru > idx_dns_vpn


# ---------------------------------------------------------------- PolicyEngine & effective layer


def test_policy_engine_migration_precedence_and_dpi_overlay(tmp_path: Path) -> None:
    db = tmp_path / "pol.db"
    st = Storage(db)
    nk = st.upsert_network(NetworkFingerprint(asn=12345, kind=NetworkKind.HOME, isp="TestISP"))
    st.save_decision(
        Decision(
            network_key=nk,
            domain="example.org",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_hostfakesplit_ozon",
            pinned=True,
        )
    )
    st.upsert_app(r"C:\Program Files\Google\Chrome\Application\chrome.exe", route_mode="vpn")
    st.conn.execute("DELETE FROM routing_policies")
    st.conn.commit()

    # First migration imports legacy rows; second call is a strict no-op.
    inserted_first = st.migrate_legacy_policies_if_empty()
    inserted_second = st.migrate_legacy_policies_if_empty()
    assert inserted_first >= 3
    assert inserted_second == 0

    pe = PolicyEngine(st)
    dom_pols = pe.list_policies(scope="domain", source="user")
    assert any(p.target == "example.org" and p.action == "dpi" for p in dom_pols)

    app_pols = pe.list_policies(scope="app", source="user")
    chrome = next(p for p in app_pols if p.target == "chrome.exe")
    assert chrome.action == "vpn"
    assert chrome.meta.get("yield_to_domain") is True
    assert "chrome.exe" in BROWSER_PROCESS_NAMES

    # Precedence: user:domain > user:service > adaptive > catalog > country:local > default
    pe.upsert_policy("service", "spotify", "direct", source="user")
    pe.upsert_policy("domain", "open.spotify.com", "vpn", source="user")
    pe.upsert_policy("domain", "adaptive-site.net", "dpi", source="adaptive")

    assert pe.resolve_effective_route("open.spotify.com", country_cc="ru").policy_scope == "user:domain"
    assert pe.resolve_effective_route("api.spotify.com", country_cc="ru").policy_scope == "user:service"
    assert pe.resolve_effective_route("adaptive-site.net", country_cc="ru").policy_scope == "adaptive"
    assert pe.resolve_effective_route("steamcontent.com", country_cc="kz").policy_scope == "catalog:service"
    assert pe.resolve_effective_route("random.kz", country_cc="kz").policy_scope == "country:local"
    assert pe.resolve_effective_route("random.kz", country_cc="kz").layer == "direct"
    # Browser yields to specific domain/service/country rule
    assert pe.resolve_effective_route("random.kz", process_name="chrome.exe", country_cc="kz").layer == "direct"
    assert pe.resolve_effective_route("unlisted.com", country_cc="ru").policy_scope == "default"

    # Effective layer DPI overlay: direct + active dpi_routes.tsv slot (>0) => layer="dpi"
    eff = pe.resolve_effective_route(
        "rr1---sn.googlevideo.com",
        process_name="chrome.exe",
        active_dpi_routes={"googlevideo.com": 3},
        singbox_outbound="direct",
        strategy_palette={3: "tls_hostfakesplit_ozon"},
    )
    assert eff.layer == "dpi"
    assert eff.strategy_id == "tls_hostfakesplit_ozon"
    st.close()


# ---------------------------------------------------------------- StrategyRanker (EWMA/Bayes)


def test_strategy_ranker_cold_start_learning_cooldown_and_non_dpi(tmp_path: Path) -> None:
    st = Storage(tmp_path / "ranker.db")
    ranker = StrategyRanker(st)
    prior = ["ru_default_1", "ru_default_2", "alt_kz_winner", "alt_other"]

    # Empty DB strictly preserves prior_order
    assert ranker.rank_candidates("net_kz", "video", prior, prior) == prior

    # 3 wins on alt strategy overtake the untouched default RU prior
    for _ in range(3):
        assert ranker.record_outcome("net_kz", "video", "alt_kz_winner", True, ttfb_ms=120.0, now=1000.0)
    ranked = ranker.rank_candidates("net_kz", "video", prior, prior, now=1001.0)
    assert ranked[0] == "alt_kz_winner"

    # Non-DPI failure (http_404 / SSLCertVerificationError) must NOT penalize strategy
    assert not ranker.record_outcome(
        "net_kz", "video", "alt_kz_winner", False, stage="http_404", error="bad_status_404", now=1002.0
    )
    assert not ranker.record_outcome(
        "net_kz", "video", "alt_kz_winner", False, stage="tls", error="SSLCertVerificationError: cert", now=1003.0
    )
    assert ranker.rank_candidates("net_kz", "video", prior, prior, now=1004.0)[0] == "alt_kz_winner"

    # 2 consecutive real DPI fails trigger cooldown and drop to tail
    assert ranker.record_outcome("net_kz", "video", "ru_default_1", False, stage="tls", error="timeout", now=2000.0)
    assert ranker.record_outcome("net_kz", "video", "ru_default_1", False, stage="tls", error="rst", now=2001.0)
    ranked_after_cd = ranker.rank_candidates("net_kz", "video", prior, prior, now=2010.0)
    assert ranked_after_cd[-1] == "ru_default_1"
    st.close()


# ---------------------------------------------------------------- Hygiene: hosts sinkhole & DNS flush


def test_hosts_sinkhole_filtered_from_singbox_and_dpi_routes(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text(
        "\ufeff# Adobe sinkhole\n"
        "0.0.0.0 04jkjo2db5.adobestats.io\n"
        "127.0.0.1 telemetry.adobe.io\n"
        "::1 ipv6sink.adobe.io\n"
        ":: v6unspec.adobe.io\n"
        "198.51.100.42 legit-proxy-host.example\n",
        encoding="utf-8",
    )
    parsed = parse_windows_hosts_file(hosts_file)
    assert "04jkjo2db5.adobestats.io" not in parsed["domains"]
    assert "telemetry.adobe.io" not in parsed["domains"]
    assert "ipv6sink.adobe.io" not in parsed["domains"]
    assert "v6unspec.adobe.io" not in parsed["domains"]
    assert "legit-proxy-host.example" in parsed["domains"]

    rules_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        output_path=tmp_path / "sb.json",
        bypass_domains=parsed["domains"],
        enable_tun=False,
        ruleset_dir=rules_dir,
        write_rulesets=True,
    )
    sb_text = json.dumps(cfg)
    assert "adobestats.io" not in sb_text
    assert "telemetry.adobe.io" not in sb_text

    generate_winws2_tcp_config(
        decisions=[],
        strategies={},
        lists_dir=tmp_path / "lists",
        exclude_domains=parsed["domains"],
        configs_dir=tmp_path,
    )
    tsv_path = tmp_path / "dpi_routes.tsv"
    if tsv_path.is_file():
        tsv_text = tsv_path.read_text(encoding="utf-8", errors="ignore")
        assert "adobestats.io" not in tsv_text
        assert "telemetry.adobe.io" not in tsv_text


def test_flush_windows_dns_cache_invoked_on_policy_change(tmp_path: Path) -> None:
    st = Storage(tmp_path / "flush.db")
    pe = PolicyEngine(st)
    with patch("netdoctor.core.policy_engine.flush_windows_dns_cache") as mock_flush:
        pe.upsert_policy("domain", "example.com", "direct", source="user")
        assert mock_flush.call_count == 1
        pe.delete_policy("domain", "example.com", source="user")
        assert mock_flush.call_count == 2
        # Adaptive writes must not spam OS DNS flush
        pe.upsert_policy("domain", "auto.example.com", "dpi", source="adaptive")
        assert mock_flush.call_count == 2
    st.close()


# ---------------------------------------------------------------- v0.6.1 hotfix regressions


def test_engine_apply_configs_includes_geoip_local_and_passes_singbox_check(tmp_path: Path) -> None:
    import threading
    import time

    from netdoctor.core.engine import NetdoctorEngine

    db_path = tmp_path / "netdoctor.db"
    cfg_dir = tmp_path / "configs"
    lists_dir = tmp_path / "lists"
    logs_dir = tmp_path / "logs"
    net_key = "AS8402:home:test"

    engine = NetdoctorEngine(
        db_path=db_path,
        configs_dir=cfg_dir,
        lists_dir=lists_dir,
        logs_dir=logs_dir,
        bin_dir=REPO_ROOT / "bin",
    )
    try:
        st = Storage(db_path)
        try:
            st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="TestISP"))
            st.set_setting(
                f"direct_country_cache:{net_key}",
                json.dumps({"cc": "ru", "ts": time.time()}),
            )
        finally:
            st.close()

        with patch.object(engine, "_resolve_network_info", return_value=(net_key, "TestISP", 8402, "home")):
            applied = engine.trigger_apply_configs()
            assert applied.get("singbox_valid") is True, applied.get("singbox_check_error")
            sb_path = cfg_dir / "sing-box.json"
            assert sb_path.is_file()
            sb_cfg = json.loads(sb_path.read_text(encoding="utf-8"))
            rs_tags = {rs["tag"]: rs for rs in sb_cfg["route"]["rule_set"]}
            assert "geoip-local" in rs_tags
            assert rs_tags["geoip-local"]["type"] == "local"
            assert is_valid_geoip_srs(rs_tags["geoip-local"]["path"])
            assert any("geoip-local" in (r.get("rule_set") or ()) for r in sb_cfg["route"]["rules"])

            if SING_BOX_EXE.is_file():
                res = subprocess.run([str(SING_BOX_EXE), "check", "-c", str(sb_path)], capture_output=True, text=True)
                assert res.returncode == 0, f"sing-box check failed: {res.stderr or res.stdout}"

            # Cold-start auto-detection: clear cache, trigger_apply_configs schedules background detection
            # which populates cache and regenerates sing-box.json with geoip-local.
            st2 = Storage(db_path)
            try:
                st2.conn.execute("DELETE FROM settings WHERE key = ?", (f"direct_country_cache:{net_key}",))
                st2.conn.commit()
            finally:
                st2.close()

            reapplied_evt = threading.Event()
            orig_on_detected = engine.geo_region.on_country_detected

            def _wrapped_detected(nk: str, cc: str) -> None:
                if orig_on_detected is not None:
                    orig_on_detected(nk, cc)
                reapplied_evt.set()

            engine.geo_region.on_country_detected = _wrapped_detected

            async def _fake_detect(nk: str, *, storage=None, force: bool = False, timeout: float = 3.0, now=None):
                if storage is not None:
                    engine.geo_region._write_country_cache(storage, nk, "ru")
                return "ru"

            with patch.object(engine.geo_region, "detect_direct_country", side_effect=_fake_detect):
                engine.trigger_apply_configs()
                assert reapplied_evt.wait(timeout=5.0), "Background country detection did not fire callback"

            sb_cfg_after = json.loads(sb_path.read_text(encoding="utf-8"))
            rs_tags_after = {rs["tag"] for rs in sb_cfg_after["route"]["rule_set"]}
            assert "geoip-local" in rs_tags_after
    finally:
        engine._shutting_down = True


def test_ewma_normalization_in_storage_and_ranker(tmp_path: Path) -> None:
    db_path = tmp_path / "ewma.db"
    st = Storage(db_path)
    st.conn.execute(
        """
        INSERT INTO strategy_stats (
            network_key, strategy_family, strategy_id,
            ewma_wins, ewma_fails, consecutive_fails,
            ewma_ttfb_ms, cooldown_until, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("net1", "general", "bloated_strat", 162.0, 14.0, 0, None, 0.0, "2026-12-25T00:00:00+03:00"),
    )
    st.conn.commit()
    st.close()

    # Reopen Storage to trigger idempotent init cleanup
    st2 = Storage(db_path)
    try:
        row = st2.conn.execute(
            "SELECT ewma_wins, ewma_fails FROM strategy_stats WHERE strategy_id = 'bloated_strat'"
        ).fetchone()
        assert row is not None
        ew_w = float(row["ewma_wins"])
        ew_f = float(row["ewma_fails"])
        assert ew_w + ew_f <= 6.0 + 1e-9
        assert abs((ew_w / (ew_w + ew_f)) - (162.0 / 176.0)) < 1e-6

        # Also simulate an unnormalized bloated row directly when calling StrategyRanker
        st2.conn.execute(
            """
            INSERT INTO strategy_stats (
                network_key, strategy_family, strategy_id,
                ewma_wins, ewma_fails, consecutive_fails,
                ewma_ttfb_ms, cooldown_until, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("net2", "general", "bloated_live", 162.0, 14.0, 0, None, 0.0, "2026-12-25T00:00:00+03:00"),
        )
        st2.conn.commit()

        ranker = StrategyRanker(st2)
        assert ranker.record_outcome("net2", "general", "fresh_alt", True, ttfb_ms=100.0, now=1000.0)
        assert ranker.record_outcome("net2", "general", "fresh_alt", True, ttfb_ms=100.0, now=1001.0)
        assert ranker.record_outcome("net2", "general", "bloated_live", False, stage="tls", error="rst", now=1002.0)
        assert ranker.record_outcome("net2", "general", "bloated_live", False, stage="tls", error="timeout", now=1003.0)

        live_row = st2.conn.execute(
            "SELECT ewma_wins, ewma_fails FROM strategy_stats WHERE network_key = 'net2' AND strategy_id = 'bloated_live'"
        ).fetchone()
        assert float(live_row["ewma_wins"]) + float(live_row["ewma_fails"]) <= 6.0 + 1e-9
        # Even after cooldown expires, bloated_live should have dropped sharply and sit behind fresh_alt
        ranked_during_cd = ranker.rank_candidates("net2", "general", ["bloated_live", "fresh_alt"], now=1010.0)
        assert ranked_during_cd == ["fresh_alt", "bloated_live"]
        ranked_after_cd = ranker.rank_candidates("net2", "general", ["bloated_live", "fresh_alt"], now=5000.0)
        assert ranked_after_cd == ["fresh_alt", "bloated_live"]
    finally:
        st2.close()


def test_active_connection_displays_dpi_for_direct_outbound_with_dpi_routes(tmp_path: Path) -> None:
    from netdoctor.core.engine import NetdoctorEngine
    from netdoctor.gui import format_connection_route_display

    assert (
        format_connection_route_display(
            {
                "outbound": "direct",
                "route_display": "direct",
                "effective_layer": "dpi",
                "strategy_id": "tls_hostfakesplit_ozon",
            }
        )
        == "dpi"
    )
    assert (
        format_connection_route_display(
            {
                "outbound": "vpn-select",
                "route_display": "vpn-select (NL-1)",
                "effective_layer": "vpn",
            }
        )
        == "vpn-select (NL-1)"
    )

    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "dpi_routes.tsv").write_text("googlevideo.com\t1\n", encoding="ascii")

    engine = NetdoctorEngine(
        db_path=tmp_path / "conns.db",
        configs_dir=cfg_dir,
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=REPO_ROOT / "bin",
    )
    engine._dpi_palette_index = {"tls_hostfakesplit_ozon": 1}
    mock_active = [
        {
            "process": "chrome.exe",
            "domain": "rr1---sn.googlevideo.com",
            "matched_domain": "googlevideo.com",
            "remote": "142.250.74.14:443",
            "protocol": "tls",
            "socket_status": "ESTABLISHED",
            "layer": "direct",
            "route_display": "direct",
            "outbound": "direct",
            "health": "direct",
            "strategy_id": "",
        }
    ]
    with (
        patch.object(engine, "_collect_processes_state", return_value={}),
        patch.object(engine, "_resolve_network_info", return_value=("net1", "TestISP", 1234, "home")),
        patch.object(engine.orchestrator.monitor, "scan_active_connections", return_value=mock_active),
    ):
        snap = engine.get_connections_snapshot(include_live=True)
    conns = snap["active_connections"]
    assert len(conns) == 1
    conn = conns[0]
    assert conn["effective_layer"] == "dpi"
    assert conn["route_display"] == "dpi"
    assert conn["health"] == "protected"
    assert conn["strategy_id"] == "tls_hostfakesplit_ozon"
    assert format_connection_route_display(conn) == "dpi"
