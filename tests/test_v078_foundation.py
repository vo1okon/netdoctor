"""Tests for Step 1 foundation fixes (v0.7.8):
- Canonical domain_utils (is_ip_address, normalize_host, extract_etld1, lookup_dpi_slot, LAYER_RU_MAP)
- Exact slot==0 short-circuiting mirroring Lua _lookup_route()
- No companion expansion for targeted auto_demotion/offloaded subdomains (Reddit)
- Honest DPI strategy in active connections (no stale auto_demotion)
- Reusable thread-safe Storage cache in NetdoctorEngine + migrations (fresh & legacy DB)
- Clean calibration seeding (no geo cluster seeding in vpn_first, preserve_subdomain + source='calibration')
- Honest last_seen_at in /api/v1/monitor/sites for calibration rows without traffic
"""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from netdoctor.api.routes_expert import _list_monitor_connections, _list_monitor_sites
from netdoctor.clash_api import classify_clash_connection
from netdoctor.config_gen import _collect_singbox_domain_buckets, generate_winws2_tcp_config
from netdoctor.core import calibration as cal_mod
from netdoctor.core.domain_utils import (
    LAYER_RU_MAP,
    extract_etld1,
    is_ip_address,
    lookup_dpi_slot,
    lookup_dpi_slot_match,
    normalize_host,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.policy_engine import PolicyEngine, _match_dpi_slot
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VerdictClass,
    VpnNode,
)
from netdoctor.orchestrators import MasterRoutingOrchestrator
from netdoctor.storage import CURRENT_DB_VERSION, Storage


def test_domain_utils_canonical_helpers() -> None:
    assert is_ip_address("1.2.3.4") is True
    assert is_ip_address("[2001:db8::1]") is True
    assert is_ip_address("example.com") is False
    assert is_ip_address("") is False

    assert normalize_host("  WWW.Reddit.COM. ") == "www.reddit.com"
    assert extract_etld1("external-preview.redd.it") == "redd.it"
    assert extract_etld1("sub.domain.co.uk") == "domain.co.uk"
    assert extract_etld1("1.1.1.1") == "1.1.1.1"
    assert set(LAYER_RU_MAP.keys()) == {"direct", "dpi", "dns", "vpn", "ai"}


def test_lookup_dpi_slot_stops_immediately_on_zero() -> None:
    dpi_map = {
        "www.reddit.com": 0,
        "reddit.com": 2,
    }
    assert lookup_dpi_slot_match("www.reddit.com", dpi_map) == ("www.reddit.com", 0)
    assert lookup_dpi_slot("www.reddit.com", dpi_map) == 0
    assert lookup_dpi_slot("a.www.reddit.com", dpi_map) == 0
    assert lookup_dpi_slot("old.reddit.com", dpi_map) == 2
    assert lookup_dpi_slot("example.com", dpi_map) is None

    # PolicyEngine _match_dpi_slot must mirror Lua (return slot 0 immediately)
    assert _match_dpi_slot("www.reddit.com", dpi_map) == ("www.reddit.com", 0)
    assert _match_dpi_slot("old.reddit.com", dpi_map) == ("reddit.com", 2)

    # classify_clash_connection must treat slot==0 as direct, NOT dpi
    conn_www = {"chains": ["direct"], "rule": "final", "metadata": {"host": "www.reddit.com"}}
    layer_www, _ = classify_clash_connection(conn_www, dpi_routes_map=dpi_map)
    assert layer_www == "direct"

    # Also works when a mapping is passed via backward-compatible dpi_domains param
    layer_www_compat, _ = classify_clash_connection(conn_www, dpi_domains=dpi_map)  # type: ignore[arg-type]
    assert layer_www_compat == "direct"

    conn_old = {"chains": ["direct"], "rule": "final", "metadata": {"host": "old.reddit.com"}}
    layer_old, _ = classify_clash_connection(conn_old, dpi_routes_map=dpi_map)
    assert layer_old == "dpi"

    # PolicyEngine.resolve_effective_route must NOT apply DPI overlay when slot==0
    st = Storage(":memory:")
    try:
        pe = PolicyEngine(st)
        eff_www = pe.resolve_effective_route(
            "www.reddit.com",
            active_dpi_routes=dpi_map,
            network_key="AS1:home:default",
            singbox_outbound="direct",
            strategy_palette={2: "tls_alt1"},
        )
        assert eff_www.layer == "direct"

        eff_old = pe.resolve_effective_route(
            "old.reddit.com",
            active_dpi_routes=dpi_map,
            network_key="AS1:home:default",
            singbox_outbound="direct",
            strategy_palette={2: "tls_alt1"},
        )
        assert eff_old.layer == "dpi"
        assert eff_old.strategy_id == "tls_alt1"
    finally:
        st.close()


def test_auto_demotion_does_not_expand_reddit_companions(tmp_path: Path) -> None:
    nk = "AS1:home:default"
    strat_id = "tls_alt1_199_fake_fakedsplit"
    strat = Strategy(
        id=strat_id,
        family="fake_fakedsplit",
        protocol=Protocol.TLS,
        tier=1,
        args_template=["--lua-desync=fake:blob=fake_default_tls"],
        description="test tls",
    )
    demoted_dec = Decision(
        network_key=nk,
        domain="external-preview.redd.it",
        protocol=Protocol.TLS,
        layer="dpi",
        strategy_id=strat_id,
        status="offloaded",
        pinned=False,
        source="auto_demotion",
    )

    lists_dir = tmp_path / "lists"
    cfg_dir = tmp_path / "configs"
    generate_winws2_tcp_config(
        decisions=[demoted_dec],
        strategies={strat_id: strat},
        lists_dir=lists_dir,
        configs_dir=cfg_dir,
        bin_dir=tmp_path / "bin",
        default_on_dpi=False,
    )
    tsv_text = (cfg_dir / "dpi_routes.tsv").read_text(encoding="utf-8")
    tsv_hosts = {
        line.split("\t", 1)[0].strip().lower()
        for line in tsv_text.splitlines()
        if line.strip() and not line.startswith("#")
    }
    assert "external-preview.redd.it" in tsv_hosts
    assert "v.redd.it" not in tsv_hosts
    assert "redditmedia.com" not in tsv_hosts
    assert "reddit.com" not in tsv_hosts

    buckets = _collect_singbox_domain_buckets(
        decisions=[demoted_dec],
        bypass_list=[],
        enable_byedpi=False,
        is_vpn_first=True,
        country_cc="RU",
        offload_enabled=True,
    )
    dpi_set = buckets["dpi_domains_set"]
    assert "external-preview.redd.it" in dpi_set
    assert "v.redd.it" not in dpi_set
    assert "redditmedia.com" not in dpi_set
    assert "reddit.com" not in dpi_set


def test_active_connections_replace_stale_auto_demotion_on_dpi(tmp_path: Path) -> None:
    db_path = tmp_path / "conn.db"
    st = Storage(db_path)
    nk = "AS1:home:default"
    st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="Test"))
    st.save_decision(
        Decision(
            network_key=nk,
            domain="old.reddit.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            source="auto_demotion",
        ),
        preserve_subdomain=True,
        source="auto_demotion",
    )
    st.close()

    dpi_map = {"www.reddit.com": 0, "reddit.com": 2}
    slot_to_sid = {2: "tls_alt1_199_fake_fakedsplit"}

    # 1) MasterRoutingOrchestrator.scan_active_connections (_build_conn_row)
    orch = MasterRoutingOrchestrator()
    st_r = Storage(db_path)
    try:
        with patch.object(orch.monitor, "_read_inet_connections", return_value=[]):
            rows = orch.monitor.scan_active_connections(
                storage=st_r,
                logs_dir=tmp_path / "logs",
                net_key=nk,
                clash_connections=[
                    {
                        "id": "1",
                        "chains": ["direct"],
                        "rule": "final",
                        "metadata": {
                            "network": "tcp",
                            "host": "old.reddit.com",
                            "destinationIP": "151.101.1.140",
                            "destinationPort": "443",
                            "sourcePort": "51234",
                            "processPath": "C:\\Program Files\\chrome.exe",
                        },
                        "upload": 100,
                        "download": 200,
                    }
                ],
                dpi_routes_map=dpi_map,
                dpi_slot_to_strategy=slot_to_sid,
            )
    finally:
        st_r.close()
    assert len(rows) == 1
    assert rows[0]["effective_layer"] == "dpi"
    assert rows[0]["strategy_id"] == "tls_alt1_199_fake_fakedsplit"

    # 2) _list_monitor_connections
    class _FakeEngine:
        def __init__(self) -> None:
            self.db_path = db_path
            self._dpi_routes_cache = dpi_map
            self._dpi_palette_index = {"tls_alt1_199_fake_fakedsplit": 2}

        def get_connections_snapshot(self, include_live: bool = True) -> dict[str, Any]:
            return {
                "active_connections": [
                    {
                        "process": "chrome.exe",
                        "domain": "old.reddit.com",
                        "remote_ip": "151.101.1.140",
                        "remote_port": 443,
                        "protocol": "tcp",
                        "effective_layer": "direct",
                        "layer": "direct",
                        "strategy_id": "auto_demotion",
                        "clash_chains": ["direct"],
                        "clash_rule": "final",
                    },
                    {
                        "process": "chrome.exe",
                        "domain": "www.reddit.com",
                        "remote_ip": "151.101.1.140",
                        "remote_port": 443,
                        "protocol": "tcp",
                        "effective_layer": "direct",
                        "layer": "direct",
                        "strategy_id": "auto_demotion",
                        "clash_chains": ["direct"],
                        "clash_rule": "final",
                    },
                ]
            }

    resp = _list_monitor_connections(_FakeEngine(), q="", layer="all")
    by_dom = {it.host: it for it in resp.items}
    assert by_dom["old.reddit.com"].effective_layer == "dpi"
    assert by_dom["old.reddit.com"].strategy_id == "tls_alt1_199_fake_fakedsplit"
    assert by_dom["www.reddit.com"].effective_layer == "direct"


def _make_geoblock_probe(domain: str) -> ProbesSummary:
    return ProbesSummary(
        domain=domain,
        dns=DnsProbeResult(system="ok", doh="ok", system_ips=["1.2.3.4"], doh_ips=["1.2.3.4"]),
        tcp=TcpProbeResult(result="ok", rtt_ms=25.0, target_ip="1.2.3.4"),
        tls=TlsProbeResult(real_sni="ok", neutral_sni="ok", ttfb_ms=40.0),
        stall=StallProbeResult(result="ok", http_status=403, geo_block_detected=True),
        quic=QuicProbeResult(result="ok"),
    )


def test_calibrate_network_vpn_first_skips_geo_seeding_and_dpi_only_preserves_subdomains(tmp_path: Path) -> None:
    async def _run() -> None:
        # 1) vpn_first mode with usable VPN -> NO geo_sensitive / hp.com / intel.com seeded into decisions
        db_vpn = tmp_path / "cal_vpn.db"
        st_vpn = Storage(db_vpn)
        st_vpn.set_setting("stack_mode", "hybrid")
        st_vpn.save_subscription(
            "sub1",
            "https://example.com/sub",
            [
                VpnNode(
                    tag="de-1",
                    protocol="vless",
                    server="de.myvpn.test",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "de-1", "server": "de.myvpn.test", "server_port": 443},
                ).model_dump()
            ],
        )

        async def _fake_net_fp(timeout: float = 2.0) -> NetworkFingerprint:
            return NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="Test")

        async def _fake_base_dns(srv: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "rtt_ms": 15.0}

        async def _fake_probe(dom: str, timeout: float = 2.0) -> ProbesSummary:
            return _make_geoblock_probe(dom)

        with patch.object(cal_mod, "detect_network_fingerprint", _fake_net_fp):
            res_vpn = await cal_mod.calibrate_network(
                st_vpn,
                base_dns_probe_fn=_fake_base_dns,
                probe_fn=_fake_probe,
                strategy_eval_fn=lambda *a, **kw: asyncio.sleep(0, result={}),
            )
        decs_vpn = st_vpn.get_decisions(res_vpn["network_key"], active_only=False)
        doms_vpn = {d.domain for d in decs_vpn}
        assert "hp.com" not in doms_vpn
        assert "intel.com" not in doms_vpn
        assert "ftp.hp.com" not in doms_vpn
        assert "downloadmirror.intel.com" not in doms_vpn
        assert "chatgpt.com" not in doms_vpn
        st_vpn.close()

        # 2) dpi_only mode -> subdomains preserved (ftp.hp.com, downloadmirror.intel.com) and source='calibration'
        db_dpi = tmp_path / "cal_dpi.db"
        st_dpi = Storage(db_dpi)
        st_dpi.set_setting("stack_mode", "dpi_only")
        with (
            patch.object(cal_mod, "detect_network_fingerprint", _fake_net_fp),
            patch.object(cal_mod, "get_geo_seed_domains", return_value=["ftp.hp.com", "downloadmirror.intel.com"]),
        ):
            res_dpi = await cal_mod.calibrate_network(
                st_dpi,
                base_dns_probe_fn=_fake_base_dns,
                probe_fn=_fake_probe,
                strategy_eval_fn=lambda *a, **kw: asyncio.sleep(0, result={}),
            )
        decs_dpi = st_dpi.get_decisions(res_dpi["network_key"], active_only=False)
        by_dom_dpi = {d.domain: d for d in decs_dpi}
        assert "ftp.hp.com" in by_dom_dpi
        assert "downloadmirror.intel.com" in by_dom_dpi
        assert "hp.com" not in by_dom_dpi
        assert "intel.com" not in by_dom_dpi
        assert by_dom_dpi["ftp.hp.com"].source == "calibration"
        assert by_dom_dpi["downloadmirror.intel.com"].source == "calibration"
        st_dpi.close()

        # 3) /api/v1/monitor/sites returns last_seen_at=None for calibration rows without real traffic
        eng = NetdoctorEngine(
            db_path=db_dpi,
            configs_dir=tmp_path / "c",
            lists_dir=tmp_path / "l",
            logs_dir=tmp_path / "g",
            bin_dir=tmp_path / "b",
        )
        try:
            sites_resp = _list_monitor_sites(
                eng, q="", layer="all", limit=100, host_last_seen={}, include_catalog=True
            )
            sites_by_dom = {it.domain: it for it in sites_resp.items}
            assert sites_by_dom["ftp.hp.com"].last_seen_at is None
            assert sites_by_dom["downloadmirror.intel.com"].last_seen_at is None

            # With real host_last_seen observation, timestamp IS surfaced
            sites_seen = _list_monitor_sites(
                eng, q="", layer="all", limit=100, host_last_seen={"ftp.hp.com": 1700000123.0}
            )
            seen_by_dom = {it.domain: it for it in sites_seen.items}
            assert seen_by_dom["ftp.hp.com"].last_seen_at == 1700000123.0
        finally:
            eng.close_storage()

    asyncio.run(_run())


def test_engine_storage_reuse_thread_safety_and_legacy_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "engine_cache.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "g",
        bin_dir=tmp_path / "b",
    )
    try:
        st1 = eng._get_storage()
        st2 = eng._get_storage()
        assert st1 is st2
        assert st1.get_schema_version() == CURRENT_DB_VERSION

        # Multi-threaded concurrent reads/writes must succeed cleanly
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                st = eng._get_storage()
                st.set_setting(f"k_{idx}", f"v_{idx}")
                assert st.get_setting(f"k_{idx}") == f"v_{idx}"
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors

        # Swapping db_path invalidates cache cleanly
        db2 = tmp_path / "engine_cache_2.db"
        eng.db_path = db2
        st3 = eng._get_storage()
        assert st3 is not st1
        assert st3.db_path == db2
    finally:
        eng.close_storage()

    # Legacy DB without decisions.source and with bundle_modes migrates cleanly
    legacy_db = tmp_path / "legacy.db"
    raw = sqlite3.connect(legacy_db)
    raw.executescript(
        """
        CREATE TABLE networks (
            network_key TEXT PRIMARY KEY,
            asn INTEGER NOT NULL,
            kind TEXT NOT NULL,
            isp TEXT DEFAULT '',
            gateway_mac TEXT DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );
        CREATE TABLE decisions (
            network_key TEXT NOT NULL,
            domain TEXT NOT NULL,
            protocol TEXT NOT NULL,
            layer TEXT NOT NULL,
            strategy_id TEXT,
            fallback_json TEXT NOT NULL DEFAULT '[]',
            ttfb_ms REAL,
            throughput_kbps REAL,
            consecutive_fails INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            pinned INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            ttl_sec INTEGER NOT NULL DEFAULT 21600,
            PRIMARY KEY (network_key, domain, protocol)
        );
        CREATE TABLE bundle_modes (
            network_key TEXT NOT NULL,
            bundle_id TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'direct_clean',
            custom_processes_json TEXT NOT NULL DEFAULT '[]',
            pinned INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (network_key, bundle_id)
        );
        INSERT INTO decisions VALUES (
            'AS1:home:default', 'example.com', 'tls', 'direct', NULL, '[]',
            NULL, NULL, 0, 'active', 0, '2026-01-01T00:00:00+00:00', 21600
        );
        PRAGMA user_version = 15;
        """
    )
    raw.close()

    st_leg = Storage(legacy_db)
    try:
        assert st_leg.get_schema_version() == CURRENT_DB_VERSION
        cols = {str(r["name"]) for r in st_leg.conn.execute("PRAGMA table_info(decisions)").fetchall()}
        assert "source" in cols
        assert "probe_host" in cols
        decs = st_leg.get_decisions("AS1:home:default", active_only=False)
        assert len(decs) == 1
        assert decs[0].source == "runtime"
    finally:
        st_leg.close()


def test_v078_step2_simple_fragmentations_wave1_order() -> None:
    from netdoctor.selector import build_parallel_dpi_waves

    # Build a synthetic pool spanning distinct orthogonal families
    pool = [
        Strategy(id="tls_alt1_199_fake_fakedsplit", family="fake_fakedsplit", protocol=Protocol.TLS, tier=2, args_template=["--fake"], description="fakedsplit"),
        Strategy(id="tls_hostfakesplit_ozon", family="hostfakesplit", protocol=Protocol.TLS, tier=2, args_template=["--hfs"], description="hfs"),
        Strategy(id="tls_fakedsplit_vk_kyber", family="fake_fakedsplit", protocol=Protocol.TLS, tier=2, args_template=["--kyber"], description="kyber"),
        Strategy(id="tls_multisplit_pos2", family="multisplit", protocol=Protocol.TLS, tier=2, args_template=["--ms=2"], description="ms 2"),
        Strategy(id="tls_multisplit_sni", family="multisplit", protocol=Protocol.TLS, tier=2, args_template=["--ms=sni"], description="ms sni"),
        Strategy(id="tls_multidisorder_seqovl", family="multidisorder", protocol=Protocol.TLS, tier=3, args_template=["--md"], description="md"),
        Strategy(id="tls_fake_tls_auto_alt2_1103", family="fake_multisplit", protocol=Protocol.TLS, tier=2, args_template=["--fms"], description="fms"),
        Strategy(id="tls_alt13_1104_sochi_hostfakesplit", family="fake_hostfakesplit", protocol=Protocol.TLS, tier=2, args_template=["--fhfs"], description="fhfs"),
        Strategy(id="tls_fakedsplit_autottl", family="fakedsplit", protocol=Protocol.TLS, tier=2, args_template=["--fsa"], description="fsa"),
    ]
    waves = build_parallel_dpi_waves(pool, wave_size=8, max_waves=2)
    assert len(waves) == 2
    assert len(waves[0]) == 8
    # Wave 1 prioritizes one representative per distinct orthogonal family first.
    w1_families = [s.family for s in waves[0][:7]]
    assert len(set(w1_families)) == 7


def test_v078_step2_dpi_stats_no_cross_network_leak_and_pool_sizes(tmp_path: Path) -> None:
    from netdoctor.api.routes_settings import _list_dpi_stats
    from netdoctor.core.strategy_ranker import StrategyRanker

    db_path = tmp_path / "stats.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "g",
        bin_dir=tmp_path / "b",
    )
    try:
        st = eng._get_storage()
        st.upsert_network(NetworkFingerprint(asn=100, kind=NetworkKind.HOME, isp="NetA"))
        ranker = StrategyRanker(st)
        ranker.record_outcome("AS999:mobile:other", "multisplit", "tls_multisplit_pos2", True, ttfb_ms=110.0)

        # Current network AS100 has NO stats — must NOT leak AS999 stats
        resp_empty = _list_dpi_stats(eng, network_key=None)
        assert resp_empty.network_key == "AS100:home:default"
        assert resp_empty.items == []
        assert resp_empty.tested_count == 0
        assert resp_empty.total_pool_size > 0
        assert resp_empty.tcp_pool_size > 0
        assert resp_empty.total_pool_size >= resp_empty.tcp_pool_size

        # Recording a stat on AS100 surfaces tested_count == 1
        ranker.record_outcome("AS100:home:default", "multisplit", "tls_multisplit_pos2", True, ttfb_ms=95.0)
        resp_one = _list_dpi_stats(eng, network_key=None)
        assert len(resp_one.items) == 1
        assert resp_one.tested_count == 1
        assert resp_one.items[0].network_key == "AS100:home:default"
    finally:
        eng.close_storage()


def test_v078_step2_calibrate_dpi_only_uses_layer2_waves_without_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "cal_l2.db"
    bin_dir = tmp_path / "b"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "g",
        bin_dir=bin_dir,
    )
    try:
        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs: Any) -> Decision:
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                ttfb_ms=88.0,
            )

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves) as mock_waves,
            patch.object(eng, "trigger_apply_configs", return_value={}),
            patch.object(eng, "reload_winws2_if_changed") as mock_reload,
        ):
            res = eng.calibrate_dpi_only(force=True, timeout_sec=10.0)
        assert mock_waves.call_count == 3
        mock_reload.assert_not_called()
        assert res["ok"] is True
        assert res["passed"] == 3
        assert res["strategy_id"] == "tls_multisplit_sni"

        st = eng._get_storage()
        rows = st.list_strategy_stats(res["network_key"])
        fams_won = {
            r["strategy_family"]
            for r in rows
            if r["strategy_id"] == "tls_multisplit_sni" and float(r["ewma_wins"]) >= 1.0
        }
        assert fams_won == {"video", "cloudflare", "general"}
    finally:
        eng.close_storage()


def test_v078_step2_dns_catalog_9_profiles_legacy_fallback_and_direct_doh_probe(tmp_path: Path) -> None:
    from netdoctor.api.routes_expert import _read_dns_overview
    from netdoctor.orchestrators import BUILTIN_DNS_CATALOG, DnsLayerOrchestrator

    std_ids = [s["id"] for s in BUILTIN_DNS_CATALOG if s.get("role") == "standard"]
    smart_ids = [s["id"] for s in BUILTIN_DNS_CATALOG if s.get("role") == "smartdns"]
    assert len(BUILTIN_DNS_CATALOG) == 9
    assert set(std_ids) == {"cloudflare", "quad9", "google", "adguard", "controld_free", "controld_adblock"}
    assert set(smart_ids) == {"comss_dns", "malw_link_2", "xbox_dns"}

    # Legacy deleted DNS ID falls back cleanly in _read_dns_overview
    db_path = tmp_path / "dns.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "g",
        bin_dir=tmp_path / "b",
    )
    try:
        st = eng._get_storage()
        st.set_setting("active_dns_id", "dns4eu")
        st.set_setting("base_dns_id:AS1:home:default", "opendns")
        ov = _read_dns_overview(eng)
        assert len(ov.top_providers) == 6
        assert len(ov.smartdns_providers) == 3
        assert ov.active_dns_id in set(std_ids)
    finally:
        eng.close_storage()

    # probe_dns_catalog must call _probe_doh_realtime directly without 1.0s probe_tcp pre-check
    dns_orch = DnsLayerOrchestrator()
    async def _run_probe() -> list[dict[str, Any]]:
        with (
            patch("netdoctor.orchestrators.probe_tcp") as mock_tcp,
            patch.object(dns_orch, "_probe_doh_realtime", return_value=(True, 42.5)) as mock_doh,
        ):
            out = await dns_orch.probe_dns_catalog(list(BUILTIN_DNS_CATALOG), timeout=2.5)
            mock_tcp.assert_not_called()
            assert mock_doh.call_count == 9
            return out

    probed = asyncio.run(_run_probe())
    assert len(probed) == 9
    assert all(p["alive"] is True and p["ping_ms"] == 42.5 for p in probed)


def test_v078_step2_dead_blobs_byedpi_and_blockcheck_sync_cleanup(tmp_path: Path) -> None:
    from netdoctor.config_gen import KNOWN_BLOBS
    from netdoctor.supervisor import _sync_blockcheck_fake_bins

    # 11 nonexistent entries removed from KNOWN_BLOBS
    removed_keys = {
        "fake_dbankcloud", "tls1", "tls2", "tls3", "tls4", "tls5", "tls7",
        "quic1", "quic6", "quic_test", "tls_sber_v2",
    }
    assert not (removed_keys & set(KNOWN_BLOBS.keys()))

    # _sync_blockcheck_fake_bins must NOT resurrect dead blobs
    fake_bin = tmp_path / "bin"
    bc_fake = fake_bin / "blockcheck" / "zapret" / "files" / "fake"
    bc_fake.mkdir(parents=True, exist_ok=True)
    (bc_fake / "dht_find_node.bin").write_bytes(b"dead")
    (bc_fake / "tls_clienthello_www_google_com.bin").write_bytes(b"alive")
    copied = _sync_blockcheck_fake_bins(fake_bin)
    copied_names = {p.name for p in copied}
    assert "tls_clienthello_www_google_com.bin" in copied_names
    assert "dht_find_node.bin" not in copied_names

    # Workspace bin/ must not contain ciadpi.exe or dead binaries
    ws_bin = Path("bin")
    for dead_name in ("ciadpi.exe", "winws.exe", "killall.exe", "elevator.exe"):
        assert not (ws_bin / dead_name).exists(), f"{dead_name} should be deleted"


def test_v078_step3_vpn_clean_egress_and_ai_ru_tainted(tmp_path: Path) -> None:
    from netdoctor.api.routes_vpn import _build_vpn_overview

    class _FakeVpnEngine:
        def __init__(self) -> None:
            self.db_path = tmp_path / "vpn_ui.db"
            st = Storage(self.db_path)
            st.close()

        def get_status_snapshot(self) -> dict[str, Any]:
            return {
                "subscriptions_meta": [],
                "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
                "orchestrators": {"vpn": {"best_node": "", "ai_node": ""}},
                "vpn_nodes": [
                    {
                        "tag": "de-untested",
                        "protocol": "vless",
                        "region": "eu",
                        "alive": True,
                        "cb_state": "closed",
                        "ping_ms": 45.0,
                        "clean_egress": None,
                    },
                    {
                        "tag": "de-gemini-ru",
                        "protocol": "vless",
                        "region": "eu",
                        "alive": True,
                        "cb_state": "closed",
                        "ping_ms": 50.0,
                        "clean_egress": False,
                        "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
                    },
                    {
                        "tag": "ru-node",
                        "protocol": "vless",
                        "region": "ru",
                        "alive": True,
                        "cb_state": "closed",
                        "ping_ms": 12.0,
                        "clean_egress": None,
                    },
                    {
                        "tag": "nl-dead",
                        "protocol": "vless",
                        "region": "eu",
                        "alive": False,
                        "cb_state": "closed",
                        "consecutive_fails": 2,
                        "clean_egress": True,
                    },
                ],
            }

    ov = _build_vpn_overview(_FakeVpnEngine())
    by_tag = {n.tag: n for n in ov.nodes}
    assert by_tag["de-untested"].alive is True
    assert by_tag["de-untested"].ru_tainted is False
    assert by_tag["de-untested"].clean_egress is True

    assert by_tag["de-gemini-ru"].ru_tainted is True
    assert by_tag["de-gemini-ru"].clean_egress is False

    assert by_tag["ru-node"].ru_tainted is True
    assert by_tag["ru-node"].clean_egress is False

    assert by_tag["nl-dead"].alive is False
    assert by_tag["nl-dead"].clean_egress is False


def test_v078_step3_host_session_bytes_and_include_catalog(tmp_path: Path) -> None:
    from unittest.mock import MagicMock

    from netdoctor.api.server import ApiContext

    db_path = tmp_path / "traffic_sites.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "g",
        bin_dir=tmp_path / "b",
    )
    try:
        st = eng._get_storage()
        nk = "AS12389:home:default"
        st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="Test"))
        # Unvisited calibration row
        st.save_decision(
            Decision(
                network_key=nk,
                domain="ftp.hp.com",
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="smartdns",
                source="calibration",
            ),
            preserve_subdomain=True,
            source="calibration",
        )
        # Visited direct row
        st.save_decision(
            Decision(
                network_key=nk,
                domain="direct.example.org",
                protocol=Protocol.TLS,
                layer="direct",
                strategy_id=None,
                source="calibration",
            ),
            preserve_subdomain=True,
            source="calibration",
        )
        # Pinned user row (always visible even with 0 traffic)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="pinned.example.org",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                pinned=True,
                source="user",
            ),
            preserve_subdomain=True,
            source="user",
        )

        # Fake clash API returning traffic across direct, dpi, ai, and dns in dpi_only/hybrid
        eng._dpi_routes_cache = {"dpi.example.org": 2}
        eng.clash_api = MagicMock()
        eng.clash_api.get_connections_sync.return_value = {
            "uploadTotal": 1000,
            "downloadTotal": 9000,
            "connections": [
                {
                    "id": "c-direct",
                    "upload": 200,
                    "download": 800,
                    "chains": ["direct"],
                    "metadata": {"host": "direct.example.org"},
                },
                {
                    "id": "c-dpi",
                    "upload": 300,
                    "download": 1700,
                    "chains": ["direct"],
                    "metadata": {"host": "dpi.example.org"},
                },
                {
                    "id": "c-dns",
                    "upload": 100,
                    "download": 900,
                    "chains": ["direct"],
                    "rule": "rule_set=rs-smartdns",
                    "metadata": {"host": "smart.example.org"},
                },
                {
                    "id": "c-ai",
                    "upload": 400,
                    "download": 5600,
                    "chains": ["vpn-ai"],
                    "rule": "rule_set=rs-ai",
                    "metadata": {"host": "chatgpt.com"},
                },
            ],
        }

        ctx = ApiContext(eng)
        ctx.sample_traffic(running=True, snap={"stack_mode": "dpi_only", "processes": {}})
        sb_map = ctx.get_host_session_bytes_map()
        assert sb_map["direct.example.org"] == 1000
        assert sb_map["dpi.example.org"] == 2000
        assert sb_map["smart.example.org"] == 1000
        assert sb_map["chatgpt.com"] == 6000

        # include_catalog=False hides unvisited ftp.hp.com, shows visited direct.example.org & pinned.example.org
        resp_default = _list_monitor_sites(
            eng,
            q="",
            layer="all",
            limit=100,
            host_last_seen=ctx.get_host_last_seen_map(),
            host_session_bytes=sb_map,
            include_catalog=False,
        )
        doms_default = {it.domain: it for it in resp_default.items}
        assert "ftp.hp.com" not in doms_default
        assert "pinned.example.org" in doms_default
        assert "direct.example.org" in doms_default
        assert doms_default["direct.example.org"].traffic_bytes == 1000
        assert doms_default["direct.example.org"].vpn_bytes_total == 1000

        # include_catalog=True shows ftp.hp.com as well
        resp_all = _list_monitor_sites(
            eng,
            q="",
            layer="all",
            limit=100,
            host_last_seen=ctx.get_host_last_seen_map(),
            host_session_bytes=sb_map,
            include_catalog=True,
        )
        doms_all = {it.domain for it in resp_all.items}
        assert "ftp.hp.com" in doms_all
    finally:
        eng.close_storage()


def test_v079_monitor_sites_clean_and_migrated_db_show_visited_hosts(tmp_path: Path) -> None:
    from unittest.mock import MagicMock

    from netdoctor.api.server import ApiContext

    # 1) Clean DB with zero `decisions` rows: live traffic in ApiContext MUST still populate Sites
    clean_db = tmp_path / "clean_sites.db"
    eng_clean = NetdoctorEngine(
        db_path=clean_db,
        configs_dir=tmp_path / "c1",
        lists_dir=tmp_path / "l1",
        logs_dir=tmp_path / "g1",
        bin_dir=tmp_path / "b1",
    )
    try:
        eng_clean._dpi_routes_cache = {"discord.com": 2}
        eng_clean.clash_api = MagicMock()
        eng_clean.clash_api.get_connections_sync.return_value = {
            "uploadTotal": 500,
            "downloadTotal": 2500,
            "connections": [
                {
                    "id": "live-1",
                    "upload": 500,
                    "download": 2500,
                    "chains": ["direct"],
                    "metadata": {"host": "discord.com"},
                },
            ],
        }
        ctx = ApiContext(eng_clean)
        ctx.sample_traffic(running=True, snap={"stack_mode": "hybrid", "processes": {}})
        resp = _list_monitor_sites(
            eng_clean,
            q="",
            layer="all",
            limit=200,
            host_last_seen=ctx.get_host_last_seen_map(),
            host_session_bytes=ctx.get_host_session_bytes_map(),
            include_catalog=False,
            host_last_layer=ctx.get_host_last_layer_map(),
        )
        by_dom = {it.domain: it for it in resp.items}
        assert "discord.com" in by_dom
        assert by_dom["discord.com"].effective_layer == "dpi"
        assert by_dom["discord.com"].traffic_bytes == 3000
    finally:
        eng_clean.close_storage()

    # 2) Migrated DB with domain_vpn_usage hosts absent from `decisions` surfaces them cleanly
    mig_db = tmp_path / "mig_sites.db"
    eng_mig = NetdoctorEngine(
        db_path=mig_db,
        configs_dir=tmp_path / "c2",
        lists_dir=tmp_path / "l2",
        logs_dir=tmp_path / "g2",
        bin_dir=tmp_path / "b2",
    )
    try:
        st = eng_mig._get_storage()
        st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="ISP"))
        st.save_decision(
            Decision(
                network_key="AS1:home:default",
                domain="ftp.hp.com",
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="smartdns",
                source="calibration",
            ),
            preserve_subdomain=True,
            source="calibration",
        )
        with st._lock, st.conn:
            st.conn.execute(
                """
                INSERT INTO domain_vpn_usage (
                    host, root_domain, vpn_bytes_total, vpn_visits, last_visit_at, status, updated_at
                ) VALUES ('visited-only.org', 'visited-only.org', 4096, 2, 1798300000.0, 'tracking', 1798300000.0)
                """
            )
        resp_def = _list_monitor_sites(eng_mig, q="", layer="all", limit=200, include_catalog=False)
        doms_def = {it.domain: it for it in resp_def.items}
        assert "visited-only.org" in doms_def
        assert doms_def["visited-only.org"].traffic_bytes == 4096
        assert "ftp.hp.com" not in doms_def
    finally:
        eng_mig.close_storage()


def test_v079_monitor_connections_normalizes_dash_host_and_keeps_protocol(tmp_path: Path) -> None:
    db_path = tmp_path / "conns_dash.db"
    st = Storage(db_path)
    st.close()

    class _FakeConnEngine:
        def __init__(self) -> None:
            self.db_path = db_path
            self._dpi_routes_cache = {}
            self._dpi_palette_index = {}

        def get_connections_snapshot(self, include_live: bool = True) -> dict[str, Any]:
            return {
                "active_connections": [
                    {
                        "process": "",
                        "domain": "—",
                        "remote_ip": "1.1.1.1",
                        "remote_port": 53,
                        "protocol": "udp",
                        "effective_layer": "direct",
                        "layer": "direct",
                        "clash_chains": ["direct"],
                        "clash_rule": "final",
                    }
                ]
            }

    resp = _list_monitor_connections(_FakeConnEngine(), q="", layer="all")
    assert len(resp.items) == 1
    it = resp.items[0]
    assert it.host == ""
    assert it.dst_ip == "1.1.1.1"
    assert it.dst_port == 53
    assert it.network == "udp"
