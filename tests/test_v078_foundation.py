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
            sites_resp = _list_monitor_sites(eng, q="", layer="all", limit=100, host_last_seen={})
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
