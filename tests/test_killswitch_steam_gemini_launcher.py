from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
)
from netdoctor.core.demotion import AdaptiveDemotionManager
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.probes import DEFAULT_SERVICE_TEST_TARGETS, infer_service_group
from netdoctor.storage import Storage
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.supervisor import verify_binaries
from netdoctor.updater import _UPDATE_LOCKED_BIN_NAMES


def _vless_node(tag: str, server: str = "198.51.100.10", *, enabled: bool = True) -> VpnNode:
    return VpnNode(
        tag=tag,
        subscription_id="sub1",
        protocol="vless",
        server=server,
        server_port=443,
        enabled=enabled,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    )


def _placeholder_node(tag: str = "⏳ Подписка истекает") -> VpnNode:
    return VpnNode(
        tag=tag,
        subscription_id="sub1",
        protocol="vless",
        server="127.0.0.1",
        server_port=1,
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": "127.0.0.1",
            "server_port": 1,
            "uuid": "00000000-0000-0000-0000-000000000002",
        },
    )


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    configs_dir = tmp_path / "configs"
    configs_dir.mkdir(parents=True, exist_ok=True)
    lists_dir = tmp_path / "lists"
    lists_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=configs_dir,
        lists_dir=lists_dir,
        logs_dir=logs_dir,
        bin_dir=tmp_path / "bin",
        bundles_path=Path("configs/bundles.yaml"),
    )


def test_single_node_plus_placeholder_triggers_ai_fail_closed(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    real_node = _vless_node("NL-Only")
    banner = _placeholder_node()
    st = Storage(eng.db_path)
    try:
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("routing_ai_route", "vpn_ai")
        st.save_subscription("sub1", "https://example.com/sub", [real_node.model_dump(), banner.model_dump()])
        orch = VpnLayerOrchestrator()
        # Quarantine the only real node 3 times
        for _ in range(3):
            orch.record_node_result(
                st,
                real_node.model_dump(),
                ok=False,
                protocol_ok=False,
                error="timeout",
                live_peers_exist=False,
            )
    finally:
        st.close()

    eng.trigger_apply_configs()
    cfg = __import__("json").loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    rs_ai = __import__("json").loads((eng.configs_dir / "rules" / "rs-ai.json").read_text(encoding="utf-8"))
    ai_doms = {d for r in rs_ai.get("rules", []) for d in r.get("domain_suffix", [])}
    assert {"chatgpt.com", "openai.com", "gemini.google.com", "claude.ai"} <= ai_doms
    assert any(
        r.get("action") == "reject"
        and (
            r.get("rule_set") == ["rs-ai"]
            or {"chatgpt.com", "openai.com", "gemini.google.com", "claude.ai"} <= set(r.get("domain_suffix") or ())
        )
        for r in cfg["route"]["rules"]
    )


def test_single_node_hard_blocked_rejects_ai(tmp_path: Path) -> None:
    node = _vless_node("NL-CertBad")
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node],
        output_path=tmp_path / "sing-box.json",
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
        hard_blocked_tags={"NL-CertBad"},
        quarantined_tags={"NL-CertBad"},
    )
    assert any(
        r.get("action") == "reject"
        and (
            r.get("rule_set") == ["rs-ai"]
            or {"chatgpt.com", "openai.com", "gemini.google.com", "claude.ai"} <= set(r.get("domain_suffix") or ())
        )
        for r in cfg["route"]["rules"]
    )


def test_single_node_half_open_failure_reopens_cb_immediately(tmp_path: Path) -> None:
    st = Storage(tmp_path / "cb.db")
    try:
        orch = VpnLayerOrchestrator()
        node = _vless_node("NL-Single").model_dump()
        for _ in range(3):
            orch.record_node_result(st, node, ok=False, protocol_ok=False, error="timeout", live_peers_exist=False)
        with st.conn:
            st.conn.execute(
                "UPDATE vpn_node_health SET cb_state = 'half_open', consecutive_fails = 1 WHERE node_tag = ?",
                ("NL-Single",),
            )
        res = orch.record_node_result(st, node, ok=False, protocol_ok=False, error="timeout", live_peers_exist=False)
        assert res["cb_state"] == "open"
    finally:
        st.close()


def test_sync_rulesets_live_preserves_ai_fail_closed(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    real_node = _vless_node("NL-Only")
    st = Storage(eng.db_path)
    try:
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("routing_ai_route", "vpn_ai")
        st.save_subscription("sub1", "https://example.com/sub", [real_node.model_dump()])
    finally:
        st.close()

    eng._vpn_degraded_no_alive = True  # noqa: SLF001
    eng.sync_rulesets_live()
    rs_ai = __import__("json").loads((eng.configs_dir / "rules" / "rs-ai.json").read_text(encoding="utf-8"))
    ai_doms = {d for r in rs_ai.get("rules", []) for d in r.get("domain_suffix", [])}
    assert "google.com" not in ai_doms
    assert "gemini.google.com" in ai_doms


def test_steam_bundle_emits_direct_rules_in_vpn_first_mode(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        nk = eng._resolve_network_info(st)[0]  # noqa: SLF001
        compiled = eng._compile_dynamic_routing_rules(st, nk, vpn_first=True)  # noqa: SLF001
        compiled_dpi_only = eng._compile_dynamic_routing_rules(st, nk, vpn_first=False)  # noqa: SLF001
    finally:
        st.close()

    assert "steam.exe" in compiled["direct_processes"]
    assert "steamwebhelper.exe" in compiled["direct_processes"]
    assert {"steampowered.com", "steamcommunity.com", "steamserver.net"} <= set(compiled["direct_domains"])
    assert "steam.exe" not in compiled_dpi_only["direct_processes"]


def test_steam_cdn_overrides_unpinned_dpi_but_keeps_pinned(tmp_path: Path) -> None:
    lists_dir = tmp_path / "lists"
    lists_dir.mkdir()
    _, _, routes = generate_winws2_tcp_config(
        decisions=[
            Decision(
                network_key="AS1:home:d",
                domain="client-update.akamai.steamstatic.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_hostfakesplit_ozon",
                pinned=False,
            ),
            Decision(
                network_key="AS1:home:d",
                domain="cache1-sto2.steamcontent.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_hostfakesplit_ozon",
                pinned=True,
            ),
        ],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=lists_dir,
        configs_dir=tmp_path / "configs",
        bundle_pass_domains=["steamstatic.com", "steamcontent.com"],
    )
    assert routes["client-update.akamai.steamstatic.com"] == 0
    assert routes["steamstatic.com"] == 0
    assert routes["cache1-sto2.steamcontent.com"] > 0
    assert "steamcontent.com" not in routes


def test_gemini_google_companions_protected_no_demotion(tmp_path: Path) -> None:
    st = Storage(tmp_path / "demotion.db")
    try:
        st.set_setting("routing_ai_route", "vpn_ai")
        dem = AdaptiveDemotionManager()
        for host in ("www.gstatic.com", "play.googleapis.com", "lh3.googleusercontent.com"):
            ok, reason = dem.is_eligible_for_demotion(host, st, "AS1:home:d")
            assert not ok
            assert reason == "google_ai_companion"
    finally:
        st.close()

    stale_decs = [
        Decision(
            network_key="k",
            domain="www.gstatic.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            pinned=False,
        ),
        Decision(
            network_key="k",
            domain="play.googleapis.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            pinned=False,
        ),
    ]
    payload = build_singbox_rulesets_payload(
        stale_decs,
        has_usable_vpn=True,
        routing_mode="vpn_first",
        ai_route="vpn_ai",
    )
    direct_doms = {d for r in payload["rs-direct"] for d in r.get("domain_suffix", [])}
    assert "www.gstatic.com" not in direct_doms
    assert "play.googleapis.com" not in direct_doms

    cfg = generate_singbox_config(
        decisions=stale_decs,
        vpn_nodes=[_vless_node("NL-1")],
        output_path=tmp_path / "sb.json",
        routing_mode="vpn_first",
        ai_route="vpn_ai",
    )
    assert "independent_cache" not in cfg["dns"]


def test_steam_connectivity_check_registered() -> None:
    steam_targets = [t for t in DEFAULT_SERVICE_TEST_TARGETS if t.get("service_group") == "steam"]
    assert len(steam_targets) >= 3
    steam_domains = {t["domain"] for t in steam_targets}
    assert {"store.steampowered.com", "api.steampowered.com", "steamcommunity.com"} <= steam_domains
    assert infer_service_group("store.steampowered.com") == "steam"
    assert infer_service_group("shared.steamstatic.com") == "steam"
    assert infer_service_group("cmp1-sto1.steamserver.net") == "steam"


def test_updater_and_manifest_drop_ciadpi() -> None:
    assert "ciadpi.exe" not in _UPDATE_LOCKED_BIN_NAMES
    rep = verify_binaries(bin_dir=Path("bin"), lists_dir=Path("lists"), presets_dir=Path("presets"))
    assert "ciadpi" not in rep["tools"]
    assert rep["manifest"]["status"] == "ok"


def test_launcher_stub_sets_portable_env_and_checks_venv() -> None:
    src = Path("src/netdoctor/assets/launcher_stub.cs").read_text(encoding="utf-8")
    assert "PYTHONPATH" in src
    assert "PYTHONUTF8" in src
    assert "PYTHONIOENCODING" in src
    assert "pyvenv.cfg" in src
    assert "install.bat" in src
    assert "WaitForExit(1500)" in src
    assert "proc.ExitCode != 0" in src


def test_single_node_geo_ru_tainted_triggers_ai_fail_closed(tmp_path: Path) -> None:
    node = _vless_node("NL-Tainted")
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node],
        output_path=tmp_path / "sb.json",
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
        geo_ru_tainted_tags={"NL-Tainted"},
    )
    assert any(
        r.get("action") == "reject"
        and (
            r.get("rule_set") == ["rs-ai"]
            or {"chatgpt.com", "openai.com", "gemini.google.com", "claude.ai"} <= set(r.get("domain_suffix") or ())
        )
        for r in cfg["route"]["rules"]
    )
    assert not any(
        r.get("outbound") == "direct" and r.get("rule_set") == ["rs-ai"]
        for r in cfg["route"]["rules"]
    )

    eng = _make_engine(tmp_path / "eng")
    st = Storage(eng.db_path)
    try:
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("routing_ai_route", "vpn_ai")
        st.save_subscription("sub1", "https://example.com/sub", [node.model_dump()])
        st.upsert_vpn_node_health({"node_tag": "NL-Tainted", "ru_egress": 1, "cb_state": "closed"})
    finally:
        st.close()

    eng.trigger_apply_configs()
    eng_cfg = __import__("json").loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    rs_ai = __import__("json").loads((eng.configs_dir / "rules" / "rs-ai.json").read_text(encoding="utf-8"))
    ai_doms = {d for r in rs_ai.get("rules", []) for d in r.get("domain_suffix", [])}
    assert "google.com" not in ai_doms
    assert "gemini.google.com" in ai_doms
    assert any(
        r.get("action") == "reject" and r.get("rule_set") == ["rs-ai"]
        for r in eng_cfg["route"]["rules"]
    )


def test_single_node_disabled_triggers_ai_fail_closed(tmp_path: Path) -> None:
    node = _vless_node("NL-Off", enabled=False)
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node],
        output_path=tmp_path / "sb.json",
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
    )
    assert any(
        r.get("action") == "reject"
        and (
            r.get("rule_set") == ["rs-ai"]
            or {"chatgpt.com", "openai.com", "gemini.google.com", "claude.ai"} <= set(r.get("domain_suffix") or ())
        )
        for r in cfg["route"]["rules"]
    )
    assert not any(
        r.get("outbound") == "direct" and r.get("rule_set") == ["rs-ai"]
        for r in cfg["route"]["rules"]
    )


def test_transient_single_node_drop_never_selects_direct(tmp_path: Path) -> None:
    import asyncio
    from unittest.mock import AsyncMock

    node = _vless_node("NL-Flaky")
    st = Storage(tmp_path / "transient.db")
    try:
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("routing_ai_route", "vpn_ai")
        st.save_subscription("sub1", "https://example.com/sub", [node.model_dump()])
        orch = VpnLayerOrchestrator()
        # 2 transient failures (< 3 threshold): node is NOT quarantined yet
        for _ in range(2):
            res = orch.record_node_result(
                st,
                node.model_dump(),
                ok=False,
                protocol_ok=False,
                error="timeout",
                live_peers_exist=False,
            )
            assert res["cb_state"] == "closed"

        cfg = generate_singbox_config(
            decisions=[],
            vpn_nodes=[node],
            output_path=tmp_path / "sb.json",
            routing_mode="vpn_first",
            stack_mode="hybrid",
            ai_route="vpn_ai",
            quarantined_tags=set(),
        )
        vpn_sel = next(ob for ob in cfg["outbounds"] if ob.get("tag") == "vpn-select")
        assert vpn_sel["default"] != "direct"

        clash = MagicMock()
        clash.get_proxies = AsyncMock(
            return_value={
                "vpn-select": {"now": "NL-Flaky", "all": ["vpn-auto", "NL-Flaky", "direct"]},
                "vpn-auto": {"now": "NL-Flaky", "all": ["NL-Flaky"]},
                "NL-Flaky": {"type": "VLESS"},
            }
        )
        clash.select_outbound = AsyncMock(return_value=True)
        clash.measure_node_delay = AsyncMock(return_value={"ok": False, "delay_ms": None, "error": "timeout"})
        clash.close_connections_by_node = AsyncMock(return_value=0)
        orch._probe_node = AsyncMock(  # noqa: SLF001
            return_value={
                "tag": "NL-Flaky",
                "alive": False,
                "ok": False,
                "protocol_ok": False,
                "ping_ms": None,
                "error": "timeout",
            }
        )
        out = asyncio.run(
            orch.reconcile_active_node(
                st,
                [node.model_dump()],
                clash_client=clash,
                selector_tag="vpn-select",
            )
        )
        assert out["action"] == "all_unavailable"
        for call in clash.select_outbound.call_args_list:
            assert call.args[1] != "direct"
    finally:
        st.close()


def test_nrpt_conflict_detector_and_summary_md() -> None:
    from netdoctor.diagnostics_bundle import _build_summary_md
    from netdoctor.probes import _inspect_nrpt_entries, format_nrpt_conflict_warning

    entries = [
        {
            "rule_id": "{1111-AG-DNS}",
            "namespaces": [".gemini.google.com", ".chatgpt.com"],
            "servers": "127.0.0.53",
            "comment": "ag_dns unlocker",
        },
        {
            "rule_id": "{2222-CORP}",
            "namespaces": [".corp.internal"],
            "servers": "10.0.0.2",
            "comment": "Corporate DNS",
        },
    ]
    conflicts = _inspect_nrpt_entries(entries)
    assert len(conflicts) == 1
    assert conflicts[0]["is_ag_dns"] is True
    assert "gemini.google.com" in conflicts[0]["matched_ai_domains"]
    assert "chatgpt.com" in conflicts[0]["matched_ai_domains"]

    warn = format_nrpt_conflict_warning(conflicts)
    assert "NRPT" in warn
    assert "127.0.0.53" in warn
    assert "ag_dns" in warn

    summary = _build_summary_md(
        user_comment="test",
        routing_mode="vpn_first",
        sup_state=None,
        sb_cfg=None,
        db_snapshot={},
        db_stats={"total": 0, "alive": 0, "transient_timeout": 0, "ru_exit": 0},
        netdoctor_log_text="",
        singbox_log_text="",
        nrpt_conflicts=conflicts,
    )
    assert "## Windows NRPT Conflicts" in summary
    assert "127.0.0.53" in summary
    assert "{1111-AG-DNS}" in summary


def test_vpn_overview_populates_top5_pool_and_rank() -> None:
    from netdoctor.api.routes_vpn import _build_vpn_overview

    nodes = [
        {
            "tag": f"NL-{i}",
            "display_name": f"NL {i}",
            "protocol": "vless",
            "server": f"198.51.100.{i}",
            "server_port": 443,
            "region": "nl",
            "alive": True,
            "ok": True,
            "cb_state": "closed",
            "https_verified": True,
            "ru_egress": False,
            # Inverted http_ttfb_ms vs ewma_rtt_ms/ping_ms: Top-5 must rank by ascending ewma_rtt_ms/ping_ms!
            "http_ttfb_ms": 900 - i * 100,
            "ewma_rtt_ms": 50 + i * 5,
            "ping_ms": 50 + i * 5,
        }
        for i in range(1, 7)
    ]
    nodes.extend(
        [
            {
                "tag": "RU-Tainted",
                "display_name": "RU",
                "protocol": "vless",
                "server": "198.51.100.20",
                "server_port": 443,
                "region": "nl",
                "alive": True,
                "ok": True,
                "cb_state": "closed",
                "https_verified": True,
                "ru_egress": True,
                "http_ttfb_ms": 20,
                "ping_ms": 15,
            },
            {
                "tag": "DE-Unverified",
                "display_name": "DE",
                "protocol": "vless",
                "server": "198.51.100.21",
                "server_port": 443,
                "region": "de",
                "alive": True,
                "ok": True,
                "cb_state": "closed",
                "https_verified": False,
                "ru_egress": False,
                "ping_ms": 10,
            },
            {
                "tag": "FR-Quarantined",
                "display_name": "FR",
                "protocol": "vless",
                "server": "198.51.100.22",
                "server_port": 443,
                "region": "fr",
                "alive": False,
                "ok": False,
                "cb_state": "open",
                "https_verified": True,
                "ru_egress": False,
                "http_ttfb_ms": 5,
                "ping_ms": 5,
            },
        ]
    )
    fake_eng = MagicMock()
    fake_eng.get_status_snapshot.return_value = {
        "vpn_nodes": nodes,
        "vpn_policy": {"mode": "auto", "sticky_ip": True},
        "orchestrators": {"vpn": {"best_node": "NL-1"}},
    }
    ov = _build_vpn_overview(fake_eng)
    assert ov.top5_pool == ["NL-1", "NL-2", "NL-3", "NL-4", "NL-5"]
    by_tag = {n.tag: n for n in ov.nodes}
    assert by_tag["NL-1"].top5_rank == 1
    assert by_tag["NL-5"].top5_rank == 5
    assert by_tag["NL-6"].top5_rank is None
    assert by_tag["RU-Tainted"].top5_rank is None
    assert by_tag["DE-Unverified"].top5_rank is None
    assert by_tag["FR-Quarantined"].top5_rank is None


def test_engine_trigger_apply_configs_verified_top5_matches_routes_vpn_sort(tmp_path: Path) -> None:
    from unittest.mock import patch
    from netdoctor.core.engine import NetdoctorEngine

    eng = NetdoctorEngine(
        db_path=tmp_path / "top5.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "hybrid")
        raw_nodes = []
        for i in range(1, 7):
            tag = f"NL-{i}"
            raw_nodes.append(
                {
                    "tag": tag,
                    "protocol": "vless",
                    "server": f"198.51.100.{i}",
                    "server_port": 443,
                    "region": "eu",
                    "enabled": True,
                    "raw_outbound": {
                        "type": "vless",
                        "tag": tag,
                        "server": f"198.51.100.{i}",
                        "server_port": 443,
                        "uuid": "00000000-0000-0000-0000-000000000001",
                    },
                }
            )
            st.upsert_vpn_node_health(
                {
                    "node_tag": tag,
                    "cb_state": "closed",
                    "https_verified": True,
                    "ru_egress": False,
                    "ewma_rtt_ms": 50 + i * 5,
                    "http_ttfb_ms": 900 - i * 100,
                }
            )
        st.save_subscription("sub1", "https://sub.example.invalid/s", raw_nodes)
        captured: dict[str, object] = {}

        def _capture_sb(*args, **kwargs):
            captured["verified_top5_tags"] = kwargs.get("verified_top5_tags")
            Path(kwargs["output_path"]).write_text("{}", encoding="utf-8")

        with patch("netdoctor.core.engine.generate_singbox_config", side_effect=_capture_sb):
            eng.trigger_apply_configs()

        assert captured["verified_top5_tags"] == ["NL-1", "NL-2", "NL-3", "NL-4", "NL-5"]
    finally:
        eng.close_storage()


def test_antigravity_processes_unbypassed_and_hosts_in_rs_ai(tmp_path: Path) -> None:
    from netdoctor.config_gen import build_singbox_rulesets_payload
    from netdoctor.self_exclusion import DEFAULT_BYPASS_PROCESSES, PROTECTED_UNLOCKER_PROCESSES

    excluded_procs = (
        "Antigravity.exe",
        "language_server_windows_x64.exe",
        "language_server.exe",
        "agy.exe",
    )
    for proc in excluded_procs:
        assert proc not in PROTECTED_UNLOCKER_PROCESSES
        assert proc not in DEFAULT_BYPASS_PROCESSES

    antigravity_hosts = (
        "antigravity.google",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "aicode.googleapis.com",
        "aiplatform.googleapis.com",
        "businessaicode.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "oauth2.googleapis.com",
        "accounts.google.com",
        "www.googleapis.com",
        "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
        "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    )

    decisions = [
        Decision(network_key="AS1:home", domain="oauth2.googleapis.com", protocol=Protocol.TLS, layer="direct", status="active", pinned=False),
        Decision(network_key="AS1:home", domain="www.googleapis.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_rostelecom_multidisorder", status="active", pinned=False),
    ]
    node = _vless_node("NL-Clean")
    rules_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[node],
        output_path=tmp_path / "sing-box.json",
        ruleset_dir=rules_dir,
        write_rulesets=True,
        enable_tun=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
    )

    route_rules = cfg["route"]["rules"]
    proc_bypass = route_rules[0]["process_name"]
    for proc in excluded_procs:
        assert proc not in proc_bypass

    proc_dns_rule = next(
        (r for r in cfg["dns"]["rules"] if r.get("server") == "dns-local" and r.get("process_name")),
        None,
    )
    assert proc_dns_rule is not None
    for proc in excluded_procs:
        assert proc not in proc_dns_rule["process_name"]

    payload = build_singbox_rulesets_payload(
        decisions,
        has_usable_vpn=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
    )
    rs_ai = set(payload["rs-ai"][0]["domain_suffix"])
    rs_direct = {d for r in payload.get("rs-direct", []) for d in r.get("domain_suffix", [])}
    rs_doh = {d for r in payload.get("rs-doh", []) for d in r.get("domain_suffix", [])}
    rs_smartdns = {d for r in payload.get("rs-smartdns", []) for d in r.get("domain_suffix", [])}

    for host in (*antigravity_hosts, "google.com"):
        assert host in rs_ai, f"Missing {host} in rs-ai"
        assert host not in rs_smartdns, f"Unexpected {host} in rs-smartdns"

    for host in ("google.com", "accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com", "antigravity.google"):
        assert host not in rs_direct, f"Unexpected {host} in rs-direct"
        assert host not in rs_doh, f"Unexpected {host} in rs-doh"

    assert "run.app" not in rs_ai

    rs_ai_route = next(r for r in route_rules if r.get("rule_set") == ["rs-ai"])
    rs_ai_dns = next(r for r in cfg["dns"]["rules"] if r.get("rule_set") == ["rs-ai"])
    assert rs_ai_route["outbound"] == "vpn-select"
    assert rs_ai_dns["server"] == "dns-vpn"


def test_google_auth_hosts_excluded_from_ai_fail_closed(tmp_path: Path) -> None:
    auth_hosts = {"google.com", "accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"}
    ai_hosts = {"gemini.google.com", "antigravity.google", "cloudcode-pa.googleapis.com", "chatgpt.com"}

    # Alive VPN: Google auth hosts stay in rs-ai (vpn-select + dns-vpn).
    alive_payload = build_singbox_rulesets_payload(
        [],
        has_usable_vpn=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
        vpn_all_dead=False,
    )
    alive_ai = set(alive_payload["rs-ai"][0]["domain_suffix"])
    assert auth_hosts <= alive_ai
    assert ai_hosts <= alive_ai

    # Dead VPN (ruleset payload): auth hosts are excluded, AI hosts remain in rs-ai.
    dead_payload = build_singbox_rulesets_payload(
        [],
        has_usable_vpn=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_ai",
        vpn_all_dead=True,
    )
    dead_ai = set(dead_payload["rs-ai"][0]["domain_suffix"])
    assert auth_hosts.isdisjoint(dead_ai)
    assert ai_hosts <= dead_ai

    # Dead VPN (generate_singbox_config with all nodes quarantined): inline & ruleset reject rules exclude auth hosts.
    node = _vless_node("NL-Dead")
    for rules_dir in (tmp_path / "rules", None):
        cfg = generate_singbox_config(
            decisions=[],
            vpn_nodes=[node],
            output_path=tmp_path / ("sb_rs.json" if rules_dir else "sb_inline.json"),
            ruleset_dir=rules_dir,
            write_rulesets=bool(rules_dir),
            routing_mode="vpn_first",
            stack_mode="hybrid",
            ai_route="vpn_ai",
            quarantined_tags={"NL-Dead"},
        )
        reject_doms: set[str] = set()
        for r in cfg["route"]["rules"]:
            if r.get("action") == "reject" and not (r.get("network") == "udp" and r.get("port") == 443):
                reject_doms.update(r.get("domain_suffix") or ())
                if r.get("rule_set") == ["rs-ai"] and rules_dir:
                    rs_ai = __import__("json").loads((rules_dir / "rs-ai.json").read_text(encoding="utf-8"))
                    for rr in rs_ai.get("rules", []):
                        reject_doms.update(rr.get("domain_suffix") or ())
        assert auth_hosts.isdisjoint(reject_doms), f"Auth hosts leaked into reject: {auth_hosts & reject_doms}"
        assert ai_hosts <= reject_doms


def test_tg_ws_proxy_script_routes_via_vpn_in_hybrid_not_dpi_only(tmp_path: Path) -> None:
    from netdoctor.config_gen import TELEGRAM_CIDRS

    node = _vless_node("NL-Live")
    stale_decs = [
        Decision(
            network_key="k",
            domain="kws2.web.telegram.org",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            pinned=False,
        ),
        Decision(
            network_key="k",
            domain="kws4.web.telegram.org",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="auto_demotion",
            status="active",
            pinned=False,
        ),
    ]
    rules_dir = tmp_path / "rules"
    cfg_hybrid = generate_singbox_config(
        decisions=stale_decs,
        vpn_nodes=[node],
        output_path=tmp_path / "sb_hybrid.json",
        ruleset_dir=rules_dir,
        write_rulesets=True,
        enable_tun=True,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        telegram_mode="mtproto",
    )
    rs_direct = __import__("json").loads((rules_dir / "rs-direct.json").read_text(encoding="utf-8"))
    direct_doms = {d for r in rs_direct.get("rules", []) for d in r.get("domain_suffix", [])}
    assert "kws2.web.telegram.org" not in direct_doms
    assert "kws4.web.telegram.org" not in direct_doms

    rules = cfg_hybrid["route"]["rules"]
    all_rule_procs = {p.lower() for r in rules for p in (r.get("process_name") or ())}
    assert "python.exe" not in all_rule_procs
    assert "pythonw.exe" not in all_rule_procs

    tg_dom_idx = next(
        i for i, r in enumerate(rules)
        if r.get("outbound") == "vpn-select" and r.get("domain_suffix") == ["web.telegram.org"]
    )
    tg_cidr_idx = next(
        i for i, r in enumerate(rules)
        if r.get("outbound") == "vpn-select" and r.get("ip_cidr") == list(TELEGRAM_CIDRS)
    )
    assert "web.telegram.org" not in direct_doms
    catch_all_idx = next(
        i for i, r in enumerate(rules)
        if r.get("outbound") == "vpn-select" and r.get("protocol") == ["tls", "http"]
    )
    assert tg_dom_idx < catch_all_idx
    assert tg_cidr_idx < catch_all_idx
    for r in rules:
        if r.get("outbound") == "direct" and r.get("domain"):
            assert "kws2.web.telegram.org" not in r["domain"]
            assert "kws4.web.telegram.org" not in r["domain"]

    # dpi_only: Telegram WS & CIDRs are NOT forced to vpn-select.
    cfg_dpi = generate_singbox_config(
        decisions=stale_decs,
        vpn_nodes=[],
        output_path=tmp_path / "sb_dpi.json",
        enable_tun=True,
        routing_mode="no_vpn",
        stack_mode="dpi_only",
        telegram_mode="mtproto",
    )
    assert not any(
        r.get("outbound") == "vpn-select"
        and (r.get("domain_suffix") == ["web.telegram.org"] or r.get("ip_cidr") == list(TELEGRAM_CIDRS))
        for r in cfg_dpi["route"]["rules"]
    )


def test_nrpt_conflict_reported_in_preflight_not_dns_alert(tmp_path: Path, monkeypatch) -> None:
    from netdoctor.api.routes_core import build_status_response

    fake_conflicts = [
        {
            "rule_id": "{AG-1}",
            "namespaces": [".gemini.google.com"],
            "servers": ["127.0.0.53"],
            "matched_ai_domains": ["gemini.google.com"],
            "is_ag_dns": True,
        }
    ]
    monkeypatch.setattr("netdoctor.core.engine.detect_conflicting_nrpt_rules", lambda: fake_conflicts)
    monkeypatch.setattr("netdoctor.core.engine.detect_external_bypass_active", lambda _d: False)

    eng = _make_engine(tmp_path)
    snap = eng.get_status_snapshot()
    assert snap["dns_alert"] is None
    assert any(it["id"] == "nrpt_conflict" for it in snap["preflight"]["issues"])

    resp = build_status_response(eng)
    assert resp.dns_alert is None
    assert any(it.id == "nrpt_conflict" and "NRPT" in it.detail for it in resp.preflight_issues)

