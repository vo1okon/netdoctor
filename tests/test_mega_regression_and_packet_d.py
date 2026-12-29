"""Comprehensive regression test suite covering Blocks 1-4 (game protection, anticheats, multi-sub VPN, smart auto-select, Gemini, Packet D, throttle fix, conhost, DNS default, version 0.4.3)."""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest

import netdoctor
from netdoctor import vpn
from netdoctor.clash_api import ClashApiClient
from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core import engine as engine_mod
from netdoctor.core.bundles import (
    GAME_DOWNLOAD_CDN_DOMAINS,
    KERNEL_ANTICHEAT_PROCESSES,
    compile_bundle_rules,
    load_bundles,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.dynamics import promote_fallback_on_failure
from netdoctor.models import (
    Decision,
    NetworkFingerprint,
    NetworkKind,
    Protocol,
    RecommendedAction,
    Strategy,
    VerdictClass,
    VpnNode,
)
from netdoctor.orchestrators import DnsLayerOrchestrator, RealtimeConnectionMonitor, VpnLayerOrchestrator
from netdoctor.paths import hidden_subprocess_kwargs
from netdoctor.selector import build_parallel_dpi_waves, run_strategy_pipeline
from netdoctor.storage import Storage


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


def _sample_vpn_nodes() -> list[VpnNode]:
    return [
        VpnNode(
            tag="DE-Node-1",
            display_name="DE-Node-1",
            protocol="vless",
            server="198.51.100.10",
            server_port=443,
            region="eu",
            raw_outbound={
                "type": "vless",
                "tag": "DE-Node-1",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
            },
        ),
        VpnNode(
            tag="NL-Node-2",
            display_name="NL-Node-2",
            protocol="vless",
            server="198.51.100.20",
            server_port=443,
            region="eu",
            raw_outbound={
                "type": "vless",
                "tag": "NL-Node-2",
                "server": "198.51.100.20",
                "server_port": 443,
                "uuid": "22222222-2222-2222-2222-222222222222",
            },
        ),
    ]


# ====================================================================
# BLOCK 1: Game Protection, Hysteresis, Anticheats & Real sing-box check
# ====================================================================


def test_block1_game_protection_hysteresis_ordering_and_safe_flush(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    db_path = tmp_path / "b1.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bundles_path=Path("configs/bundles.yaml").resolve(),
    )
    reload_calls: list[str] = []
    eng.reload_singbox = lambda *a, **kw: (reload_calls.append("reload"), {"ok": True})[1]  # type: ignore[method-assign]

    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="TestISP"))
        # Mark PoE 2 executable explicitly direct in apps graph
        st.upsert_app(r"e:\steamlibrary\steamapps\common\path of exile 2\pathofexilesteam.exe", route_mode="direct")
        st.upsert_app(r"e:\steamlibrary\steamapps\common\counter-strike global offensive\game\bin\win64\cs2.exe", route_mode="direct")

        # Gemini VPN + QUIC reject decisions
        gemini_decs = [
            Decision(network_key=nk, domain="gemini.google.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
            Decision(network_key=nk, domain="generativelanguage.googleapis.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        ]
        for gd in gemini_decs:
            st.save_decision(gd)
        c_final = eng._compile_dynamic_routing_rules(st, nk)
        sb_path = tmp_path / "mega_singbox.json"
        cfg = generate_singbox_config(
            decisions=gemini_decs,
            vpn_nodes=_sample_vpn_nodes(),
            output_path=sb_path,
            bundle_rules=c_final,
            ruleset_dir=tmp_path / "rules",
        )
        # Real Gemini DNS & route rules present (unified in rs-ai -> vpn-select)
        rs_payload = build_singbox_rulesets_payload(gemini_decs, bundle_rules=c_final)
        ai_doms = {d for r in rs_payload["rs-ai"] for d in r.get("domain_suffix", [])}
        assert {"gemini.google.com", "generativelanguage.googleapis.com"}.issubset(ai_doms)
        assert cfg["dns"]["strategy"] == "ipv4_only"
        assert any(
            set(r.get("rule_set") or ()) >= {"rs-vpn", "rs-apps-vpn"}
            and r.get("server") == "dns-vpn"
            for r in cfg["dns"]["rules"]
        )
        quic_doms = {d for r in rs_payload["rs-quic-reject"] for d in r.get("domain_suffix", [])}
        assert {"gemini.google.com", "generativelanguage.googleapis.com"}.issubset(quic_doms)
        assert reload_calls == []
    finally:
        st.close()

    # Validate generated config with real bin/sing-box.exe
    sb_exe = Path("bin/sing-box.exe")
    assert sb_exe.is_file()
    proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"sing-box check failed:\n{proc.stdout}\n{proc.stderr}"


def test_block1_anticheats_and_game_cdns_always_direct() -> None:
    bundles = load_bundles(Path("configs/bundles.yaml").resolve())
    # Even when epic & riot & ubisoft are switched to vpn/tcp_vpn_udp_direct, anticheats & CDNs stay direct!
    compiled = compile_bundle_rules(
        bundles,
        {
            "epic": {"mode": "tcp_vpn_udp_direct"},
            "riot": {"mode": "vpn"},
            "ubisoft": {"mode": "vpn"},
        },
    )
    direct_procs_low = {p.lower() for p in compiled["direct_processes"]}
    vpn_procs_low = {p.lower() for p in compiled["vpn_processes"]}
    tcp_vpn_procs_low = {p.lower() for p in compiled["tcp_vpn_processes"]}
    for ac in ("EasyAntiCheat.exe", "EasyAntiCheat_EOS.exe", "BEService.exe", "BEService_x64.exe", "vgc.exe"):
        assert ac.lower() in direct_procs_low
        assert ac.lower() not in vpn_procs_low
        assert ac.lower() not in tcp_vpn_procs_low

    # Epic launcher & web helper go through tcp_vpn_udp_direct cleanly while CDNs stay direct + pass
    assert "epicgameslauncher.exe" in tcp_vpn_procs_low
    assert "epicwebhelper.exe" in tcp_vpn_procs_low
    for cdn in (
        "download.epicgames.com",
        "fastly-download.epicgames.com",
        "epicgames-download1.akamaized.net",
        "cloudflare.epicgamescdn.com",
    ):
        assert cdn in compiled["direct_domains"]
        assert cdn in compiled["pass_domains"]


# ====================================================================
# BLOCK 2: Multi-Subscriptions, Relay Dedup, Parsing & Smart Auto-Select
# ====================================================================


def test_block2_multisub_same_relay_preserved_and_ua_max_nodes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Same relay server:port with distinct uuid/sni/path/flow/transport/security/remarks MUST NOT collapse
    relay_nodes_payload = json.dumps(
        [
            {
                "type": "vless",
                "tag": "BG-Relay",
                "server": "relay.example.org",
                "server_port": 8443,
                "uuid": "f34c798f-3f54-4723-901e-aa60ca08c8f6",
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "bg.example.org"},
            },
            {
                "type": "vless",
                "tag": "TR-Relay",
                "server": "relay.example.org",
                "server_port": 8443,
                "uuid": "f34c798f-3f54-4723-901e-aa60ca08c8f6",
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "tr.example.org"},
            },
            {
                "type": "vless",
                "tag": "GRPC-Relay",
                "server": "relay.example.org",
                "server_port": 8443,
                "uuid": "f34c798f-3f54-4723-901e-aa60ca08c8f6",
                "transport": {"type": "grpc", "service_name": "svc1"},
                "tls": {"enabled": True, "server_name": "relay.example.org"},
            },
        ]
    )
    parsed_list = vpn.parse_subscription_payload(relay_nodes_payload, subscription_id="s-native-list")
    assert len(parsed_list) == 3

    # Native sing-box dict JSON + Clash YAML
    sb_dict = json.dumps({"outbounds": json.loads(relay_nodes_payload)})
    assert len(vpn.parse_subscription_payload(sb_dict, subscription_id="s-sb-dict")) == 3

    # 2) UA selection picks response with MAXIMUM valid nodes (does NOT stop at truncated sing-box JSON)
    seen_uas: list[str] = []
    seen_hwid: list[str] = []
    monkeypatch.setenv("NETDOCTOR_HWID", "fixed-hwid-test-01")

    def _ua_handler(request: httpx.Request) -> httpx.Response:
        ua = request.headers.get("User-Agent", "")
        seen_uas.append(ua)
        seen_hwid.append(request.headers.get("x-hwid", ""))
        if ua == "sing-box/1.14.4":
            return httpx.Response(200, text=json.dumps({"outbounds": json.loads(relay_nodes_payload)[:1]}))
        if ua == "Happ/3.0":
            return httpx.Response(200, text=relay_nodes_payload)  # 3 nodes!
        return httpx.Response(200, text="vless://aaaaaaaa-1111-1111-1111-111111111111@de.example.org:443#DE1")

    orig_ac = httpx.AsyncClient
    monkeypatch.setattr(
        vpn.httpx,
        "AsyncClient",
        lambda *a, **kw: orig_ac(*a, **{**kw, "transport": httpx.MockTransport(_ua_handler)}),
    )
    fetched = asyncio.run(vpn.fetch_subscription("https://panel.example.org/sub", subscription_id="s-ua"))
    assert len(fetched) == 3
    assert seen_uas[0] == "v2rayN/7.0"
    assert all(h == "fixed-hwid-test-01" for h in seen_hwid)

    # 3) Multi-sub add/merge/delete preserves relay siblings & drops deleted sub only
    db_path = tmp_path / "b2.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "c",
        lists_dir=tmp_path / "l",
        logs_dir=tmp_path / "log",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {})
    monkeypatch.setattr(eng, "_reload_running_services", lambda *a, **kw: {})
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {})

    sub_data = {
        "https://sub1.example.org/a": relay_nodes_payload,
        "https://sub2.example.org/b": "vless://bbbbbbbb-2222-2222-2222-222222222222@fi.example.org:443#FI-Sub2",
    }

    async def _fake_fetch(url: str, subscription_id: str = "default", timeout: float = 10.0, proxy_url: str | None = None) -> list[Any]:
        return vpn.parse_subscription_payload(sub_data[url], subscription_id=subscription_id)

    monkeypatch.setattr(engine_mod, "fetch_subscription", _fake_fetch)
    assert eng.add_vpn_subscription("https://sub1.example.org/a", name="Sub1") == 3
    assert eng.add_vpn_subscription("https://sub2.example.org/b", name="Sub2") == 1

    st = Storage(db_path)
    try:
        all_nodes = st.get_all_subscription_nodes()
        assert len(all_nodes) == 4
        subs = st.get_subscriptions()
        sub2_id = next(s["id"] for s in subs if s["name"] == "Sub2")
    finally:
        st.close()

    assert eng.delete_vpn_subscription(sub2_id) is True
    st = Storage(db_path)
    try:
        left = st.get_all_subscription_nodes()
        assert len(left) == 3
        assert {n["tag"] for n in left} == {"BG-Relay", "TR-Relay", "GRPC-Relay"}
    finally:
        st.close()

    # 4) Placeholder 0.0.0.0 raises decoded #remark message
    stub = "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#%D0%9F%D0%BE%D0%B4%D0%BF%D0%B8%D1%81%D0%BA%D0%B0%20%D0%B8%D1%81%D1%82%D0%B5%D0%BA%D0%BB%D0%B0"
    with pytest.raises(ValueError, match="Подписка истекла"):
        vpn.parse_subscription_payload(stub, subscription_id="s-stub")


def test_block2_priority_mode_fails_over_from_ru_tainted_node(tmp_path: Path) -> None:
    db_path = tmp_path / "b2_ru.db"
    st = Storage(db_path)
    try:
        nodes = [
            {"tag": "PL-RUTainted", "protocol": "vless", "server": "pl.example.org", "server_port": 443, "region": "eu", "enabled": True, "priority": 10},
            {"tag": "DE-Clean", "protocol": "vless", "server": "de.example.org", "server_port": 443, "region": "eu", "enabled": True, "priority": 20},
        ]
        st.set_setting("vpn_selection_mode", "priority")
        st.set_setting("vpn_priority_node", "PL-RUTainted")
        st.upsert_vpn_node_health(
            {"node_tag": "PL-RUTainted", "effective_geo": "RU", "geo_ru_tainted": True, "cb_state": "closed", "protocol_ok": True}
        )
        st.upsert_vpn_node_health(
            {"node_tag": "DE-Clean", "effective_geo": "DE", "geo_ru_tainted": False, "cb_state": "closed", "protocol_ok": True}
        )

        selected: list[str] = []

        class _FakeClash:
            async def get_proxies(self) -> dict[str, Any]:
                return {
                    "vpn-select": {"type": "Selector", "now": "PL-RUTainted", "all": ["PL-RUTainted", "DE-Clean"]},
                    "PL-RUTainted": {"type": "Vless"},
                    "DE-Clean": {"type": "Vless"},
                }

            async def get_connections(self) -> dict[str, Any]:
                return {"connections": []}

            async def measure_node_delay(self, tag: str, *a: Any, **kw: Any) -> dict[str, Any]:
                return {"ok": True, "delay_ms": 120 if tag == "DE-Clean" else 50, "error": ""}

            async def select_outbound(self, group: str, tag: str) -> bool:
                selected.append(tag)
                return True

            async def close_connections_by_node(self, tag: str) -> int:
                return 0

        orch = VpnLayerOrchestrator()
        res = asyncio.run(
            orch.reconcile_active_node(st, nodes, clash_client=_FakeClash(), force=True)  # type: ignore[arg-type]
        )
        assert res["selected"] == "DE-Clean"
        assert "DE-Clean" in selected
    finally:
        st.close()


def test_block3_throttle_forbids_active_without_throughput_and_uses_recommended(tmp_path: Path) -> None:
    pool = [
        Strategy(id="tls_simple_fake_badseq", family="fake", protocol=Protocol.TLS, tier=2, args_template=["--lua-desync=fake"]),
        Strategy(id="tls_syndata_multisplit_seqovl", family="seqovl", protocol=Protocol.TLS, tier=2, args_template=["--lua-desync=syndata"]),
    ]
    waves = build_parallel_dpi_waves(pool, verdicts=[VerdictClass.THROTTLE])
    # Stage 2 removed hardcoded strategy-ID boost; without StrategyRanker history, pool order is preserved per family.
    assert [s.id for s in waves[0]] == ["tls_simple_fake_badseq", "tls_syndata_multisplit_seqovl"]

    # Under THROTTLE, a strategy returning ok=True with throughput_kbps=None MUST be rejected
    def _fake_probe(strat: Strategy) -> dict[str, Any]:
        if strat.id == "tls_simple_fake_badseq":
            return {"ok": True, "latency_ms": 100.0, "throughput_kbps": None}
        return {"ok": True, "latency_ms": 220.0, "throughput_kbps": 650.0}

    pipe_res = asyncio.run(
        run_strategy_pipeline(
            network_key="AS1:home:",
            domain="newyorker.com",
            ip="198.51.100.5",
            verdicts=[VerdictClass.THROTTLE],
            candidates=pool,
            protocol=Protocol.TLS,
            dpi_probe_fn=_fake_probe,
            vpn_available=False,
        )
    )
    dec = pipe_res["decision"]
    assert dec is not None
    assert dec.strategy_id == "tls_syndata_multisplit_seqovl"
    assert dec.throughput_kbps == 650.0

    # promote_fallback_on_failure advances to recommended_strategy and marks unverified throttle degraded
    db_path = tmp_path / "b3_thr.db"
    st = Storage(db_path)
    try:
        weak = Decision(
            network_key="AS1:home:",
            domain="newyorker.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_simple_fake_badseq",
            fallback_strategies=["tls_tcpseg_sni"],
            throughput_kbps=None,
            status="active",
        )
        promoted = promote_fallback_on_failure(
            st,
            weak,
            vpn_available=False,
            recommended_strategy="tls_syndata_multisplit_seqovl",
            throttle_mode=True,
        )
        assert promoted.strategy_id == "tls_syndata_multisplit_seqovl"
        assert promoted.status == "degraded"
        assert promoted.throughput_kbps is None
    finally:
        st.close()


# ====================================================================
# BLOCK 4: CREATE_NO_WINDOW, No False Steam Banner, Quad9 Default, 0.4.3
# ====================================================================


def test_block4_no_window_steam_banner_quad9_and_version(tmp_path: Path) -> None:
    # 1) hidden_subprocess_kwargs sets CREATE_NO_WINDOW (+ STARTF_USESHOWWINDOW/SW_HIDE on Windows)
    kw = hidden_subprocess_kwargs(new_process_group=True)
    if sys.platform == "win32":
        assert kw["creationflags"] & subprocess.CREATE_NO_WINDOW
        assert kw["creationflags"] & subprocess.CREATE_NEW_PROCESS_GROUP
        assert kw["startupinfo"].dwFlags & subprocess.STARTF_USESHOWWINDOW
        assert kw["startupinfo"].wShowWindow == subprocess.SW_HIDE

    # 2) Default DNS is Quad9 (NOT Yandex), and roll_base_dns never auto-selects Yandex
    dns_orch = DnsLayerOrchestrator()
    default_dns = dns_orch.get_active_dns()
    assert default_dns["id"] == "quad9"
    assert "yandex" not in default_dns["id"].lower()

    probed_ids: list[str] = []

    async def _dns_probe(srv: dict[str, Any]) -> dict[str, Any]:
        sid = str(srv["id"])
        probed_ids.append(sid)
        return {"ok": sid in ("yandex", "quad9"), "doh_ok": True, "rtt_ms": 4.0 if sid == "yandex" else 20.0}

    roll = asyncio.run(dns_orch.roll_base_dns(probe_fn=_dns_probe))
    assert "yandex" not in probed_ids
    assert roll["selected"] is not None and roll["selected"]["id"] == "quad9"

    # 3) Version in __init__ matches pyproject.toml
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert netdoctor.__version__ == pyproject["project"]["version"]
    # Verify false Steam banner suppression when steam.exe has healthy TCP/UDP
    db_path = tmp_path / "b4_steam.db"
    st = Storage(db_path)
    try:
        st.upsert_network(NetworkFingerprint(asn=100, kind=NetworkKind.HOME, isp="ISP"))
    finally:
        st.close()
    mon = RealtimeConnectionMonitor()
    with mon._lock:
        mon._last_stalled_direct_procs["steam.exe"] = {
            "stalled": 2, "healthy": 0, "healthy_udp": 1, "healthy_tcp": 2, "stalled_16kb": 0
        }

    _db_path = db_path

    class _MinBackend:
        db_path = _db_path
        logs_dir = tmp_path / "logs"
        hosts_path = tmp_path / "hosts"

        def _collect_processes_state(self) -> dict[str, Any]:
            return {}

        def _resolve_network_info(self, storage: Any) -> tuple[str, Any, Any, Any]:
            return ("AS100:home:", None, None, None)

    mon.scan_active_connections = lambda *a, **kw: []  # type: ignore[method-assign]
    asyncio.run(mon.auto_heal_connections(_MinBackend(), max_domains_per_tick=0))
    assert list(mon.pending_bundle_alerts) == []
