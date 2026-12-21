"""Regression tests for YouTube/googlevideo cluster & stream probing, Gemini clean_egress/vpn-ai, MAIN/AI UI, and hang watchdog."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import (
    get_ai_cluster_domains,
    get_atomic_cluster_domains,
    get_stream_probe_spec,
    is_stream_domain,
)
from netdoctor.gui import format_active_route_header, format_clean_egress_status
from netdoctor.hang_watchdog import UiHangWatchdog
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.orchestrators import select_best_ai_node
from netdoctor.probes import probe_stream_shard
from netdoctor.storage import Storage
from netdoctor.vpn import probe_clean_egress_detailed_via_proxy


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )


def _sample_nodes() -> list[VpnNode]:
    return [
        VpnNode(
            tag="🇺🇸нью-йорк AI =0",
            protocol="vless",
            server="93.157.138.247",
            server_port=443,
            region="us",
            priority=1,
            enabled=True,
            raw_outbound={"type": "vless", "tag": "🇺🇸нью-йорк AI =0", "server": "93.157.138.247", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111", "tls": {"enabled": True, "server_name": "example.com"}},
        ),
        VpnNode(
            tag="🇪🇺 🤖 AI",
            protocol="vless",
            server="neuroseti.claudpath.com",
            server_port=8443,
            region="eu",
            priority=2,
            enabled=True,
            raw_outbound={"type": "vless", "tag": "🇪🇺 🤖 AI", "server": "neuroseti.claudpath.com", "server_port": 8443, "uuid": "22222222-2222-2222-2222-222222222222", "tls": {"enabled": True, "server_name": "neuroseti.claudpath.com"}},
        ),
        VpnNode(
            tag="🇳🇱амстердам =0",
            protocol="vless",
            server="157.173.30.213",
            server_port=443,
            region="eu",
            priority=3,
            enabled=True,
            raw_outbound={"type": "vless", "tag": "🇳🇱амстердам =0", "server": "157.173.30.213", "server_port": 443, "uuid": "33333333-3333-3333-3333-333333333333", "tls": {"enabled": True, "server_name": "example.org"}},
        ),
    ]


# ------------------------------------------------------------------ Block 1: YouTube / googlevideo.com


def test_youtube_services_yaml_atomic_cluster_and_stream_spec() -> None:
    atomic = get_atomic_cluster_domains("youtube.com")
    assert "youtube.com" in atomic
    assert "googlevideo.com" in atomic
    assert "ytimg.com" in atomic
    assert get_atomic_cluster_domains("googlevideo.com") == atomic

    spec = get_stream_probe_spec("youtube.com")
    assert spec is not None
    assert "googlevideo.com" in spec["domains"]
    assert spec["require_throughput"] is True
    assert is_stream_domain("googlevideo.com") is True
    assert is_stream_domain("rr5---sn-8ph2xajvh-n8vs.googlevideo.com") is True
    assert is_stream_domain("youtube.com") is False


def test_hot_reload_does_not_wipe_youtube_dpi_when_companion_on_vpn(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        nk, _, _, _ = eng._resolve_network_info(st)
        eng._seed_default_strategies(st)
        st.save_decision(
            Decision(
                network_key=nk,
                domain="lh3.googleusercontent.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
            )
        )
        for dom in ("youtube.com", "googlevideo.com", "ytimg.com"):
            st.save_decision(
                Decision(
                    network_key=nk,
                    domain=dom,
                    protocol=Protocol.TLS,
                    layer="dpi",
                    strategy_id="tls_rostelecom_multidisorder",
                    status="active",
                    pinned=True,
                )
            )
    finally:
        st.close()

    res = eng.apply_dpi_route_hot_reload("youtube.com", "tls_rostelecom_multidisorder", layer="dpi")
    assert res["ok"] is True
    tsv_text = (eng.configs_dir / "dpi_routes.tsv").read_text(encoding="utf-8")
    tsv_hosts = {line.split("\t")[0] for line in tsv_text.splitlines() if "\t" in line}
    assert "youtube.com" in tsv_hosts
    assert "googlevideo.com" in tsv_hosts
    assert "ytimg.com" in tsv_hosts
    assert "youtubei.googleapis.com" in tsv_hosts


def test_probe_stream_shard_rejects_bare_googlevideo_root() -> None:
    res = asyncio.run(probe_stream_shard("googlevideo.com", stream_domain="googlevideo.com"))
    assert res["ok"] is False
    assert res["stage"] == "stream_shard_required"


def test_pin_youtube_syncs_atomic_cluster_and_vpn_first_rulesets(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.save_subscription("sub1", "https://example.com/sub", [n.model_dump() for n in _sample_nodes()])
        nk, _, _, _ = eng._resolve_network_info(st)
        eng._seed_default_strategies(st)
        # Start with googlevideo.com on VPN and youtube.com on unpinned DPI
        st.save_decision(
            Decision(
                network_key=nk,
                domain="googlevideo.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="youtube.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_rostelecom_multidisorder",
                status="active",
                pinned=False,
            )
        )
    finally:
        st.close()

    eng.pin_domain_strategy("youtube.com", "tls", "dpi", "tls_rostelecom_multidisorder", pinned=True)

    st2 = Storage(eng.db_path)
    try:
        decs = {(d.domain, d.protocol.value): d for d in st2.get_decisions(nk, active_only=True)}
        assert decs[("youtube.com", "tls")].layer == "dpi"
        assert decs[("youtube.com", "tls")].pinned is True
        assert decs[("googlevideo.com", "tls")].layer == "dpi"
        assert decs[("googlevideo.com", "tls")].pinned is True
    finally:
        st2.close()

    rs_direct = json.loads((eng.configs_dir / "rules" / "rs-direct.json").read_text(encoding="utf-8"))
    rs_doh = json.loads((eng.configs_dir / "rules" / "rs-doh.json").read_text(encoding="utf-8"))
    rs_vpn = json.loads((eng.configs_dir / "rules" / "rs-vpn.json").read_text(encoding="utf-8"))
    direct_doms = set(rs_direct["rules"][0]["domain_suffix"])
    doh_doms = set(rs_doh["rules"][0]["domain_suffix"])
    vpn_doms = set(rs_vpn["rules"][0]["domain_suffix"]) if rs_vpn["rules"] else set()
    assert "youtube.com" in direct_doms and "googlevideo.com" in direct_doms
    assert "youtube.com" in doh_doms and "googlevideo.com" in doh_doms
    assert "googlevideo.com" not in vpn_doms


def test_find_best_bypass_escalates_youtube_cluster_when_stream_shard_fails_dpi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.engine as eng_mod

    eng = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.save_subscription("sub1", "https://example.com/sub", [n.model_dump() for n in _sample_nodes()])
        nk, _, _, _ = eng._resolve_network_info(st)
        eng._seed_default_strategies(st)
        st.upsert_vpn_node_health(
            {
                "node_tag": "🇪🇺 🤖 AI",
                "cb_state": "closed",
                "effective_geo": "NL",
                "geo_ru_tainted": 0,
                "target_caps": {"clean_egress": True, "clean_egress_reason": "gemini_ok(AU)"},
            }
        )
    finally:
        st.close()

    async def fake_pipeline(**kwargs: Any) -> dict[str, Any]:
        return {
            "decision": Decision(
                network_key=kwargs["network_key"],
                domain=kwargs["domain"],
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_rostelecom_multidisorder",
                ttfb_ms=120.0,
            ),
            "tried": [{"layer": "dpi", "strategy_id": "tls_rostelecom_multidisorder", "ok": True}],
            "budget": "interactive",
            "requires_admin": False,
            "skipped": None,
        }

    async def fake_discover(url: str, rx: str, *, proxy_url: str | None = None, timeout: float = 4.0) -> str | None:
        return "rr1---sn-2oaig5-5f.googlevideo.com" if proxy_url else "rr5---sn-8ph2xajvh-n8vs.googlevideo.com"

    async def fake_probe_shard(
        shard_host: str, *, stream_domain: str = "", probe_path: str = "/generate_24", proxy_url: str | None = None, timeout: float = 4.0
    ) -> dict[str, Any]:
        if proxy_url:
            return {"ok": True, "host": shard_host, "status_code": 204, "latency_ms": 210.0}
        return {"ok": False, "host": shard_host, "stage": "timeout", "error": "tls_timeout"}

    async def fake_probe_domain(
        dom: str, *, proxy_url: str | None = None, timeout: float = 3.0
    ) -> dict[str, Any]:
        return {
            "ok": bool(proxy_url),
            "status_code": 200 if proxy_url else None,
            "latency_ms": 180.0 if proxy_url else None,
            "error": "" if proxy_url else "no_proxy",
        }

    monkeypatch.setattr(eng_mod, "run_strategy_pipeline", fake_pipeline)
    monkeypatch.setattr(eng_mod, "discover_stream_shard", fake_discover)
    monkeypatch.setattr(eng_mod, "probe_stream_shard", fake_probe_shard)
    monkeypatch.setattr(eng_mod, "probe_domain_connectivity", fake_probe_domain)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda **_kw: {"ok": True})
    monkeypatch.setattr(eng, "sync_rulesets_live", lambda: {"ok": True})

    res = eng.find_best_bypass_for_domain("youtube.com", budget="interactive")
    assert res["ok"] is True
    assert res["winner"]["layer"] == "vpn"
    assert any("stream_shard_dpi_failed" in str(t.get("error") or "") for t in res["tried"])

    st2 = Storage(eng.db_path)
    try:
        decs = {(d.domain, d.protocol.value): d for d in st2.get_decisions(nk, active_only=True)}
        assert decs[("youtube.com", "tls")].layer == "vpn"
        assert decs[("googlevideo.com", "tls")].layer == "vpn"
    finally:
        st2.close()


# ------------------------------------------------------------------ Block 2: Gemini & vpn-ai


def test_probe_clean_egress_detects_gemini_wiz_ru_geoip(monkeypatch: pytest.MonkeyPatch) -> None:
    import netdoctor.vpn as vpn_mod

    async def fake_geo(proxy_url: str, *, timeout: float = 3.5) -> str:
        return "US"

    responses = {
        "ru": '<html><script>WIZ_global_data={"vXmutd":"%.@.\\"RU\\",\\"ZZ\\",\\"XZ2K+Q\\\\u003d\\\\u003d\\"]"};</script></html>',
        "au": '<html><script>WIZ_global_data={"vXmutd":"%.@.\\"AU\\",\\"ZZ\\",\\"aPkUEg\\\\u003d\\\\u003d\\"]"};</script></html>',
    }
    mode = {"cur": "ru"}

    class FakeResp:
        status_code = 200
        headers: dict[str, str] = {}

        @property
        def text(self) -> str:
            return responses[mode["cur"]]

    class FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, headers: dict[str, str] | None = None) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(vpn_mod, "probe_egress_country_via_proxy", fake_geo)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    geo_ru, clean_ru, reason_ru = asyncio.run(probe_clean_egress_detailed_via_proxy("socks5://127.0.0.1:18174"))
    assert geo_ru == "RU"
    assert clean_ru is False
    assert reason_ru == "gemini_google_geo=RU"

    mode["cur"] = "au"
    geo_ok, clean_ok, reason_ok = asyncio.run(probe_clean_egress_detailed_via_proxy("socks5://127.0.0.1:18794"))
    assert geo_ok == "US"
    assert clean_ok is True
    assert reason_ok == "gemini_ok(AU)"


def test_rs_ai_contains_added_gemini_web_domains() -> None:
    ai_doms = set(get_ai_cluster_domains())
    for dom in (
        "gemini.google.com",
        "gemini.app.google",
        "proactivebackend-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "content-push.googleapis.com",
        "bard.google.com",
        "makersuite.google.com",
        "signaler-pa.googleapis.com",
    ):
        assert dom in ai_doms

    payload = build_singbox_rulesets_payload(decisions=[], routing_mode="vpn_first")
    rs_ai = set(payload["rs-ai"][0]["domain_suffix"])
    assert "proactivebackend-pa.googleapis.com" in rs_ai
    assert "gemini.app.google" in rs_ai


def test_vpn_ai_auto_selection_prefers_confirmed_clean_egress(tmp_path: Path) -> None:
    nodes = _sample_nodes()
    node_dicts = [n.model_dump() for n in nodes]
    health_map = {
        "🇺🇸нью-йорк AI =0": {
            "cb_state": "closed",
            "effective_geo": "RU",
            "geo_ru_tainted": 1,
            "ewma_rtt_ms": 200.0,
            "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
        },
        "🇪🇺 🤖 AI": {
            "cb_state": "closed",
            "effective_geo": "NL",
            "geo_ru_tainted": 0,
            "ewma_rtt_ms": 450.0,
            "target_caps": {"clean_egress": True, "clean_egress_reason": "gemini_ok(AU)"},
        },
        "🇳🇱амстердам =0": {
            "cb_state": "closed",
            "effective_geo": "NL",
            "geo_ru_tainted": 0,
            "ewma_rtt_ms": 300.0,
            "target_caps": {},
        },
    }
    picked, mode = select_best_ai_node(node_dicts, health_map)
    assert picked == "🇪🇺 🤖 AI"
    assert mode == "auto"

    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=nodes,
        output_path=tmp_path / "sb.json",
        routing_mode="vpn_first",
        clean_egress_tags={"🇪🇺 🤖 AI"},
        dirty_egress_tags={"🇺🇸нью-йорк AI =0"},
        geo_ru_tainted_tags={"🇺🇸нью-йорк AI =0"},
    )
    vpn_ai_ob = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-ai")
    assert vpn_ai_ob["default"] == "🇪🇺 🤖 AI"


def test_merge_vpn_ping_cache_preserves_clean_egress_and_ai_flags(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    nodes = [n.model_dump() for n in _sample_nodes()]
    hmap = {
        "🇺🇸нью-йорк AI =0": {
            "cb_state": "closed",
            "effective_geo": "RU",
            "geo_ru_tainted": 1,
            "ewma_rtt_ms": 587.0,
            "target_caps": {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU"},
        },
        "🇪🇺 🤖 AI": {
            "cb_state": "closed",
            "effective_geo": "NL",
            "geo_ru_tainted": 0,
            "ewma_rtt_ms": 715.0,
            "target_caps": {"clean_egress": True, "clean_egress_reason": "gemini_ok(AU)"},
        },
    }
    merged = eng._merge_vpn_ping_cache(
        nodes,
        health_map=hmap,
        policy={"mode": "auto", "priority_node": "", "ai_node": ""},
        active_node_tag="🇺🇸нью-йорк AI =0",
        active_ai_node_tag="🇪🇺 🤖 AI",
    )
    by_tag = {n["tag"]: n for n in merged}
    assert by_tag["🇺🇸нью-йорк AI =0"]["clean_egress"] is False
    assert by_tag["🇺🇸нью-йорк AI =0"]["clean_egress_reason"] == "gemini_google_geo=RU"
    assert by_tag["🇺🇸нью-йорк AI =0"]["is_active"] is True
    assert by_tag["🇪🇺 🤖 AI"]["clean_egress"] is True
    assert by_tag["🇪🇺 🤖 AI"]["is_ai_active"] is True


# ------------------------------------------------------------------ Block 3: MAIN & AI Header Formatting


def test_format_active_route_header_shows_main_and_ai_roles() -> None:
    snap = {
        "vpn_policy": {"mode": "auto", "ai_node": ""},
        "orchestrators": {
            "vpn": {
                "best_node": "🇳🇱амстердам =0",
                "best_ping_ms": 142.4,
                "ai_node": "🇪🇺 🤖 AI",
                "ai_mode": "auto",
            }
        },
        "vpn_nodes": [
            {
                "tag": "🇳🇱амстердам =0",
                "effective_geo": "NL",
                "ping_ms": 142.4,
                "is_active": True,
                "clean_egress": True,
            },
            {
                "tag": "🇪🇺 🤖 AI",
                "effective_geo": "NL",
                "ping_ms": 210.0,
                "is_ai_active": True,
                "clean_egress": True,
                "clean_egress_reason": "gemini_ok(AU)",
            },
        ],
    }
    text = format_active_route_header(snap)
    lines = text.splitlines()
    assert len(lines) == 2
    assert lines[0] == "Main: 🇳🇱амстердам =0 [авто] | NL | 142 ms"
    assert lines[1] == "AI: 🇪🇺 🤖 AI [авто] | NL | Gemini OK (vXmutd=AU)"

    st, rsn = format_clean_egress_status(
        {"clean_egress": False, "clean_egress_reason": "gemini_google_geo=RU", "geo_ru_tainted": True}
    )
    assert st == "AI блок"
    assert rsn == "Google GeoIP=RU"


def test_populate_vpn_table_badges_main_and_ai_roles_and_failure_reason(tmp_path: Path) -> None:
    import tkinter as tk
    from netdoctor.gui import NetdoctorGuiApp

    eng = _make_engine(tmp_path)
    try:
        app = NetdoctorGuiApp(backend=eng, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    try:
        app.withdraw()
        app.update_idletasks()
        nodes = [
            {
                "tag": "🇺🇸нью-йорк AI =0",
                "display_name": "🇺🇸нью-йорк AI =0",
                "region": "us",
                "effective_geo": "RU",
                "geo_ru_tainted": True,
                "protocol": "vless",
                "transport": "tcp",
                "server": "93.157.138.247",
                "server_port": 443,
                "alive": True,
                "ping_ms": 587.0,
                "is_active": True,
                "clean_egress": False,
                "clean_egress_reason": "gemini_google_geo=RU",
            },
            {
                "tag": "🇪🇺 🤖 AI",
                "display_name": "🇪🇺 🤖 AI",
                "region": "eu",
                "effective_geo": "NL",
                "geo_ru_tainted": False,
                "protocol": "vless",
                "transport": "tcp",
                "server": "neuroseti.claudpath.com",
                "server_port": 8443,
                "alive": True,
                "ping_ms": 715.0,
                "is_ai_active": True,
                "clean_egress": True,
                "clean_egress_reason": "gemini_ok(AU)",
            },
        ]
        app.last_snapshot = {
            "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
            "orchestrators": {"vpn": {"best_node": "🇺🇸нью-йорк AI =0", "ai_node": "🇪🇺 🤖 AI", "ai_mode": "auto"}},
            "vpn_nodes": nodes,
            "subscriptions_meta": [],
        }
        app.populate_vpn_table(nodes)
        rows = [app.vpn_tree.item(iid, "values") for iid in app.vpn_tree.get_children()]
        by_name = {str(r[1]).lstrip("▶ ").strip(): r for r in rows}
        assert "MAIN" in str(by_name["🇺🇸нью-йорк AI =0"][0])
        assert "Google GeoIP=RU" in str(by_name["🇺🇸нью-йорк AI =0"][7])
        assert "AI" in str(by_name["🇪🇺 🤖 AI"][0])
        assert "Gemini OK" in str(by_name["🇪🇺 🤖 AI"][7])
    finally:
        app.on_close()


# ------------------------------------------------------------------ Block 4: Hang Watchdog


def test_ui_hang_watchdog_dumps_traceback_without_blocking(tmp_path: Path) -> None:
    hang_log = tmp_path / "logs" / "netdoctor_hang.log"
    wd = UiHangWatchdog(hang_log, threshold_sec=0.08, poll_interval=0.03, dump_cooldown_sec=5.0)
    wd.start()
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not hang_log.is_file():
            time.sleep(0.03)
        assert hang_log.is_file()
        content = hang_log.read_text(encoding="utf-8", errors="replace")
        assert "UI HANG DETECTED" in content
        assert "Thread" in content or "Current thread" in content
    finally:
        t0 = time.monotonic()
        wd.stop()
        assert (time.monotonic() - t0) < 0.2
