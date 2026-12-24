"""Regression tests for v0.5.11 fixes."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import pytest

from netdoctor.config_gen import build_singbox_rulesets_payload, generate_singbox_config
from netdoctor.core.app_graph import AppGraphIndexer
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import resolve_offload_target
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.orchestrators import VpnToDpiOffloadManager
from netdoctor.storage import Storage
from netdoctor.updater import _ALLOWED_PORTABLE_CONFIG_FILES


def _sample_vless_node() -> VpnNode:
    return VpnNode(
        tag="DE-1",
        display_name="DE-1",
        subscription_id="sub-test",
        protocol="vless",
        server="203.0.113.10",
        server_port=443,
        region="eu",
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": "DE-1",
            "server": "203.0.113.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "de.example.com"},
        },
    )


def _extract_domain_suffixes(rules: list[dict[str, Any]]) -> set[str]:
    return {
        str(d).strip().lower()
        for r in rules
        for d in (r.get("domain_suffix") or ())
        if str(d).strip()
    }


def test_app_graph_set_route_mode_include_group_uses_real_storage(tmp_path: Path) -> None:
    st = Storage(tmp_path / "netdoctor.db")
    try:
        idx = AppGraphIndexer()
        exe_a = r"C:\Program Files\AdGuard\Ag_dns.exe"
        exe_b = r"C:\Users\Test\AppData\Local\AdGuard\Ag_dns.exe"
        exe_other = r"C:\Games\OtherApp.exe"
        st.upsert_app(exe_a, route_mode="auto")
        st.upsert_app(exe_b, route_mode="auto")
        st.upsert_app(exe_other, route_mode="auto")

        updated = idx.set_route_mode(st, exe_a, "direct", include_group=True)
        norm_a = exe_a.lower()
        norm_b = exe_b.lower()
        assert norm_a in updated
        assert norm_b in updated
        assert st.get_app(norm_a)["route_mode"] == "direct"
        assert st.get_app(norm_b)["route_mode"] == "direct"
        assert st.get_app(exe_other.lower())["route_mode"] == "auto"
    finally:
        st.close()


@pytest.mark.parametrize(
    "host",
    ["scdn.co", "audio-fa.scdn.co", "spotifycdn.com", "video-cf.spotifycdn.com"],
)
def test_spotify_cluster_offload_never_and_skipped(host: str, tmp_path: Path) -> None:
    target = resolve_offload_target(host)
    assert target.policy == "never"
    assert target.key == "cluster:spotify"
    assert "configs/services.yaml" in _ALLOWED_PORTABLE_CONFIG_FILES

    mgr = VpnToDpiOffloadManager(traffic_threshold_bytes=1 * 1024 * 1024)
    conns = [
        {
            "id": f"c-{host}",
            "chains": ["node-de-1", "vpn-select"],
            "metadata": {"host": host},
            "download": 25 * 1024 * 1024,
            "upload": 1024,
        }
    ]
    assert mgr.record_vpn_connections(conns, now=100.0) == []

    probe_called = False

    async def _probe(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        nonlocal probe_called
        probe_called = True
        return {"ok": True}

    st = Storage(tmp_path / "offload.db")
    try:
        res = asyncio.run(
            mgr.execute_atomic_offload(
                target,
                "tls_fake_split",
                backend=None,
                storage=st,
                net_key="nk",
                probe_fn=_probe,
                now=100.0,
            )
        )
    finally:
        st.close()

    assert res["ok"] is False
    assert res["stage"] == "policy_never"
    assert probe_called is False


def test_find_best_bypass_for_spotifycdn_never_returns_direct(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        node = _sample_vless_node()
        st.set_setting("stack_mode", "vpn_first")
        st.save_subscription("sub-test", "https://example.com/sub", [node.model_dump()], name="Test Sub")
        st.upsert_vpn_node_health(
            {
                "node_tag": node.tag,
                "alive": True,
                "exit_country": "DE",
                "rtt_ms": 40.0,
            }
        )
    finally:
        st.close()

    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": False}})
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda **_kw: None)
    monkeypatch.setattr(eng, "sync_rulesets_live", lambda: None)

    res = eng.find_best_bypass_for_domain(
        "spotifycdn.com",
        budget="interactive",
        probe_fn=lambda _dom, proxy_url=None, timeout=3.0: {"ok": True, "latency_ms": 20.0},
    )
    winner = res.get("winner")
    assert winner is not None
    winner_layer = winner["layer"] if isinstance(winner, dict) else winner.layer
    assert winner_layer != "direct"
    assert winner_layer in ("vpn", "dns")


def test_singbox_rule_order_and_rs_direct_vpn_mutual_exclusion(tmp_path: Path) -> None:
    decisions = [
        Decision(
            network_key="nk",
            domain="spotify.com",
            protocol=Protocol.TLS,
            layer="direct",
            status="active",
            pinned=True,
        ),
        Decision(
            network_key="nk",
            domain="spotify.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=False,
        ),
        Decision(
            network_key="nk",
            domain="example.org",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=True,
        ),
    ]
    bundle_rules = {
        "vpn_processes": ["SomeVpnApp.exe"],
        "direct_processes": ["SomeDirectApp.exe"],
        "vpn_domains": ["spotify.com", "onlyvpn.example"],
        "direct_domains": ["example.org", "onlydirect.example"],
    }
    rs_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[_sample_vless_node()],
        output_path=tmp_path / "sing-box.json",
        ruleset_dir=rs_dir,
        bundle_rules=bundle_rules,
        routing_mode="vpn_first",
        enable_tun=True,
    )
    rules = cfg["route"]["rules"]
    idx_apps_direct = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    idx_quic_reject = next(
        i
        for i, r in enumerate(rules)
        if r.get("rule_set") == ["rs-quic-reject"]
        and r.get("network") == "udp"
        and r.get("port") == 443
        and r.get("action") == "reject"
    )
    idx_apps_vpn = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-vpn"])
    idx_ru_direct = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["geosite-ru", "rs-direct"])
    idx_catchall = next(i for i, r in enumerate(rules) if r.get("protocol") == ["tls", "http"])

    assert idx_apps_direct < idx_quic_reject < idx_apps_vpn < idx_ru_direct < idx_catchall

    payload = build_singbox_rulesets_payload(
        decisions=decisions,
        bundle_rules=bundle_rules,
        routing_mode="vpn_first",
        has_usable_vpn=True,
    )
    rs_direct = _extract_domain_suffixes(payload["rs-direct"])
    rs_vpn = _extract_domain_suffixes(payload["rs-vpn"])

    assert (rs_direct & rs_vpn) == set()
    assert "spotify.com" in rs_direct
    assert "spotify.com" not in rs_vpn
    assert "example.org" in rs_vpn
    assert "example.org" not in rs_direct

    disk_direct = _extract_domain_suffixes(json.loads((rs_dir / "rs-direct.json").read_text(encoding="utf-8"))["rules"])
    disk_vpn = _extract_domain_suffixes(json.loads((rs_dir / "rs-vpn.json").read_text(encoding="utf-8"))["rules"])
    assert (disk_direct & disk_vpn) == set()


def test_gui_bg_failed_logs_exception(caplog: pytest.LogCaptureFixture) -> None:
    app = object.__new__(NetdoctorGuiApp)
    app._active_bg_labels = {"Тест задачи"}
    app._busy = 1
    app._progress_update = lambda: None
    app.set_status = lambda *_a, **_kw: None
    app.log_console = lambda *_a, **_kw: None

    with caplog.at_level(logging.ERROR, logger="netdoctor.gui"):
        try:
            raise RuntimeError("boom-gui-error")
        except RuntimeError as exc:
            app._bg_failed("Тест задачи", exc, None)

    assert any("boom-gui-error" in rec.getMessage() and rec.exc_info for rec in caplog.records)
