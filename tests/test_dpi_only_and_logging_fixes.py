"""Regression tests for dpi_only fallback, TTL/failure tracking, sing-box startup, and netdoctor.log export."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from netdoctor.config_gen import generate_winws2_tcp_config, generate_xray_bridge_config
from netdoctor.supervisor import validate_singbox_config, validate_xray_config
from netdoctor.diagnostics_bundle import build_diagnostics_bundle, setup_netdoctor_logging
from netdoctor.core.engine import NetdoctorEngine as GuiBackend
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, Strategy, VpnNode
from netdoctor.storage import Storage


def _make_backend(tmp_path: Path) -> tuple[GuiBackend, str]:
    db_path = tmp_path / "netdoctor.db"
    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=Path("bin").resolve(),
    )
    st = Storage(db_path)
    try:
        nk = st.upsert_network(
            NetworkFingerprint(asn=12345, isp="TestISP", kind=NetworkKind.HOME, gateway_mac="aa:bb:cc:dd:ee:ff")
        )
        backend._seed_default_strategies(st)
    finally:
        st.close()
    return backend, nk


def test_broken_dpi_recovers_to_direct_in_connectivity_tests_and_find_best(tmp_path: Path) -> None:
    backend, nk = _make_backend(tmp_path)
    st = Storage(backend.db_path)
    try:
        st.set_setting("stack_mode", "dpi_only")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="steamcommunity.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                consecutive_fails=0,
                pinned=False,
            )
        )
    finally:
        st.close()

    backend.trigger_apply_configs()
    tsv_before = (backend.configs_dir / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert any(line.startswith("steamcommunity.com\t") and not line.endswith("\t0") for line in tsv_before.splitlines())

    calls: list[str] = []

    async def fake_probe(dom: str, *, url: str = "", service_group: str = "", proxy_url: str | None = None, timeout: float = 3.0) -> dict[str, Any]:
        calls.append(f"{dom}:{len(calls)}")
        if len(calls) == 1:
            return {"domain": dom, "ok": False, "status_code": None, "latency_ms": None, "stage": "https", "error": "timeout"}
        return {"domain": dom, "ok": True, "status_code": 200, "latency_ms": 80.0, "stage": "https", "error": ""}

    res = backend.run_connectivity_tests(
        domains=["steamcommunity.com"],
        include_key_services=False,
        include_picked_domains=False,
        probe_fn=fake_probe,
    )
    assert len(calls) == 2
    assert res["results"][0]["recovered_to_direct"] is True
    assert res["results"][0]["layer"] == "direct"

    st2 = Storage(backend.db_path)
    try:
        dec = next(d for d in st2.get_decisions(nk, active_only=False) if d.domain == "steamcommunity.com" and d.protocol == Protocol.TLS)
        assert dec.layer == "direct"
        assert dec.strategy_id is None
        assert dec.consecutive_fails == 0
    finally:
        st2.close()

    tsv_after = (backend.configs_dir / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert not any(
        line.startswith("steamcommunity.com\t") and not line.endswith("\t0") for line in tsv_after.splitlines()
    )

    # Now verify find_best_bypass_for_domain checks direct first and never rotates to tcp_md5
    st3 = Storage(backend.db_path)
    try:
        st3.save_decision(
            Decision(
                network_key=nk,
                domain="akamaized.net",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                pinned=False,
            )
        )
    finally:
        st3.close()
    backend.trigger_apply_configs()

    observed_route_during_direct: list[str] = []

    def fake_bypass_probe(dom: str, *, proxy_url: str | None = None, timeout: float = 3.0) -> dict[str, Any]:
        observed_route_during_direct.append((backend.configs_dir / "dpi_routes.tsv").read_text(encoding="utf-8"))
        return {"ok": True, "http_status": 200, "latency_ms": 55.0, "error": ""}

    fb_res = backend.find_best_bypass_for_domain("akamaized.net", probe_fn=fake_bypass_probe)
    assert fb_res["ok"] is True
    assert fb_res["winner"]["layer"] == "direct"
    assert len(observed_route_during_direct) == 1
    assert not any(
        line.startswith("akamaized.net\t") and not line.endswith("\t0")
        for line in observed_route_during_direct[0].splitlines()
    )
    assert not any(t.get("layer") == "dpi" for t in fb_res["tried"])


def test_expired_unpinned_dpi_invalidated_and_consecutive_fails_updated(tmp_path: Path) -> None:
    backend, nk = _make_backend(tmp_path)
    old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    fresh_ts = datetime.now(timezone.utc).isoformat(timespec="seconds")

    st = Storage(backend.db_path)
    try:
        st.save_decision(
            Decision(
                network_key=nk,
                domain="expired.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                consecutive_fails=0,
                updated_at=old_ts,
                ttl_sec=21600,
                pinned=False,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="pinned-expired.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                consecutive_fails=0,
                updated_at=old_ts,
                ttl_sec=21600,
                pinned=True,
            )
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="fresh.example",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_multisplit_sni",
                status="active",
                consecutive_fails=0,
                updated_at=fresh_ts,
                ttl_sec=21600,
                pinned=False,
            )
        )

        st.record_domain_test(nk, "expired.example", ok=False, layer="dpi", strategy_id="tls_multisplit_sni", error="timeout")
        st.record_domain_test(nk, "pinned-expired.example", ok=False, layer="dpi", strategy_id="tls_multisplit_sni", error="timeout")
        st.record_domain_test(nk, "fresh.example", ok=False, layer="dpi", strategy_id="tls_multisplit_sni", error="timeout")

        decs = {d.domain: d for d in st.get_decisions(nk, active_only=False) if d.protocol == Protocol.TLS}
        assert decs["expired.example"].consecutive_fails == 1
        assert decs["expired.example"].status == "degraded"

        assert decs["pinned-expired.example"].consecutive_fails == 1
        assert decs["pinned-expired.example"].status == "active"

        assert decs["fresh.example"].consecutive_fails == 1
        assert decs["fresh.example"].status == "active"

        strats = {s.id: s for s in st.get_strategies()}
        _args, _pal, routes = generate_winws2_tcp_config(
            decisions=list(decs.values()),
            strategies=strats,
            lists_dir=tmp_path / "lists",
            configs_dir=tmp_path / "configs",
            bin_dir=Path("bin").resolve(),
            default_on_dpi=True,
        )
        assert "expired.example" not in routes or routes["expired.example"] == 0
        assert routes.get("pinned-expired.example", 0) > 0
        assert routes.get("fresh.example", 0) > 0
    finally:
        st.close()


def test_dpi_only_runs_singbox_without_xray_and_passes_config_checks(tmp_path: Path) -> None:
    backend, nk = _make_backend(tmp_path)
    st = Storage(backend.db_path)
    try:
        st.save_subscription(
            "sub1",
            "https://sub.example/1",
            [
                {
                    "tag": "XHTTP-DE",
                    "protocol": "vless",
                    "server": "203.0.113.10",
                    "server_port": 443,
                    "raw_outbound": {
                        "type": "vless",
                        "server": "203.0.113.10",
                        "server_port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                        "transport": {"type": "xhttp", "path": "/x"},
                    },
                }
            ],
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="geo.example",
                protocol=Protocol.TLS,
                layer="dns",
                strategy_id="smartdns",
                status="active",
            )
        )
        st.set_setting("stack_mode", "dpi_only")
    finally:
        st.close()

    applied = backend.trigger_apply_configs()
    sb_path = Path(applied["singbox_config"])
    assert sb_path.is_file()
    sb_cfg = json.loads(sb_path.read_text(encoding="utf-8"))

    assert sb_cfg["route"]["final"] == "direct"
    rs_tags = {rs["tag"] for rs in sb_cfg["route"].get("rule_set") or []}
    assert {"rs-doh", "rs-smartdns", "rs-quic-reject"}.issubset(rs_tags)
    assert not any(
        isinstance(r, dict) and r.get("outbound") == "vpn-select" and isinstance(r.get("protocol"), list)
        for r in sb_cfg["route"].get("rules") or []
    )
    vpn_sel = next((ob for ob in sb_cfg.get("outbounds") or [] if ob.get("tag") == "vpn-select"), None)
    assert vpn_sel is not None
    assert vpn_sel.get("outbounds") == ["direct"]
    assert vpn_sel.get("default") == "direct"
    assert not any(ob.get("tag") == "XHTTP-DE" for ob in sb_cfg.get("outbounds") or [])

    names = [
        s[0]
        for s in backend._build_stack_specs(
            winws_args=[],
            singbox_file=sb_path,
            xray_file=tmp_path / "configs" / "xray.json",
            xray_bridge_count=1,
            winws2_tcp_args=["--ctrack-disable=0"],
            winws2_udp_args=["--ctrack-disable=0"],
        )
    ]
    assert "sing-box" in names
    assert "winws2-tcp" in names
    assert "xray" not in names

    ok_sb, err_sb = validate_singbox_config(Path("bin").resolve(), sb_path)
    assert ok_sb, err_sb

    xray_out = tmp_path / "configs" / "xray_test.json"
    _xcfg, bridge_ports = generate_xray_bridge_config(
        [
            VpnNode(
                tag="XHTTP-DE",
                protocol="vless",
                server="203.0.113.10",
                server_port=443,
                raw_outbound={
                    "type": "vless",
                    "server": "203.0.113.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {"enabled": True, "server_name": "example.com"},
                    "transport": {"type": "xhttp", "path": "/x"},
                },
            )
        ],
        output_path=xray_out,
    )
    assert bridge_ports
    ok_xr, err_xr = validate_xray_config(Path("bin").resolve(), xray_out)
    assert ok_xr, err_xr


def test_netdoctor_log_is_nonempty_and_exported_in_bundle(tmp_path: Path) -> None:
    backend, _nk = _make_backend(tmp_path)
    setup_netdoctor_logging(backend.logs_dir)
    backend.trigger_apply_configs()

    log_file = backend.logs_dir / "netdoctor.log"
    assert log_file.is_file()
    assert log_file.stat().st_size > 0

    zip_path = build_diagnostics_bundle(
        tmp_path,
        db_path=backend.db_path,
        configs_dir=backend.configs_dir,
        logs_dir=backend.logs_dir,
        reports_dir=tmp_path / "reports",
        user_comment="regression test",
    )
    with zipfile.ZipFile(zip_path, "r") as zf:
        assert "logs/netdoctor.log" in zf.namelist()
        content = zf.read("logs/netdoctor.log").decode("utf-8", errors="replace")
        assert len(content.strip()) > 0
        assert "Netdoctor logging initialized" in content or "Configs applied" in content
