"""Focused regression tests for v0.5.4: Telegram proxy in vpn_first, 0-alive anti-brick, VLESS XHTTP & clock drift, updater RECORD."""

from __future__ import annotations

import json
import subprocess
import urllib.parse
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest

from netdoctor.config_gen import (
    TELEGRAM_CIDRS,
    generate_singbox_config,
    generate_xray_bridge_config,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.diagnostics_bundle import _build_summary_md
from netdoctor.models import VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.probes import check_system_clock_drift
from netdoctor.storage import Storage
from netdoctor.updater import _clean_broken_netdoctor_metadata, sync_editable_metadata
from netdoctor.vpn import parse_single_uri


def _sample_vless_node(tag: str = "DE-1", ip: str = "198.51.100.10") -> VpnNode:
    return VpnNode(
        tag=tag,
        protocol="vless",
        server=ip,
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": ip,
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
        },
        region="de",
        enabled=True,
    )


def test_block1_telegram_cidrs_and_tg_ws_proxy_always_on_in_mtproto(tmp_path: Path) -> None:
    expected_v4 = {
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.12.0/22",
        "91.108.16.0/22",
        "91.108.20.0/22",
        "91.108.56.0/22",
        "91.105.192.0/23",
        "149.154.160.0/20",
        "185.76.151.0/24",
        "95.161.64.0/20",
    }
    assert expected_v4 <= set(TELEGRAM_CIDRS)
    assert any(":" in c for c in TELEGRAM_CIDRS)

    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "s1",
            "https://sub.example.invalid/s",
            [_sample_vless_node().model_dump()],
        )
        st.set_setting("stack_mode", "hybrid")
        assert eng._should_run_tg_ws_proxy(st) is True
        st.set_setting("stack_mode", "dpi_only")
        assert eng._should_run_tg_ws_proxy(st) is True
        st.set_setting("telegram_mode", "transparent")
        assert eng._should_run_tg_ws_proxy(st) is False
    finally:
        st.close()

    sb_path = tmp_path / "sing-box.json"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_sample_vless_node()],
        output_path=sb_path,
        routing_mode="vpn_first",
        telegram_mode="mtproto",
    )
    rules = cfg["route"]["rules"]
    procs = {p.lower() for r in rules for p in (r.get("process_name") or ())}
    assert "pythonw.exe" not in procs
    assert "python.exe" not in procs
    assert any(
        r.get("outbound") == "vpn-select" and expected_v4 <= set(r.get("ip_cidr") or ())
        for r in rules
    )


def test_block2_soft_fail_opens_cb_at_3_and_zero_alive_degrades_vpn_first(tmp_path: Path) -> None:
    st = Storage(tmp_path / "cb.db")
    try:
        orch = VpnLayerOrchestrator()
        node = _sample_vless_node("NODE-X").model_dump()
        # 1st and 2nd soft_fail remain closed
        r1 = orch.record_node_result(st, node, ok=False, protocol_ok=False, error="protocol_block", live_peers_exist=False)
        r2 = orch.record_node_result(st, node, ok=False, protocol_ok=False, error="protocol_block", live_peers_exist=False)
        assert r1["cb_state"] == "closed" and r1["last_error"] == "soft_fail" and r1["consecutive_fails"] == 1
        assert r2["cb_state"] == "closed" and r2["last_error"] == "soft_fail" and r2["consecutive_fails"] == 2
        # Transient outage does not increment consecutive_fails
        rt = orch.record_node_result(st, node, ok=False, protocol_ok=False, error="protocol_block", transient=True, live_peers_exist=False)
        assert rt["cb_state"] == "closed" and rt["consecutive_fails"] == 2
        # 3rd soft_fail opens CB even with live_peers_exist=False
        r3 = orch.record_node_result(st, node, ok=False, protocol_ok=False, error="protocol_block", live_peers_exist=False)
        assert r3["cb_state"] == "open" and r3["consecutive_fails"] == 3 and r3["quarantined_until"]
    finally:
        st.close()

    # 0 alive nodes -> degraded vpn_first (dns.final=dns-local, no tls/http catch-all)
    node_obj = _sample_vless_node("NODE-X")
    degraded_cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node_obj],
        output_path=tmp_path / "sb-degraded.json",
        routing_mode="vpn_first",
        quarantined_tags={"NODE-X"},
    )
    assert degraded_cfg["dns"]["final"] == "dns-local"
    assert not any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in degraded_cfg["route"]["rules"])

    # Node alive again -> full vpn_first restored
    healthy_cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node_obj],
        output_path=tmp_path / "sb-healthy.json",
        routing_mode="vpn_first",
        quarantined_tags=set(),
    )
    assert healthy_cfg["dns"]["final"] == "dns-vpn"
    assert any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in healthy_cfg["route"]["rules"])
    vpn_sel_ok = next(ob for ob in healthy_cfg["outbounds"] if ob.get("tag") == "vpn-select")
    assert vpn_sel_ok["default"] == "vpn-auto"


def test_block3_vless_xhttp_parsing_xray_gen_and_clock_drift(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Omitted host MUST NOT default to server IP; encryption defaults to "none"
    uri_no_host = (
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.5:443"
        "?security=reality&sni=example.com&pbk=abc&sid=01&type=xhttp&path=/xh#XHTTP-NoHost"
    )
    n1 = parse_single_uri(uri_no_host)
    assert n1 is not None
    assert "encryption" not in n1.raw_outbound
    assert "host" not in n1.raw_outbound["transport"]

    # 2. Explicit host, path, mode, extra, encryption
    extra_obj = {"scMaxEachPostBytes": 1000000, "xmux": {"maxConcurrency": "16-32"}}
    extra_enc = urllib.parse.quote(json.dumps(extra_obj), safe="")
    uri_full = (
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.6:443"
        f"?security=reality&sni=example.com&pbk=abc&sid=02&encryption=mlkem768x25519plus.native.0rtt.xyz"
        f"&type=xhttp&host=cdn.example.com&path=/api&mode=stream-up&extra={extra_enc}#XHTTP-Full"
    )
    n2 = parse_single_uri(uri_full)
    assert n2 is not None
    assert n2.raw_outbound["encryption"] == "mlkem768x25519plus.native.0rtt.xyz"
    assert n2.raw_outbound["transport"]["host"] == "cdn.example.com"
    assert n2.raw_outbound["transport"]["mode"] == "stream-up"
    assert n2.raw_outbound["transport"]["extra"] == extra_obj

    xray_cfg, port_map = generate_xray_bridge_config([n1, n2], output_path=tmp_path / "xray.json")
    assert set(port_map) == {n1.tag, n2.tag}
    ob1 = next(
        o for o in xray_cfg["outbounds"]
        if (o.get("settings") or {}).get("vnext", [{}])[0].get("address") == "203.0.113.5"
    )
    assert ob1["settings"]["vnext"][0]["users"][0]["encryption"] == "none"
    assert "host" not in ob1["streamSettings"]["xhttpSettings"]
    assert ob1["streamSettings"]["xhttpSettings"]["path"] == "/xh"

    ob2 = next(
        o for o in xray_cfg["outbounds"]
        if (o.get("settings") or {}).get("vnext", [{}])[0].get("address") == "203.0.113.6"
    )
    assert ob2["settings"]["vnext"][0]["users"][0]["encryption"] == "mlkem768x25519plus.native.0rtt.xyz"
    x2 = ob2["streamSettings"]["xhttpSettings"]
    assert x2["host"] == "cdn.example.com"
    assert x2["path"] == "/api"
    assert x2["mode"] == "stream-up"
    assert x2["extra"] == extra_obj

    # 3. Clock drift detection + SUMMARY.md warning
    skewed_dt = datetime.now(timezone.utc) - timedelta(seconds=95)
    orig_client = httpx.Client

    class FakeResp:
        headers = {"date": format_datetime(skewed_dt, usegmt=True)}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, url: str):
            return FakeResp()

    monkeypatch.setattr(httpx, "Client", FakeClient)
    drift = check_system_clock_drift(timeout=1.0)
    monkeypatch.setattr(httpx, "Client", orig_client)
    assert drift is not None and abs(drift) > 30.0

    summary = _build_summary_md(
        user_comment="test",
        routing_mode="vpn_first",
        sup_state={},
        sb_cfg={},
        db_snapshot={},
        db_stats={"total": 1, "alive": 0, "transient_timeout": 0, "ru_exit": 0},
        netdoctor_log_text="",
        singbox_log_text="",
        engine_state={"clock_drift_sec": drift},
    )
    assert "Clock drift:** WARNING" in summary


def test_block4_updater_cleans_missing_record_and_writes_record(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "netdoctor"\nversion = "0.5.4"\ndependencies = ["httpx>=0.27.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "netdoctor").mkdir(parents=True)
    sp = tmp_path / ".venv" / "Lib" / "site-packages"
    sp.mkdir(parents=True)
    broken = sp / "netdoctor-0.5.3.dist-info"
    broken.mkdir()
    (broken / "METADATA").write_text("Name: netdoctor\nVersion: 0.5.3\n", encoding="utf-8")

    removed = _clean_broken_netdoctor_metadata(tmp_path)
    assert broken in removed and not broken.exists()

    ok, _ = sync_editable_metadata(tmp_path, site_packages=sp, create_entrypoints=False)
    assert ok is True
    assert (sp / "netdoctor-0.5.4.dist-info" / "RECORD").is_file()
