"""Regression tests for Xray validation extension handling, per-node isolation, Phase 1 TCP fallback, and quarantine recovery."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import netdoctor.core.engine as engine_mod
import netdoctor.orchestrators as orch_mod
import netdoctor.supervisor as sup_mod
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.storage import Storage
from netdoctor.vpn import parse_single_uri


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )


def test_validate_xray_config_copies_non_json_suffix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "xray.exe").write_bytes(b"MZ")
    cfg_tmp = tmp_path / ".xray.1234.json.tmp"
    cfg_tmp.write_text('{"inbounds": [], "outbounds": []}', encoding="utf-8")

    seen_paths: list[Path] = []
    seen_existed_during_call: list[bool] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> Any:
        c_path = Path(cmd[cmd.index("-c") + 1])
        seen_paths.append(c_path)
        seen_existed_during_call.append(c_path.is_file())
        return SimpleNamespace(returncode=0, stdout="Configuration OK.", stderr="")

    monkeypatch.setattr(sup_mod, "verify_binary_before_launch", lambda *_a, **_kw: (True, ""))
    monkeypatch.setattr(subprocess, "run", _fake_run)

    ok, msg = sup_mod.validate_xray_config(bin_dir, cfg_tmp)
    assert ok is True
    assert "Configuration OK." in msg
    assert seen_paths and seen_paths[0].suffix.lower() == ".json"
    assert seen_existed_during_call == [True]
    assert not seen_paths[0].exists()


def test_trigger_apply_configs_isolates_single_bad_xray_node(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    eng = _make_engine(tmp_path)
    good1 = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.11:8443?type=xhttp&path=/x1#good-1"
    )
    bad = parse_single_uri(
        "vless://22222222-2222-2222-2222-222222222222@198.51.100.12:8443?type=xhttp&path=/xb#bad-node"
    )
    good2 = parse_single_uri(
        "vless://33333333-3333-3333-3333-333333333333@198.51.100.13:8443?type=xhttp&path=/x2#good-2"
    )
    assert good1 and bad and good2

    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "sub-mix",
            "https://example.com/mix",
            [n.model_dump(mode="json") for n in (good1, bad, good2)],
        )
    finally:
        st.close()

    eng.bin_dir.mkdir(parents=True, exist_ok=True)
    (eng.bin_dir / "xray.exe").write_bytes(b"MZ")

    def _fake_validate(_bin_dir: Any, cfg_path: Any) -> tuple[bool, str]:
        p = Path(cfg_path)
        assert p.suffix.lower() == ".json"
        data = json.loads(p.read_text(encoding="utf-8"))
        for ob in data.get("outbounds", []):
            for v in (ob.get("settings") or {}).get("vnext", []):
                if v.get("address") == "198.51.100.12":
                    return False, "invalid node bad-node"
        return True, "Configuration OK."

    monkeypatch.setattr(engine_mod, "validate_xray_config", _fake_validate)
    monkeypatch.setattr(eng.geo_region, "schedule_detect_direct_country", lambda *_a, **_kw: None)
    monkeypatch.setattr(eng.geo_region, "schedule_ensure_geoip_srs", lambda *_a, **_kw: None)

    try:
        with caplog.at_level("WARNING"):
            applied = eng.trigger_apply_configs()
    finally:
        eng._shutting_down = True
        eng.close_storage()

    assert applied.get("xray_bridge_count") == 2
    xray_file = eng.configs_dir / "xray.json"
    assert xray_file.is_file()
    xcfg = json.loads(xray_file.read_text(encoding="utf-8"))
    addrs = {
        v.get("address")
        for ob in xcfg.get("outbounds", [])
        for v in (ob.get("settings") or {}).get("vnext", [])
    }
    assert addrs == {"198.51.100.11", "198.51.100.13"}

    sbcfg = json.loads((eng.configs_dir / "sing-box.json").read_text(encoding="utf-8"))
    socks_tags = {o["tag"] for o in sbcfg.get("outbounds", []) if o.get("type") == "socks"}
    assert "good-1" in socks_tags
    assert "good-2" in socks_tags
    assert "bad-node" not in socks_tags
    for grp_tag in ("vpn-select", "vpn-probe"):
        grp = next(o for o in sbcfg["outbounds"] if o["tag"] == grp_tag)
        assert "good-1" in grp["outbounds"]
        assert "good-2" in grp["outbounds"]
    assert any("bad-node" in rec.getMessage() for rec in caplog.records)


def test_phase1_uses_tcp_probe_for_reality_non_tls_and_ws_nodes(monkeypatch: pytest.MonkeyPatch) -> None:
    tls_calls: list[str] = []
    tcp_calls: list[str] = []

    async def _fake_tls(server: str, port: int, *, sni: str, timeout: float) -> tuple[bool, float | None, str]:
        tls_calls.append(server)
        return True, 50.0, "ok"

    async def _fake_tcp(host: str, port: int = 443, timeout: float = 3.0) -> Any:
        tcp_calls.append(host)
        return SimpleNamespace(result="ok", rtt_ms=42.0)

    async def _fake_open_conn(host: str, port: int = 443) -> tuple[Any, Any]:
        tcp_calls.append(host)

        class _DummyWriter:
            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                return None

        return object(), _DummyWriter()

    monkeypatch.setattr(orch_mod, "_probe_node_tls_handshake", _fake_tls)
    monkeypatch.setattr(orch_mod, "probe_tcp", _fake_tcp)
    monkeypatch.setattr(asyncio, "open_connection", _fake_open_conn)

    nodes = [
        {
            "tag": "reality-by-flag",
            "protocol": "vless",
            "server": "r1.example.com",
            "server_port": 8443,
            "security": "reality",
            "raw_outbound": {"type": "vless", "tls": {"enabled": True, "server_name": "sni.example.com"}},
        },
        {
            "tag": "reality-by-ob",
            "protocol": "vless",
            "server": "r2.example.com",
            "server_port": 8443,
            "raw_outbound": {
                "type": "vless",
                "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "abc"}},
            },
        },
        {
            "tag": "ws-no-tls",
            "protocol": "vless",
            "server": "ws-plain.example.com",
            "server_port": 443,
            "security": "none",
            "tls_enabled": False,
            "raw_outbound": {"type": "vless", "transport": {"type": "ws", "path": "/ws"}},
        },
        {
            "tag": "ws-with-tls",
            "protocol": "vless",
            "server": "ws-tls.example.com",
            "server_port": 443,
            "raw_outbound": {
                "type": "vless",
                "tls": {"enabled": True, "server_name": "ws-tls.example.com"},
                "transport": {"type": "ws", "path": "/ws"},
            },
        },
        {
            "tag": "plain-tcp-tls",
            "protocol": "vless",
            "server": "tcp-tls.example.com",
            "server_port": 443,
            "raw_outbound": {"type": "vless", "tls": {"enabled": True, "server_name": "tcp-tls.example.com"}},
        },
    ]

    orch = VpnLayerOrchestrator()
    probed = asyncio.run(orch.probe_vpn_nodes(nodes, timeout=2.0, clash_client=None))

    assert len(probed) == 5
    assert set(tcp_calls) == {
        "r1.example.com",
        "r2.example.com",
        "ws-plain.example.com",
        "ws-tls.example.com",
        "tcp-tls.example.com",
    }
    assert tls_calls == ["tcp-tls.example.com"]


def test_manual_probe_all_recovers_reset_quarantine_but_keeps_x509(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    reset_node = parse_single_uri(
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.21:443?type=ws&security=tls#ai-reset"
    )
    x509_node = parse_single_uri(
        "vless://22222222-2222-2222-2222-222222222222@198.51.100.22:443?type=tcp&security=tls#bad-cert"
    )
    assert reset_node and x509_node

    st = Storage(eng.db_path)
    try:
        st.save_subscription(
            "sub-q",
            "https://example.com/q",
            [reset_node.model_dump(mode="json"), x509_node.model_dump(mode="json")],
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "ai-reset",
                "subscription_id": "sub-q",
                "cb_state": "open",
                "consecutive_fails": 3,
                "quarantined_until": "2099-01-01T00:00:00+00:00",
                "last_error": "reset",
                "protocol_ok": 1,
            }
        )
        st.upsert_vpn_node_health(
            {
                "node_tag": "bad-cert",
                "subscription_id": "sub-q",
                "cb_state": "open",
                "consecutive_fails": 3,
                "quarantined_until": "2099-01-01T00:00:00+00:00",
                "last_error": "tls_x509: certificate verify failed",
                "protocol_ok": 0,
            }
        )
    finally:
        st.close()

    async def _fake_tcp(host: str, port: int = 443, timeout: float = 3.0) -> Any:
        return SimpleNamespace(result="ok", rtt_ms=55.0)

    async def _fake_tls(server: str, port: int, *, sni: str, timeout: float) -> tuple[bool, float | None, str]:
        return False, None, "tls_x509: certificate verify failed"

    class _DummyWriter:
        def close(self) -> None:
            return None

        async def wait_closed(self) -> None:
            return None

    async def _fake_open_connection(_host: str, _port: int) -> tuple[object, _DummyWriter]:
        return object(), _DummyWriter()

    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)
    monkeypatch.setattr(eng.geo_region, "schedule_detect_direct_country", lambda *_a, **_kw: None)
    monkeypatch.setattr(eng.geo_region, "schedule_ensure_geoip_srs", lambda *_a, **_kw: None)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": False}})
    monkeypatch.setattr(orch_mod, "probe_tcp", _fake_tcp)
    monkeypatch.setattr(orch_mod, "_probe_node_tls_handshake", _fake_tls)

    try:
        probed = eng.probe_all_vpn_nodes()
    finally:
        eng._shutting_down = True
        eng.close_storage()
    by_tag = {p["tag"]: p for p in probed}
    assert by_tag["ai-reset"]["alive"] is True
    assert by_tag["ai-reset"]["cb_state"] == "closed"
    assert by_tag["bad-cert"]["cb_state"] == "open"
    assert "x509" in by_tag["bad-cert"]["last_error"].lower()
