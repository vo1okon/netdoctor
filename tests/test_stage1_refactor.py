"""Focused verification tests for Stage 1 refactoring."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from netdoctor.config_gen import (
    DEFAULT_RULESET_TAGS,
    generate_singbox_config,
    generate_winws2_tcp_config,
    generate_xray_bridge_config,
    update_dpi_routes_atomic,
    write_singbox_rulesets_atomic,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, TcpProbeResult, VpnNode
from netdoctor.orchestrators import RealtimeConnectionMonitor, VpnLayerOrchestrator
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    eng = NetdoctorEngine(
        db_path=tmp_path / "s1.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        bundles_path=Path("configs/bundles.yaml"),
    )
    st = Storage(eng.db_path)
    try:
        st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Test", gateway_mac="aa:bb:cc:dd:ee:01"))
    finally:
        st.close()
    return eng


def test_local_rulesets_atomic_write_and_skip_unchanged(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    payload = {"rs-vpn": [{"domain_suffix": ["example.com"]}]}
    paths, hashes, changed = write_singbox_rulesets_atomic(rules_dir, payload)
    assert set(DEFAULT_RULESET_TAGS).issubset(set(paths.keys()))
    assert "rs-vpn" in changed
    assert json.loads(paths["rs-doh"].read_text(encoding="utf-8")) == {"version": 3, "rules": []}
    assert json.loads(paths["rs-vpn"].read_text(encoding="utf-8")) == {
        "version": 3,
        "rules": [{"domain_suffix": ["example.com"]}],
    }

    old_mtime_ns = paths["rs-vpn"].stat().st_mtime_ns
    time.sleep(0.02)
    _, hashes2, changed2 = write_singbox_rulesets_atomic(rules_dir, payload, prev_hashes=hashes)
    assert changed2 == []
    assert hashes2 == hashes
    assert paths["rs-vpn"].stat().st_mtime_ns == old_mtime_ns

    # Also skip write even when prev_hashes is omitted (disk sha256 match)
    _, _, changed3 = write_singbox_rulesets_atomic(rules_dir, payload)
    assert changed3 == []
    assert paths["rs-vpn"].stat().st_mtime_ns == old_mtime_ns

    # Stale per-provider smartdns file is cleared to empty rules
    stale = rules_dir / "rs-smartdns-oldprov.json"
    stale.write_text(json.dumps({"version": 3, "rules": [{"domain_suffix": ["old.example"]}]}), encoding="utf-8")
    _, _, changed4 = write_singbox_rulesets_atomic(rules_dir, payload)
    assert "rs-smartdns-oldprov" in changed4
    assert json.loads(stale.read_text(encoding="utf-8")) == {"version": 3, "rules": []}


def test_dpi_routes_atomic_skips_rewrite_when_unchanged(tmp_path: Path) -> None:
    tsv1, ver1, tok1 = update_dpi_routes_atomic(tmp_path, {"example.com": 2, "foo.bar": 0})
    m_tsv = tsv1.stat().st_mtime_ns
    m_ver = ver1.stat().st_mtime_ns
    time.sleep(0.02)
    tsv2, ver2, tok2 = update_dpi_routes_atomic(tmp_path, {"foo.bar": 0, "example.com": 2})
    assert tok2 == tok1
    assert tsv2.stat().st_mtime_ns == m_tsv
    assert ver2.stat().st_mtime_ns == m_ver


def test_discord_bundle_dpi_domains_not_stripped_by_no_split_vpn(tmp_path: Path) -> None:
    strategies = {s.id: s for s in DEFAULT_STRATEGIES}
    decs = [
        Decision(
            network_key="AS8402:home",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
        )
    ]
    cfg_dir = tmp_path / "cfg"
    generate_winws2_tcp_config(
        decisions=decs,
        strategies=strategies,
        lists_dir=tmp_path / "lists",
        configs_dir=cfg_dir,
        bundle_dpi_domains=["discord.com", "discord.gg", "discordapp.com"],
    )
    route_map = dict(
        line.split("\t")
        for line in (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii").splitlines()
        if "\t" in line
    )
    assert int(route_map["discord.com"]) >= 1
    assert int(route_map["discord.gg"]) >= 1
    assert int(route_map["discordapp.com"]) >= 1


def test_refresh_subscriptions_auto_defers_reload_when_active_connections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.core.engine as eng_mod

    eng = _make_engine(tmp_path)
    eng._desired_running = True
    st = Storage(eng.db_path)
    try:
        st.save_subscription("sub1", "https://example.com/sub.txt", [])
        st.set_vpn_sub_auto_update_settings(enabled=True, interval_hours=1.0)
    finally:
        st.close()

    reloads: list[str] = []
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(
        eng,
        "_active_working_connections",
        lambda service="sing-box": [{"process": "PathOfExile.exe", "remote": "198.51.100.5", "port": 20481}],
    )
    monkeypatch.setattr(eng, "reload_singbox", lambda *a, **kw: reloads.append("reload") or {"ok": True})
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: reloads.append("apply") or {"ok": True})

    async def _fake_refresh(storage: Storage, **_kw: Any) -> dict[str, Any]:
        storage.save_subscription(
            "sub1",
            "https://example.com/sub.txt",
            [
                VpnNode(
                    tag="DE-New",
                    protocol="vless",
                    server="198.51.100.55",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "DE-New", "server": "198.51.100.55", "server_port": 443},
                ).model_dump(mode="json")
            ],
        )
        return {"counts": {"sub1": 1}, "changed": True}

    monkeypatch.setattr(eng_mod, "refresh_all_subscriptions", _fake_refresh)

    res = eng.refresh_subscriptions_auto(force_sub_ids={"sub1"}, reason="event", event_cooldown_sec=0.0)
    assert res["ok"] is True
    assert res["changed"] is True
    assert res["deferred"] is True
    assert res["pending_core_reload"] is True
    assert eng.pending_core_reload is True
    assert reloads == []

    st_chk = Storage(eng.db_path)
    try:
        assert [n["tag"] for n in st_chk.get_all_subscription_nodes()] == ["DE-New"]
    finally:
        st_chk.close()


def test_single_get_connections_per_tick(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = _make_engine(tmp_path)
    calls = 0

    class _CountingClash:
        def get_connections_sync(self) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"connections": []}

    eng.clash_api = _CountingClash()  # type: ignore[assignment]
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})

    eng.get_connections_snapshot(include_live=True)
    assert calls == 1

    calls = 0
    asyncio.run(eng.orchestrator.monitor.auto_heal_connections(eng, max_domains_per_tick=1))
    assert calls == 1


def test_vpn_probe_never_mutates_vpn_select_and_no_50pct_false_outage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod

    orch = VpnLayerOrchestrator()
    selected_targets: list[tuple[str, str]] = []
    delay_timeouts: list[int] = []
    attempts: dict[str, int] = {}

    class _FakeClash:
        async def get_proxies(self) -> dict[str, Any]:
            return {
                "vpn-select": {"type": "Selector", "now": "N1", "all": ["N1", "N2", "N3", "N4"]},
                "vpn-probe": {"type": "Selector", "now": "N1", "all": ["N1", "N2", "N3", "N4"]},
                "N1": {"type": "VLESS", "now": ""},
                "N2": {"type": "VLESS", "now": ""},
                "N3": {"type": "VLESS", "now": ""},
                "N4": {"type": "Hysteria2", "now": ""},
            }

        async def select_outbound(self, group: str, tag: str) -> bool:
            selected_targets.append((group, tag))
            return True

        async def measure_node_delay(self, tag: str, *, url: str, timeout_ms: int) -> dict[str, Any]:
            delay_timeouts.append(timeout_ms)
            attempts[tag] = attempts.get(tag, 0) + 1
            if tag == "N1":
                # Succeeds on retry (simulating slow RTT ~700ms node)
                if attempts[tag] >= 2:
                    return {"ok": True, "delay_ms": 710.0, "error": ""}
                return {"ok": False, "delay_ms": None, "error": "timeout"}
            return {"ok": False, "delay_ms": None, "error": "timeout"}

    async def _fail_tcp(ip: str, *_a: Any, **_kw: Any) -> TcpProbeResult:
        if ip == "198.51.100.4":
            raise AssertionError("probe_tcp must not be called for UDP protocol hysteria2")
        return TcpProbeResult(result="timeout", target_ip=ip)

    monkeypatch.setattr(orch_mod, "probe_tcp", _fail_tcp)
    nodes = [
        {"tag": "N1", "protocol": "vless", "server": "198.51.100.1", "server_port": 443},
        {"tag": "N2", "protocol": "vless", "server": "198.51.100.2", "server_port": 443},
        {"tag": "N3", "protocol": "vless", "server": "198.51.100.3", "server_port": 443},
        {"tag": "N4", "protocol": "hysteria2", "server": "198.51.100.4", "server_port": 443},
    ]
    st = Storage(tmp_path / "vpn_probe.db")
    try:
        probed = asyncio.run(
            orch.probe_vpn_nodes(
                nodes,
                clash_client=_FakeClash(),  # type: ignore[arg-type]
                storage=st,
                vpn_probe_proxy_url="http://127.0.0.1:2081",
                control_host_check_fn=AsyncMock(return_value=True),
                geo_probe_fn=AsyncMock(return_value="DE"),
            )
        )
    finally:
        st.close()

    # Never switched live vpn-select
    assert all(grp != "vpn-select" for grp, _ in selected_targets)
    # 75% dead (3/4), but N1 is alive and internet is up -> NO transient_timeout
    by_tag = {n["tag"]: n for n in probed}
    assert by_tag["N1"]["alive"] is True
    assert by_tag["N1"]["effective_geo"] == "DE"
    assert by_tag["N2"]["probe_result"] != "transient_timeout"
    assert by_tag["N3"]["probe_result"] != "transient_timeout"
    assert by_tag["N4"]["probe_result"] != "transient_timeout"
    # Timeout raised to 4.5s+
    assert delay_timeouts and min(delay_timeouts) >= 4500


def test_deterministic_xray_ports_and_non_spamming_health_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _mk_reality(tag: str, sub_id: str = "sub1") -> VpnNode:
        return VpnNode(
            tag=tag,
            subscription_id=sub_id,
            protocol="vless",
            server="198.51.100.10",
            server_port=443,
            raw_outbound={
                "type": "vless",
                "tag": tag,
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "pk", "short_id": "01"}},
            },
        )

    cfg1, ports1 = generate_xray_bridge_config([_mk_reality("Alpha"), _mk_reality("Beta")])
    cfg2, ports2 = generate_xray_bridge_config([_mk_reality("Inserted"), _mk_reality("Beta"), _mk_reality("Alpha")])
    assert ports1["Alpha"] == ports2["Alpha"]
    assert ports1["Beta"] == ports2["Beta"]
    in1 = {ib["port"]: ib["tag"] for ib in cfg1["inbounds"]}
    in2 = {ib["port"]: ib["tag"] for ib in cfg2["inbounds"]}
    assert in1[ports1["Alpha"]] == in2[ports2["Alpha"]]
    assert in1[ports1["Beta"]] == in2[ports2["Beta"]]

    # Health check must NOT open raw TCP sockets (no EOF spam in xray.log)
    eng = _make_engine(tmp_path)
    xray_cfg = tmp_path / "xray.json"
    xray_cfg.write_text(json.dumps(cfg1), encoding="utf-8")

    def _forbid_connect(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("socket.create_connection must not be called by _check_xray_bridge_tcp_healthy")

    monkeypatch.setattr(socket, "create_connection", _forbid_connect)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"xray": {"running": True, "pid": os.getpid()}})
    # Current test process isn't listening on xray ports -> returns False cleanly without raw socket connect
    assert eng._check_xray_bridge_tcp_healthy(xray_cfg) is False


def test_singbox_check_local_rulesets_and_vpn_probe(tmp_path: Path) -> None:
    sb_exe = Path("bin/sing-box.exe")
    if not sb_exe.is_file():
        pytest.skip("bin/sing-box.exe not found")
    sb_path = tmp_path / "sing-box.json"
    cfg = generate_singbox_config(
        decisions=[
            Decision(network_key="AS1:home", domain="discord.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select")
        ],
        vpn_nodes=[
            VpnNode(
                tag="FI-1",
                protocol="vless",
                server="198.51.100.11",
                server_port=443,
                raw_outbound={"type": "vless", "tag": "FI-1", "server": "198.51.100.11", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555"},
            )
        ],
        output_path=sb_path,
        ruleset_dir=tmp_path / "rules",
    )
    assert any(ob.get("tag") == "vpn-probe" for ob in cfg["outbounds"])
    assert {"inbound": ["vpn-probe-in"], "outbound": "vpn-probe"} in cfg["route"]["rules"]
    assert all(rs["type"] == "local" and rs["format"] == "source" for rs in cfg["route"]["rule_set"])
    proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    assert "warn" not in (proc.stdout + proc.stderr).lower()


def test_reconcile_first_fit_top3_and_tray_heartbeat(tmp_path: Path) -> None:
    import threading
    from netdoctor.gui import NetdoctorGuiApp

    # 1) reconcile_active_node probes top-3 First-Fit batch instead of all 20 nodes
    orch = VpnLayerOrchestrator()
    probed_tags: list[str] = []
    nodes = [
        {"tag": f"N-{i:02d}", "protocol": "vless", "server": f"198.51.100.{i + 1}", "server_port": 443, "enabled": True}
        for i in range(20)
    ]
    proxies = {
        "vpn-select": {"type": "Selector", "now": "N-00", "all": [n["tag"] for n in nodes]},
        **{n["tag"]: {"type": "VLESS", "now": ""} for n in nodes},
    }

    class _FakeClash:
        async def get_proxies(self) -> dict[str, Any]:
            return proxies

        async def get_connections(self) -> dict[str, Any]:
            return {"connections": []}

        async def select_outbound(self, _group: str, _tag: str) -> bool:
            return True

        async def close_connections_by_node(self, _tag: str) -> int:
            return 0

        async def measure_node_delay(self, tag: str, *, url: str, timeout_ms: int) -> dict[str, Any]:
            probed_tags.append(tag)
            if tag == "N-01":
                return {"ok": True, "delay_ms": 55.0, "error": ""}
            return {"ok": False, "delay_ms": None, "error": "timeout"}

    st = Storage(tmp_path / "ff.db")
    try:
        res = asyncio.run(
            orch.reconcile_active_node(
                st,
                nodes,
                clash_client=_FakeClash(),  # type: ignore[arg-type]
                control_host_check_fn=AsyncMock(return_value=True),
            )
        )
    finally:
        st.close()

    assert res["ok"] is True
    assert res["selected"] == "N-01"
    # Only N-00 (active + retry) and first batch of 3 candidates probed (never all 20)
    assert len(set(probed_tags)) <= 4

    # 2) Tray-mode _watchdog_only_async invokes reconcile_vpn_health(min_interval_sec=30.0)
    called_intervals: list[float] = []
    done_ev = threading.Event()

    class _FakeBackend:
        def ensure_services_healthy(self) -> dict[str, Any]:
            return {"ok": True, "restarted": []}

        def reconcile_vpn_health(self, *, min_interval_sec: float = 30.0) -> dict[str, Any]:
            called_intervals.append(min_interval_sec)
            done_ev.set()
            return {"ok": True, "action": "keep_auto"}

    dummy = object.__new__(NetdoctorGuiApp)
    dummy._refreshing = False
    dummy._closed = False
    dummy._exiting = False
    dummy.backend = _FakeBackend()
    dummy._post = lambda fn, arg: fn(arg)
    dummy.log_console = lambda _msg: None
    dummy._watchdog_only_async()
    assert done_ev.wait(timeout=3.0)
    assert called_intervals == [30.0]
