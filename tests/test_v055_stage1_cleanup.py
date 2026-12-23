from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

import netdoctor.orchestrators as orch_mod
import netdoctor.supervisor as sup_mod
import netdoctor.updater as upd_mod
from netdoctor.config_gen import generate_singbox_config, generate_winws2_tcp_config
from netdoctor.core.app_graph import AppGraphIndexer, derive_install_root, normalize_exe_path
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.diagnostics_bundle import _build_summary_md
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VerdictClass, VpnNode
from netdoctor.selector import DEFAULT_STRATEGIES, run_strategy_pipeline
from netdoctor.storage import Storage


def _vless_node() -> VpnNode:
    return VpnNode(
        tag="DE-1",
        display_name="DE-1",
        subscription_id="sub1",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        region="eu",
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": "DE-1",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "198.51.100.10"},
        },
    )


def test_no_yandex_dns_and_smartdns_catalog_updated() -> None:
    catalog = {s["id"]: s for s in orch_mod.BUILTIN_DNS_CATALOG}
    for sid, srv in catalog.items():
        assert "yandex" not in sid.lower()
        assert "dot.dns.yandex.net" not in str(srv.get("doh_url") or "").lower()
    assert not any("yandex.net" in d.lower() for d in orch_mod._DNS_INFRA_EXPLICIT)

    pass_txt = Path("lists/pass_domains.txt").read_text(encoding="utf-8").lower()
    assert "dot.dns.yandex.net" not in pass_txt

    smart = {sid: srv for sid, srv in catalog.items() if srv.get("role") == "smartdns"}
    assert set(smart.keys()) == {"comss_dns", "malw_link_2", "xbox_dns"}
    assert smart["xbox_dns"]["doh_url"] == "https://xbox-dns.ru/dns-query"
    assert smart["xbox_dns"]["ip"] == "111.88.96.54"


def test_smartdns_absent_in_vpn_first_and_present_in_dpi_only(tmp_path: Path) -> None:
    db_path = tmp_path / "modes.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.set_setting("stack_mode", "hybrid")
        st.set_setting("smartdns_enabled", "1")
        st.save_subscription("sub1", "https://example.invalid/sub", [_vless_node().model_dump()])

        # In vpn_first, roll_dns_for_domain short-circuits and returns None
        assert asyncio.run(orch_mod.DnsLayerOrchestrator().roll_dns_for_domain("chatgpt.com", nk, storage=st)) is None

        # In vpn_first, run_strategy_pipeline must NOT emit SmartDNS decision
        res_vpn = asyncio.run(
            run_strategy_pipeline(
                network_key=nk,
                domain="chatgpt.com",
                verdicts=[VerdictClass.GEO_BLOCK],
                storage=st,
                vpn_available=True,
                allow_live_dpi=False,
            )
        )
        assert res_vpn["decision"] is not None
        assert res_vpn["decision"].layer != "dns" or not str(res_vpn["decision"].strategy_id or "").startswith("smartdns")
    finally:
        st.close()

    # In vpn_first sing-box config: zero dns-smartdns* and zero rs-smartdns*
    decs = [
        Decision(network_key=nk, domain="deepl.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:xbox_dns"),
    ]
    sb_vpn = generate_singbox_config(
        decisions=decs,
        vpn_nodes=[_vless_node()],
        routing_mode="vpn_first",
        smartdns_available=True,
        ruleset_dir=tmp_path / "rules_vpn",
        enable_tun=False,
    )
    assert not any(str(s.get("tag") or "").startswith("dns-smartdns") for s in sb_vpn["dns"]["servers"])
    assert not any(str(rs.get("tag") or "").startswith("rs-smartdns") for rs in sb_vpn["route"]["rule_set"])

    # Full dpi_only generation via engine + sing-box check
    eng_db = tmp_path / "dpi_only.db"
    st2 = Storage(eng_db)
    try:
        nk2 = st2.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st2.set_setting("stack_mode", "dpi_only")
        st2.set_setting("smartdns_enabled", "1")
        st2.save_subscription("sub1", "https://example.invalid/sub", [_vless_node().model_dump()])
        st2.save_decision(
            Decision(network_key=nk2, domain="gemini.google.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:xbox_dns")
        )
        st2.save_decision(
            Decision(network_key=nk2, domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="fake_tls_auto_1")
        )
        st2.save_decision(
            Decision(network_key=nk2, domain="youtube.com", protocol=Protocol.QUIC, layer="dpi", strategy_id="quic_fallback_tcp")
        )
    finally:
        st2.close()

    eng = NetdoctorEngine(
        db_path=eng_db,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    eng.trigger_apply_configs()
    sb_dpi_path = tmp_path / "configs" / "sing-box.json"
    sb_dpi = json.loads(sb_dpi_path.read_text(encoding="utf-8"))

    rs_tags = {str(rs.get("tag") or "") for rs in sb_dpi["route"]["rule_set"]}
    assert "rs-doh" in rs_tags
    assert "rs-quic-reject" in rs_tags
    assert any(t.startswith("rs-smartdns") for t in rs_tags)
    assert not any(r.get("protocol") == ["tls", "http"] and r.get("outbound") == "vpn-select" for r in sb_dpi["route"]["rules"])
    assert not (tmp_path / "configs" / "xray.json").exists()

    tcp_args, _pal, _routes = generate_winws2_tcp_config(
        decisions=[Decision(network_key=nk2, domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="fake_tls_auto_1")],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
        configs_dir=tmp_path / "configs",
        default_on_dpi=True,
    )
    assert "--lua-desync=pass:strategy=1" not in " ".join(tcp_args)

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_dpi_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr


def test_app_group_deduplicates_case_slashes_and_versioned_dirs(tmp_path: Path) -> None:
    assert normalize_exe_path("C:/Users/Test/AppData/Local/Discord/app-1.0.9163/Discord.exe") == (
        "c:\\users\\test\\appdata\\local\\discord\\app-1.0.9163\\discord.exe"
    )
    assert derive_install_root(r"C:\Users\Test\AppData\Local\Discord\app-1.0.9163\Discord.exe") == (
        r"c:\users\test\appdata\local\discord"
    )
    assert derive_install_root(r"C:\Users\Test\AppData\Local\Discord\app-1.0.9164\Discord.exe") == (
        r"c:\users\test\appdata\local\discord"
    )

    st = Storage(tmp_path / "apps.db")
    try:
        # Insert mixed-case/slash duplicates and two versioned folders directly
        st.conn.execute(
            "INSERT INTO apps (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen) "
            "VALUES (?, ?, 'Discord Inc.', 0, 0, 0, 'auto', '2026-01-01T10:00:00+00:00')",
            ("C:/Apps/Discord/app-1.0.9163/Discord.exe", "C:/Apps/Discord/app-1.0.9163"),
        )
        st.conn.execute(
            "INSERT INTO apps (exe_path, install_root, publisher, mtime, size, has_raw_sockets, route_mode, last_seen) "
            "VALUES (?, ?, 'Discord Inc.', 0, 0, 0, 'vpn', '2026-01-02T10:00:00+00:00')",
            (r"c:\apps\discord\app-1.0.9164\discord.exe", r"c:\apps\discord\app-1.0.9164"),
        )
        st.conn.commit()
        idx = AppGraphIndexer()
        groups = idx.list_app_groups(st)
        discord_groups = [g for g in groups if "discord" in g["name"].lower()]
        assert len(discord_groups) == 1
        assert discord_groups[0]["route_mode"] == "vpn"
        assert "app-1.0.9164" in discord_groups[0]["root_exe"]
    finally:
        st.close()


def test_summary_md_includes_expert_mode_and_redacted_non_default_settings() -> None:
    md = _build_summary_md(
        user_comment="test",
        routing_mode="vpn_first",
        sup_state={"processes": {}},
        sb_cfg=None,
        db_snapshot={
            "settings": {
                "expert_mode": "1",
                "stack_mode": "dpi_only",
                "ui_theme": "dark",  # default -> omitted
                "clash_api_secret": "super-secret-value-12345",
                "custom_sub_url": "https://secret.example/sub?token=abc",
            },
            "vpn_node_health": [],
        },
        db_stats={"total": 0, "alive": 0, "transient_timeout": 0, "ru_exit": 0},
        netdoctor_log_text="",
        singbox_log_text="",
        engine_state={"expert_mode": True},
    )
    assert "- **Expert mode:** on" in md
    assert "## Non-default settings" in md
    assert "- `stack_mode` = `dpi_only`" in md
    assert "`ui_theme`" not in md
    assert "super-secret-value-12345" not in md
    assert "https://secret.example/sub" not in md
    assert "***REDACTED***" in md


def test_updater_retries_permission_error_and_stops_services(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) _write_bytes_atomic retries on PermissionError
    target = tmp_path / "app.bin"
    target.write_bytes(b"old")
    calls = {"n": 0}
    real_replace = os.replace

    def flaky_replace(src: Any, dst: Any) -> None:
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError(32, "file in use")
        real_replace(src, dst)

    monkeypatch.setattr(sup_mod.os, "replace", flaky_replace)
    monkeypatch.setattr(sup_mod.time, "sleep", lambda _s: None)
    sup_mod._write_bytes_atomic(target, b"new", attempts=5, base_delay=0.0)
    assert target.read_bytes() == b"new"
    assert calls["n"] == 3

    # 2) _stop_services_before_update invokes pre_stop, persisted stop, orphan cleanup, and handle wait
    order: list[str] = []
    monkeypatch.setattr(upd_mod, "stop_persisted_supervisor", lambda **_kw: order.append("persisted"))
    monkeypatch.setattr(upd_mod, "cleanup_orphaned_service_processes", lambda *_a, **_kw: order.append("orphans"))
    monkeypatch.setattr(upd_mod, "wait_ports_released", lambda *_a, **_kw: order.append("ports") or [])
    monkeypatch.setattr(upd_mod, "wait_file_handles_released", lambda *_a, **_kw: order.append("handles") or True)
    upd_mod._stop_services_before_update(tmp_path / "bin", tmp_path / "logs", pre_stop_fn=lambda: order.append("pre_stop"))
    assert order == ["pre_stop", "persisted", "orphans", "ports", "handles"]


def test_zero_alive_degraded_snapshot_warning_and_phase(tmp_path: Path) -> None:
    db_path = tmp_path / "zero_alive.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    eng._vpn_degraded_no_alive = True
    snap = eng.get_status_snapshot()
    assert snap["vpn_degraded"] is True
    assert snap["vpn_degraded_reason"] == "VPN-серверы не отвечают — включён безопасный режим без VPN"
    assert snap["vpn_refresh_phase"] == "all_unavailable"
    assert snap["vpn_refresh_status_text"] == "Все ноды недоступны"

    eng._sub_refresh_in_progress = True
    snap2 = eng.get_status_snapshot()
    assert snap2["vpn_refresh_phase"] == "checking"
    assert snap2["vpn_refresh_status_text"] == "Проверка серверов..."
