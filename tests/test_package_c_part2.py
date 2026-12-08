from __future__ import annotations

import json
import sqlite3
import tkinter as tk
from pathlib import Path
from typing import Any

import pytest

from netdoctor.core.app_graph import AppGraphIndexer
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.gui_backend import GuiBackend
from netdoctor.models import (
    Decision,
    NetworkFingerprint,
    NetworkKind,
    Protocol,
    VpnNode,
)
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import CURRENT_DB_VERSION, Storage


def _seed_db_with_vpn(db_path: Path) -> str:
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_subscription(
            "sub-c2",
            "vless://node",
            [
                VpnNode(
                    tag="vless-eu",
                    name="EU Node",
                    protocol="vless",
                    server="203.0.113.55",
                    server_port=443,
                    raw_outbound={
                        "type": "vless",
                        "server": "203.0.113.55",
                        "server_port": 443,
                        "uuid": "00000000-0000-0000-0000-000000000001",
                    },
                ).model_dump()
            ],
        )
        return nk
    finally:
        st.close()


def test_c4_app_groups_respect_barriers_and_collect_metadata(tmp_path: Path) -> None:
    db_path = tmp_path / "c4_groups.db"
    _seed_db_with_vpn(db_path)
    pubs = {
        r"c:\games\r6\upc.exe": "Ubisoft Entertainment",
        r"c:\games\r6\rainbowsix.exe": "Ubisoft Entertainment",
        r"c:\apps\discord\discord.exe": "Discord Inc.",
        r"c:\windows\explorer.exe": "Microsoft Windows",
        r"c:\program files\google\chrome\chrome.exe": "Google LLC",
    }
    graph = AppGraphIndexer(publisher_reader=lambda exe, **_kw: pubs.get(str(exe).lower(), ""))

    st = Storage(db_path)
    try:
        # Barrier processes + two independent apps sharing a CDN domain
        graph.observe_process(st, r"C:\Windows\explorer.exe")
        graph.observe_process(
            st,
            r"C:\Games\R6\upc.exe",
            parent_exe=r"C:\Windows\explorer.exe",
        )
        graph.observe_process(
            st,
            r"C:\Games\R6\RainbowSix.exe",
            parent_exe=r"C:\Games\R6\upc.exe",
            has_raw_sockets=True,
        )
        graph.observe_process(
            st,
            r"C:\Apps\Discord\Discord.exe",
            parent_exe=r"C:\Windows\explorer.exe",
            has_raw_sockets=True,
        )
        graph.observe_process(
            st,
            r"C:\Program Files\Google\Chrome\chrome.exe",
            parent_exe=r"C:\Windows\explorer.exe",
        )
        graph.observe_process(
            st,
            r"C:\Program Files\Google\Chrome\chrome_helper.exe",
            parent_exe=r"C:\Program Files\Google\Chrome\chrome.exe",
        )

        graph.observe_domain(st, r"C:\Games\R6\upc.exe", "auth.ubisoft.com")
        graph.observe_domain(st, r"C:\Games\R6\RainbowSix.exe", "cdn.cloudflare.com")  # shared CDN ignored
        graph.observe_domain(st, r"C:\Apps\Discord\Discord.exe", "discord.com")
        graph.observe_domain(st, r"C:\Apps\Discord\Discord.exe", "cdn.cloudflare.com")
        graph.record_failed_socket(r"C:\Games\R6\RainbowSix.exe", "match.r6.ubisoft.com:443", "timeout")

        writes_before = graph.db_write_count
        groups = graph.list_app_groups(
            st,
            running_exes={r"c:\games\r6\rainbowsix.exe"},
            running_names={"rainbowsix.exe"},
        )
        # Read-only slice must perform 0 SQLite writes
        assert graph.db_write_count == writes_before
    finally:
        st.close()

    by_root = {g["root_exe"]: g for g in groups}
    # System shell explorer.exe is excluded from app groups
    assert not any("explorer.exe" in g["processes"] for g in groups)

    # Ubisoft launcher + RainbowSix are grouped together without Discord or Chrome
    r6_group = by_root[r"c:\games\r6\upc.exe"]
    assert set(r6_group["processes"]) == {"rainbowsix.exe", "upc.exe"}
    assert r6_group["running"] is True
    assert r6_group["running_processes"] == ["rainbowsix.exe"]
    assert r6_group["publisher"] == "Ubisoft Entertainment"
    assert r6_group["has_raw_sockets"] is True
    assert set(r6_group["domains"]) == {"auth.ubisoft.com", "ubisoft.com"}

    # Discord stays strictly isolated despite shared cloudflare.com & explorer.exe parent
    disc_group = by_root[r"c:\apps\discord\discord.exe"]
    assert disc_group["processes"] == ["discord.exe"]
    assert disc_group["running"] is False
    assert disc_group["publisher"] == "Discord Inc."
    assert disc_group["domains"] == ["discord.com"]

    # Browser barrier (chrome.exe) does not merge child chrome_helper.exe into another app
    assert r"c:\program files\google\chrome\chrome.exe" in by_root
    assert by_root[r"c:\program files\google\chrome\chrome.exe"]["processes"] == ["chrome.exe"]


def test_c5_all_4_route_modes_end_to_end_db_config_rulesets_no_udp_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "c5_modes.db"

    # Seed a complete v11 DB first, then downgrade apps CHECK constraint & user_version to 11
    st_init = Storage(db_path)
    st_init.close()

    # Verify v11 -> v12 migration upgrades CHECK constraint to accept direct_dpi
    con = sqlite3.connect(db_path)
    con.execute("DROP TABLE apps")
    con.execute(
        """
        CREATE TABLE apps (
            exe_path TEXT PRIMARY KEY,
            install_root TEXT NOT NULL DEFAULT '',
            publisher TEXT NOT NULL DEFAULT '',
            mtime INTEGER NOT NULL DEFAULT 0,
            size INTEGER NOT NULL DEFAULT 0,
            has_raw_sockets INTEGER NOT NULL DEFAULT 0,
            route_mode TEXT NOT NULL DEFAULT 'auto' CHECK (route_mode IN ('auto', 'vpn', 'tcp_vpn_udp_direct')),
            last_seen TEXT NOT NULL DEFAULT ''
        )
        """
    )
    con.execute(
        "INSERT INTO apps (exe_path, install_root, publisher, route_mode) VALUES (?, ?, ?, 'auto')",
        (r"c:\games\siege\upc.exe", r"c:\games\siege", "Ubisoft"),
    )
    con.execute("PRAGMA user_version = 11")
    con.commit()
    con.close()

    st = Storage(db_path)
    try:
        assert st.conn.execute("PRAGMA user_version").fetchone()[0] == CURRENT_DB_VERSION
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_subscription(
            "sub-1",
            "vless://node",
            [
                VpnNode(
                    tag="vless-1",
                    name="Node 1",
                    protocol="vless",
                    server="203.0.113.66",
                    server_port=443,
                    raw_outbound={
                        "type": "vless",
                        "server": "203.0.113.66",
                        "server_port": 443,
                        "uuid": "00000000-0000-0000-0000-000000000001",
                    },
                ).model_dump()
            ],
        )
        st.upsert_app(r"c:\games\siege\rainbowsix.exe", install_root=r"c:\games\siege", has_raw_sockets=True)
        st.upsert_app_edge(r"c:\games\siege\upc.exe", r"c:\games\siege\rainbowsix.exe", "parent")
        st.upsert_app_domain(r"c:\games\siege\upc.exe", "ubisoft.com")
        st.upsert_app_domain(r"c:\games\siege\rainbowsix.exe", "ubi.com")
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    from netdoctor.supervisor import ProcessSupervisor, validate_singbox_config

    sb_bin_dir = Path("bin")
    has_sb_exe = (sb_bin_dir / "sing-box.exe").is_file()

    udp_restarts: list[str] = []
    monkeypatch.setattr(backend, "reload_winws2", lambda *a, **kw: udp_restarts.append("reload_winws2"))
    monkeypatch.setattr(backend, "reload_winws2_if_changed", lambda *a, **kw: udp_restarts.append("reload_winws2_if_changed"))
    monkeypatch.setattr(ProcessSupervisor, "stop_process", lambda _self, name, *a, **kw: udp_restarts.append(f"stop:{name}"))
    monkeypatch.setattr(ProcessSupervisor, "start_process", lambda _self, name, *a, **kw: udp_restarts.append(f"start:{name}"))
    monkeypatch.setattr(ProcessSupervisor, "reload_process", lambda _self, name, *a, **kw: udp_restarts.append(f"reload:{name}"))

    # 1. auto: zero process rules in sing-box, no winws2 black hole
    res_auto = backend.set_app_route_mode(r"c:\games\siege\upc.exe", "auto")
    assert res_auto["ok"] is True
    assert set(res_auto["updated_exes"]) == {r"c:\games\siege\upc.exe", r"c:\games\siege\rainbowsix.exe"}
    sb_auto = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    assert not any(r.get("process_name") and "upc.exe" in (r.get("process_name") or []) for r in sb_auto["route"]["rules"])
    routes_auto = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "ubisoft.com\t0" not in routes_auto
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, tmp_path / "configs" / "sing-box.json")[0]

    # 2. direct_dpi: forced direct DPI profile for group domains without VPN routing
    res_dpi = backend.set_app_route_mode(r"c:\games\siege\upc.exe", "direct_dpi")
    assert res_dpi["route_mode"] == "direct_dpi"
    routes_dpi = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "ubisoft.com\t" in routes_dpi and "ubi.com\t" in routes_dpi
    sb_dpi = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    assert not any(
        r.get("outbound") == "vpn-select" and "upc.exe" in (r.get("process_name") or [])
        for r in sb_dpi["route"]["rules"]
    )
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, tmp_path / "configs" / "sing-box.json")[0]
    st_chk = Storage(db_path)
    try:
        assert st_chk.get_app(r"c:\games\siege\rainbowsix.exe")["route_mode"] == "direct_dpi"
    finally:
        st_chk.close()

    # 3. tcp_vpn_udp_direct: TCP -> vpn-select + dns-vpn (rs-bundles-tcp-vpn), UDP -> direct
    backend.set_app_route_mode(r"c:\games\siege\upc.exe", "tcp_vpn_udp_direct")
    sb_tv = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    tv_proc_rules = [r for r in sb_tv["route"]["rules"] if "upc.exe" in (r.get("process_name") or [])]
    assert any(r.get("network") == "tcp" and r.get("outbound") == "vpn-select" for r in tv_proc_rules)
    assert any(r.get("network") == "udp" and r.get("outbound") == "direct" for r in tv_proc_rules)
    assert any("dns-vpn" == r.get("server") and "upc.exe" in (r.get("process_name") or []) for r in sb_tv["dns"]["rules"])
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, tmp_path / "configs" / "sing-box.json")[0]
    backend.sync_rulesets_live()
    rs_tv = json.loads(backend.ruleset_server._rulesets["rs-bundles-tcp-vpn"][0].decode("utf-8"))
    rs_tv_procs = {p for rule in (rs_tv.get("rules") or []) for p in (rule.get("process_name") or [])}
    assert {"upc.exe", "rainbowsix.exe"} <= rs_tv_procs

    # 4. vpn: whole dynamic group (TCP + UDP) -> vpn-select + dns-vpn
    backend.set_app_route_mode(r"c:\games\siege\upc.exe", "vpn")
    sb_vpn = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    vpn_proc_rules = [r for r in sb_vpn["route"]["rules"] if "upc.exe" in (r.get("process_name") or [])]
    assert any(r.get("outbound") == "vpn-select" and "network" not in r for r in vpn_proc_rules)
    assert any("dns-vpn" == r.get("server") and "upc.exe" in (r.get("process_name") or []) for r in sb_vpn["dns"]["rules"])
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, tmp_path / "configs" / "sing-box.json")[0]
    backend.sync_rulesets_live()
    rs_vpn = json.loads(backend.ruleset_server._rulesets["rs-bundles-vpn"][0].decode("utf-8"))
    rs_vpn_procs = {p for rule in (rs_vpn.get("rules") or []) for p in (rule.get("process_name") or [])}
    assert {"upc.exe", "rainbowsix.exe"} <= rs_vpn_procs
    assert udp_restarts == []


def test_c5_direct_mode_v12_to_v13_priority_dns_no_forced_dpi_and_rulesets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "c5_direct_v12.db"

    st_init = Storage(db_path)
    st_init.close()

    # Downgrade apps CHECK constraint to v12 (4 modes) & user_version = 12
    con = sqlite3.connect(db_path)
    con.execute("DROP TABLE apps")
    con.execute(
        """
        CREATE TABLE apps (
            exe_path TEXT PRIMARY KEY,
            install_root TEXT NOT NULL DEFAULT '',
            publisher TEXT NOT NULL DEFAULT '',
            mtime INTEGER NOT NULL DEFAULT 0,
            size INTEGER NOT NULL DEFAULT 0,
            has_raw_sockets INTEGER NOT NULL DEFAULT 0,
            route_mode TEXT NOT NULL DEFAULT 'auto' CHECK (route_mode IN ('auto', 'direct_dpi', 'tcp_vpn_udp_direct', 'vpn')),
            last_seen TEXT NOT NULL DEFAULT ''
        )
        """
    )
    con.execute(
        "INSERT INTO apps (exe_path, install_root, publisher, route_mode) VALUES (?, ?, ?, 'auto')",
        (r"c:\games\siege\upc.exe", r"c:\games\siege", "Ubisoft"),
    )
    con.execute("PRAGMA user_version = 12")
    con.commit()
    con.close()

    vpn_node = VpnNode(
        tag="vless-1",
        name="Node 1",
        protocol="vless",
        server="203.0.113.66",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "server": "203.0.113.66",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
        },
    )
    st = Storage(db_path)
    try:
        assert st.conn.execute("PRAGMA user_version").fetchone()[0] == CURRENT_DB_VERSION == 13
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_subscription("sub-1", "vless://node", [vpn_node.model_dump()])
        st.save_decision(Decision(network_key=nk, domain="ubisoft.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", status="active", pinned=True))
        st.save_decision(Decision(network_key=nk, domain="openai.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns", status="active", pinned=True))
        st.upsert_app(r"c:\games\siege\rainbowsix.exe", install_root=r"c:\games\siege", has_raw_sockets=True)
        st.upsert_app_edge(r"c:\games\siege\upc.exe", r"c:\games\siege\rainbowsix.exe", "parent")
        st.upsert_app_domain(r"c:\games\siege\upc.exe", "ubisoft.com")
        st.upsert_app_domain(r"c:\games\siege\rainbowsix.exe", "ubi.com")
        st.upsert_app_domain(r"c:\games\siege\upc.exe", "openai.com")
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    from netdoctor.config_gen import generate_singbox_config
    from netdoctor.supervisor import ProcessSupervisor, validate_singbox_config

    sb_bin_dir = Path("bin")
    has_sb_exe = (sb_bin_dir / "sing-box.exe").is_file()

    udp_restarts: list[str] = []
    monkeypatch.setattr(backend, "reload_winws2", lambda *a, **kw: udp_restarts.append("reload_winws2"))
    monkeypatch.setattr(backend, "reload_winws2_if_changed", lambda *a, **kw: udp_restarts.append("reload_winws2_if_changed"))
    monkeypatch.setattr(ProcessSupervisor, "stop_process", lambda _self, name, *a, **kw: udp_restarts.append(f"stop:{name}"))
    monkeypatch.setattr(ProcessSupervisor, "start_process", lambda _self, name, *a, **kw: udp_restarts.append(f"start:{name}"))
    monkeypatch.setattr(ProcessSupervisor, "reload_process", lambda _self, name, *a, **kw: udp_restarts.append(f"reload:{name}"))

    res = backend.set_app_route_mode(r"c:\games\siege\upc.exe", "direct")
    assert res["ok"] is True
    assert res["route_mode"] == "direct"
    assert udp_restarts == []

    st_chk = Storage(db_path)
    try:
        direct_exes = {row["exe_path"] for row in st_chk.get_direct_apps()}
        assert {r"c:\games\siege\upc.exe", r"c:\games\siege\rainbowsix.exe"} <= direct_exes
        compiled = backend._compile_dynamic_routing_rules(st_chk, nk)
        decs = st_chk.get_decisions(nk, active_only=True)
    finally:
        st_chk.close()

    # No forced DPI for group domains in direct mode
    routes_direct = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8")
    assert "ubisoft.com\t" not in routes_direct
    assert "ubi.com\t" not in routes_direct

    # Inline sing-box.json: process direct rule strictly BEFORE VPN/SmartDNS domain rules
    sb_inline = json.loads((tmp_path / "configs" / "sing-box.json").read_text(encoding="utf-8"))
    r_rules = sb_inline["route"]["rules"]
    idx_dir_route = next(
        i for i, r in enumerate(r_rules)
        if r.get("outbound") == "direct" and "upc.exe" in (r.get("process_name") or []) and "network" not in r
    )
    idx_vpn_route = next(
        i for i, r in enumerate(r_rules)
        if r.get("outbound") == "vpn-select" and "ubisoft.com" in (r.get("domain_suffix") or [])
    )
    assert idx_dir_route < idx_vpn_route

    d_rules = sb_inline["dns"]["rules"]
    idx_dir_dns = next(
        i for i, r in enumerate(d_rules)
        if r.get("server") == "dns-doh" and "upc.exe" in (r.get("process_name") or [])
    )
    idx_vpn_dns = next(
        i for i, r in enumerate(d_rules)
        if str(r.get("server") or "").startswith("dns-vpn") or "dns-smartdns" in str(r.get("server") or "")
    )
    assert idx_dir_dns < idx_vpn_dns
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, tmp_path / "configs" / "sing-box.json")[0]

    # Remote ruleset mode: rs-bundles-direct strictly BEFORE rs-vpn & rs-smartdns*
    remote_cfg_path = tmp_path / "configs" / "sing-box-remote.json"
    sb_remote = generate_singbox_config(
        decs,
        vpn_nodes=[vpn_node],
        output_path=remote_cfg_path,
        ruleset_base_url="http://127.0.0.1:19091",
        bundle_rules=compiled,
        smartdns_domains=["openai.com"],
        smartdns_available=True,
    )
    assert any(rs.get("tag") == "rs-bundles-direct" for rs in sb_remote["route"]["rule_set"])
    rem_r_rules = sb_remote["route"]["rules"]
    idx_rs_dir_route = next(
        i for i, r in enumerate(rem_r_rules)
        if r.get("rule_set") == ["rs-bundles-direct"] and r.get("outbound") == "direct"
    )
    idx_rs_vpn_route = next(
        i for i, r in enumerate(rem_r_rules)
        if r.get("rule_set") == ["rs-vpn"]
    )
    assert idx_rs_dir_route < idx_rs_vpn_route

    rem_d_rules = sb_remote["dns"]["rules"]
    idx_rs_dir_dns = next(
        i for i, r in enumerate(rem_d_rules)
        if r.get("rule_set") == ["rs-bundles-direct"] and r.get("server") == "dns-doh"
    )
    idx_rs_vpn_dns = next(
        i for i, r in enumerate(rem_d_rules)
        if r.get("rule_set") == ["rs-vpn"] or any(str(t).startswith("rs-smartdns") for t in (r.get("rule_set") or []))
    )
    assert idx_rs_dir_dns < idx_rs_vpn_dns
    if has_sb_exe:
        assert validate_singbox_config(sb_bin_dir, remote_cfg_path)[0]

    backend.sync_rulesets_live()
    rs_dir = json.loads(backend.ruleset_server._rulesets["rs-bundles-direct"][0].decode("utf-8"))
    rs_dir_procs = {p for rule in (rs_dir.get("rules") or []) for p in (rule.get("process_name") or [])}
    assert {"upc.exe", "rainbowsix.exe"} <= rs_dir_procs
    assert not any("domain_suffix" in rule for rule in (rs_dir.get("rules") or []))


@pytest.mark.parametrize("initial_mode", ["auto", "direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn"])
def test_c5_background_auto_heal_never_changes_app_route_mode(tmp_path: Path, initial_mode: str) -> None:
    db_path = tmp_path / f"bg_{initial_mode}.db"
    _seed_db_with_vpn(db_path)
    exe = r"c:\apps\tool\tool.exe"
    st = Storage(db_path)
    try:
        st.upsert_app(exe, install_root=r"c:\apps\tool", route_mode=initial_mode)
        st.upsert_app_domain(exe, "tool.example")
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    res = backend.find_best_bypass_for_app(
        exe,
        budget="background",
        probe_fn=lambda dom, **_kw: {"ok": False, "ip": "198.51.100.10", "sni_dpi": True},
        dpi_wave_fn=lambda *a, **kw: None,
    )
    assert res["route_mode"] == initial_mode
    st_chk = Storage(db_path)
    try:
        assert st_chk.get_app(exe)["route_mode"] == initial_mode
    finally:
        st_chk.close()


def test_c4_c5_headless_gui_app_groups_mode_switcher_and_fix_button(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "c4_c5_gui.db"
    _seed_db_with_vpn(db_path)
    exe_upc = r"c:\games\r6\upc.exe"
    exe_r6 = r"c:\games\r6\rainbowsix.exe"
    st = Storage(db_path)
    try:
        st.upsert_app(exe_upc, install_root=r"c:\games\r6", publisher="Ubisoft", has_raw_sockets=False)
        st.upsert_app(exe_r6, install_root=r"c:\games\r6", publisher="Ubisoft", has_raw_sockets=True)
        st.upsert_app_edge(exe_upc, exe_r6, "parent")
        st.upsert_app_domain(exe_upc, "ubisoft.com")
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    try:
        app = NetdoctorGuiApp(backend=backend, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")

    try:
        app.withdraw()
        app.update_idletasks()
        monkeypatch.setattr(app, "run_bg", lambda label, fn, on_ok=None, on_err=None: on_ok(fn()) if on_ok else fn())

        snap = backend.get_status_snapshot()
        app.apply_snapshot(snap)
        assert exe_upc in app._app_group_widgets
        w_info = app._app_group_widgets[exe_upc]
        assert w_info["publisher"] == "Ubisoft"
        assert w_info["has_raw_sockets"] is True
        assert w_info["domains"] == ["ubisoft.com"]
        assert list(w_info["mode_buttons"].keys()) == ["auto", "direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn"]
        assert w_info["mode_buttons"]["direct"].cget("text") == "Напрямую"

        # Switch all 5 modes via UI buttons
        for target_mode in ("direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn", "auto"):
            btn = app._app_group_widgets[exe_upc]["mode_buttons"][target_mode]
            btn.invoke()
            st_chk = Storage(db_path)
            try:
                assert st_chk.get_app(exe_upc)["route_mode"] == target_mode
                assert st_chk.get_app(exe_r6)["route_mode"] == target_mode
            finally:
                st_chk.close()
            app.apply_snapshot(backend.get_status_snapshot())
            assert app._app_group_widgets[exe_upc]["mode"] == target_mode

        # Fix button invokes unified interactive pipeline & surfaces errors via run_bg
        fix_calls: list[tuple[str, str]] = []
        monkeypatch.setattr(
            backend,
            "find_best_bypass_for_app",
            lambda path, **kw: fix_calls.append((path, str(kw.get("budget")))) or {"ok": True, "route_mode": "auto", "winner": {"layer": "dpi"}},
        )
        app._app_group_widgets[exe_upc]["fix_btn"].invoke()
        assert fix_calls == [(exe_upc, "interactive")]

        app._bg_failed("Починка программы (Upc)", RuntimeError("fix failed"), None)
        assert "fix failed" in app.status_var.get()
    finally:
        app.destroy()


def test_c4_bundles_scroll_preserves_widgets_and_mousewheel_scrolls_canvas(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "c4_scroll.db"
    _seed_db_with_vpn(db_path)
    st = Storage(db_path)
    try:
        for i in range(15):
            exe = rf"c:\apps\app{i:02d}\app{i:02d}.exe"
            st.upsert_app(exe, install_root=rf"c:\apps\app{i:02d}", publisher=f"Vendor {i}")
            st.upsert_app_domain(exe, f"app{i:02d}.example")
    finally:
        st.close()

    backend = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    try:
        app = NetdoctorGuiApp(backend=backend, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")

    try:
        app.withdraw()
        app.geometry("900x480")
        app._open_domains_subview("bundles")

        snap = backend.get_status_snapshot()
        # Mark all 15 groups as running so they overflow the 480px viewport
        running_groups = [
            {**g, "running": True, "running_processes": [g["root_name"]]}
            for g in snap["app_groups"]
        ]
        snap_running = {**snap, "app_groups": running_groups}
        app.apply_snapshot(snap_running)
        app.update_idletasks()
        app.update()

        canvas = app._apps_canvas
        bbox = canvas.bbox("all")
        assert bbox is not None
        canvas.configure(scrollregion=bbox)
        canvas.yview_moveto(0.35)
        app.update_idletasks()

        card_ids_before = {k: v["card"].winfo_id() for k, v in app._app_group_widgets.items()}
        assert len(card_ids_before) == 15
        y_before = canvas.yview()[0]
        assert y_before > 0.1

        # Re-applying identical snapshot must NOT recreate cards or reset scroll position
        app.apply_snapshot(snap_running)
        app.update_idletasks()
        app.update()
        card_ids_after = {k: v["card"].winfo_id() for k, v in app._app_group_widgets.items()}
        assert card_ids_after == card_ids_before
        assert abs(canvas.yview()[0] - y_before) < 1e-6

        # MouseWheel on child Label and child Button inside a card must scroll parent Canvas
        canvas.yview_moveto(0.0)
        app.update_idletasks()
        assert canvas.yview()[0] == pytest.approx(0.0, abs=1e-4)

        first_info = next(iter(app._app_group_widgets.values()))
        first_card = first_info["card"]

        def _find_label(w: tk.Misc) -> tk.Label | None:
            if isinstance(w, tk.Label):
                return w
            for ch in w.winfo_children():
                found = _find_label(ch)
                if found is not None:
                    return found
            return None

        child_label = _find_label(first_card)
        assert child_label is not None
        child_btn = first_info["mode_buttons"]["auto"]

        child_label.event_generate("<MouseWheel>", delta=-120)
        app.update_idletasks()
        y_after_label = canvas.yview()[0]
        assert y_after_label > 0.0

        child_btn.event_generate("<MouseWheel>", delta=-120)
        app.update_idletasks()
        y_after_btn = canvas.yview()[0]
        assert y_after_btn > y_after_label
    finally:
        app.destroy()
