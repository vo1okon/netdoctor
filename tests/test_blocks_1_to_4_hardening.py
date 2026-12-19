"""Hardening tests for Blocks 1-4: zero conhost audit, update/metadata sync, multi-sub GUI, Xray watchdog, live Packet D, clean sing-box 1.14."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from netdoctor import __version__
from netdoctor.clash_api import ClashApiClient
from netdoctor.config_gen import generate_singbox_config
from netdoctor.core import engine as engine_mod
from netdoctor.core.engine import NetdoctorEngine, launch_gui_detached, resolve_gui_launcher
from netdoctor.core.ruleset_server import RuleSetServer
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.orchestrators import VpnLayerOrchestrator, scan_singbox_log_for_bridge_timeouts
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage
from netdoctor.updater import check_for_updates, sync_editable_metadata
from netdoctor.vpn import parse_subscription_payload


def _seed_db(db_path: Path) -> str:
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        return nk
    finally:
        st.close()


# ====================================================================
# BLOCK 1: AST Subprocess Audit, Restart Launcher, Update Cache, Metadata
# ====================================================================


def test_block1_ast_all_subprocesses_use_hidden_kwargs() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "netdoctor"
    py_files = sorted(src_root.rglob("*.py"))
    assert py_files
    checked_calls = 0
    for fpath in py_files:
        tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=str(fpath))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os" and func.attr in ("system", "popen", "spawnl", "spawnv"):
                    raise AssertionError(f"Unsafe os.{func.attr} in {fpath}:{node.lineno}")
                if func.value.id == "asyncio" and func.attr.startswith("create_subprocess"):
                    raise AssertionError(f"Unwrapped asyncio.{func.attr} in {fpath}:{node.lineno}")
                if func.value.id == "subprocess" and func.attr in ("run", "Popen"):
                    checked_calls += 1
                    has_hidden = any(
                        kw.arg is None
                        and isinstance(kw.value, ast.Call)
                        and isinstance(kw.value.func, ast.Name)
                        and kw.value.func.id == "hidden_subprocess_kwargs"
                        for kw in node.keywords
                    )
                    assert has_hidden, (
                        f"subprocess.{func.attr} missing **hidden_subprocess_kwargs(...) in {fpath}:{node.lineno}"
                    )
    assert checked_calls >= 15


def test_block1_launcher_prefers_pythonw_and_sets_src_pythonpath(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scripts_dir = tmp_path / ".venv" / "Scripts"
    scripts_dir.mkdir(parents=True)
    py_exe = scripts_dir / "python.exe"
    pyw_exe = scripts_dir / "pythonw.exe"
    gui_exe = scripts_dir / "netdoctor-gui.exe"
    for f in (py_exe, pyw_exe, gui_exe):
        f.write_bytes(b"MZ")
    (tmp_path / "src" / "netdoctor").mkdir(parents=True)

    launcher, prefix = resolve_gui_launcher(py_exe)
    assert Path(launcher).name.lower() == "pythonw.exe"
    assert prefix == ["-m", "netdoctor.gui"]

    captured: list[dict[str, Any]] = []

    def _fake_popen(cmd: list[str], **kw: Any) -> Any:
        captured.append({"cmd": list(cmd), **kw})
        return SimpleNamespace(pid=7777)

    monkeypatch.setattr(engine_mod.subprocess, "Popen", _fake_popen)
    res = launch_gui_detached(
        db_path=tmp_path / "netdoctor.db",
        working_dir=tmp_path,
        no_elevate=True,
    )
    assert res["ok"] is True
    assert captured
    call = captured[0]
    assert call["cwd"] == str(tmp_path.resolve())
    pp_parts = call["env"]["PYTHONPATH"].split(os.pathsep)
    assert pp_parts[0] == str((tmp_path / "src").resolve())
    if sys.platform == "win32":
        assert (call["creationflags"] & subprocess.CREATE_NO_WINDOW) == subprocess.CREATE_NO_WINDOW


def test_block1_update_cache_invalidated_and_badge_hidden(tmp_path: Path) -> None:
    import httpx

    db_path = tmp_path / "upd.db"
    st = Storage(db_path)
    try:
        stale_cache = {
            "ok": True,
            "update_available": True,
            "current_version": "0.4.2",
            "latest_version": __version__,
            "release_tag": __version__,
            "checked_at": "2026-12-19T10:00:00+00:00",
            "error": "",
        }
        st.set_setting("update_check_cache", json.dumps(stale_cache))

        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"tag_name": f"v{__version__}", "html_url": "https://example.invalid"})

        async def _run() -> dict[str, Any]:
            async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as cli:
                return await check_for_updates(
                    current_version=__version__,
                    storage=st,
                    client=cli,
                )

        res = asyncio.run(_run())
        assert res["ok"] is True
        assert res["cached"] is False
        assert res["update_available"] is False
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    try:
        app = NetdoctorGuiApp(backend=eng, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    try:
        app.withdraw()
        app.update_idletasks()
        # Even if stale payload claims update_available=True for same version, badge stays hidden
        app._apply_update_check_result(
            {"ok": True, "update_available": True, "current_version": "0.4.2", "latest_version": __version__},
            silent=True,
        )
        assert not app.update_badge_btn.winfo_manager()
        assert not app.apply_update_btn.winfo_manager()
    finally:
        app.on_close()


def test_block1_sync_editable_metadata_cleans_duplicates_without_setuptools(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "netdoctor"\nversion = "0.4.3"\n'
        '[project.scripts]\nnetdoctor = "netdoctor.cli:app"\n'
        '[project.gui-scripts]\nnetdoctor-gui = "netdoctor.gui:main"\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "netdoctor").mkdir(parents=True)
    (tmp_path / "src" / "netdoctor.egg-info").mkdir(parents=True)
    sp = tmp_path / ".venv" / "Lib" / "site-packages"
    sp.mkdir(parents=True)
    for stale in ("netdoctor-0.3.4.dist-info", "netdoctor-0.3.5.dist-info", "~etdoctor-0.3.1.dist-info"):
        d = sp / stale
        d.mkdir()
        (d / "METADATA").write_text("Name: netdoctor\nVersion: 0.3.4\n", encoding="utf-8")

    ok, msg = sync_editable_metadata(tmp_path, site_packages=sp, create_entrypoints=False)
    assert ok is True and "0.4.3" in msg
    assert not (sp / "netdoctor-0.3.4.dist-info").exists()
    assert not (sp / "netdoctor-0.3.5.dist-info").exists()
    assert not (sp / "~etdoctor-0.3.1.dist-info").exists()
    assert not (tmp_path / "src" / "netdoctor.egg-info").exists()
    fresh = sp / "netdoctor-0.4.3.dist-info"
    assert fresh.is_dir()
    assert "Version: 0.4.3" in (fresh / "METADATA").read_text(encoding="utf-8")
    assert (sp / "__editable__.netdoctor-0.4.3.pth").read_text(encoding="utf-8").strip() == str((tmp_path / "src").resolve())


# ====================================================================
# BLOCK 2: Multi-Sub GUI, Decoded HWID/happ:// Errors, Xray Watchdog & Failover, SmartDNS Reason
# ====================================================================


def test_block2_multi_sub_gui_statuses_and_decoded_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Placeholder 0.0.0.0 HWID error decoded cleanly
    with pytest.raises(ValueError, match="HWID"):
        parse_subscription_payload(
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#HWID%20limit%20reached"
        )
    # Encrypted happ:// link decoded cleanly
    with pytest.raises(ValueError, match="happ://"):
        parse_subscription_payload("happ://crypt3/abcdef123456")

    db_path = tmp_path / "msub.db"
    _seed_db(db_path)
    st = Storage(db_path)
    try:
        st.save_subscription(
            "sub_a",
            "https://alpha.example.org/sub",
            [
                {"tag": "DE-Live", "protocol": "vless", "server": "198.51.100.1", "server_port": 443, "region": "eu"},
                {"tag": "FI-Unprobed", "protocol": "vless", "server": "198.51.100.4", "server_port": 443, "region": "eu"},
            ],
            name="Alpha",
        )
        st.save_subscription(
            "sub_b",
            "https://beta.example.org/sub",
            [
                {"tag": "PL-RU", "protocol": "vless", "server": "198.51.100.2", "server_port": 443, "region": "eu"},
                {"tag": "NL-Dead", "protocol": "vless", "server": "198.51.100.3", "server_port": 443, "region": "eu"},
            ],
            name="Beta",
        )
        st.upsert_vpn_node_health({"node_tag": "PL-RU", "subscription_id": "sub_b", "effective_geo": "RU", "geo_ru_tainted": True})
        st.upsert_vpn_node_health({"node_tag": "NL-Dead", "subscription_id": "sub_b", "cb_state": "open", "consecutive_fails": 4, "last_error": "timeout"})
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    try:
        app = NetdoctorGuiApp(backend=eng, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    try:
        app.withdraw()
        app.update_idletasks()
        snap = eng.get_status_snapshot()
        app.apply_snapshot(snap)
        # Both subscriptions shown in vpn_subs_tree
        assert set(app.vpn_subs_tree.get_children()) == {"sub_a", "sub_b"}
        # Inspect node statuses & source labels
        rows = [app.vpn_tree.item(iid, "values") for iid in app.vpn_tree.get_children()]
        by_name = {str(r[1]).lstrip("▶ ").strip(): r for r in rows}
        assert by_name["DE-Live"][2] == "Alpha"
        assert by_name["FI-Unprobed"][2] == "Alpha"
        assert "Не проверен" in by_name["FI-Unprobed"][7]
        assert by_name["PL-RU"][2] == "Beta"
        assert "RU" in by_name["PL-RU"][3]
        assert "RU-выход" in by_name["PL-RU"][7]
        assert "Мёртв" in by_name["NL-Dead"][7]
        assert "Готов" not in by_name["NL-Dead"][7]

        # Selecting sub_b in vpn_subs_tree filters vpn_tree to Beta only
        app.vpn_subs_tree.selection_set("sub_b")
        app.on_vpn_sub_tree_select()
        filtered_rows = [app.vpn_tree.item(iid, "values") for iid in app.vpn_tree.get_children()]
        assert len(filtered_rows) == 2
        assert {str(r[2]) for r in filtered_rows} == {"Beta"}

        # Adding a broken HWID stub surfaces decoded error in vpn_sub_alert_lbl
        app._show_vpn_sub_alert("Панель вернула сообщение: HWID limit reached")
        assert "HWID limit reached" in app.vpn_sub_alert_lbl.cget("text")
    finally:
        app.on_close()


def test_block2_xray_watchdog_and_priority_ru_failover_no_pingpong(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "xr.db"
    _seed_db(db_path)
    st = Storage(db_path)
    try:
        nodes = [
            {"tag": "🇦🇹 вена =0", "display_name": "🇦🇹 вена =0", "protocol": "vless", "server": "198.51.100.10", "server_port": 443, "region": "eu", "priority": 1, "enabled": True},
            {"tag": "🇩🇪 DE-Backup", "display_name": "🇩🇪 DE-Backup", "protocol": "vless", "server": "198.51.100.11", "server_port": 443, "region": "eu", "priority": 2, "enabled": True},
        ]
        st.save_subscription("sub1", "https://example.org/sub", nodes)
        st.set_vpn_selection_policy(mode="priority", priority_node="🇦🇹 вена =0")

        # 1) Log timeout detection on 127.0.0.1:18100
        sb_log = tmp_path / "logs" / "sing-box.log"
        sb_log.parent.mkdir(parents=True, exist_ok=True)
        sb_log.write_text(
            "ERROR dial tcp 127.0.0.1:18100: i/o timeout\n"
            "ERROR dial tcp 127.0.0.1:18100: i/o timeout\n",
            encoding="utf-8",
        )
        errs, off = scan_singbox_log_for_bridge_timeouts(sb_log, 0, 18100)
        assert errs == 2 and off > 0

        # 2) bridge_unavailable does NOT quarantine remote servers (skip_cb_record=True)
        orch = VpnLayerOrchestrator()
        p_err, proto_ok, skip_cb = asyncio.run(
            orch._classify_tunnel_failure(
                "dial tcp 127.0.0.1:18100: i/o timeout",
                server="198.51.100.10",
                port=443,
                is_udp=False,
                prev_proto_ok=True,
                timeout=1.0,
            )
        )
        assert p_err == "bridge_unavailable"
        assert proto_ok is True
        assert skip_cb is True

        # 3) Priority node fails E2E -> switches to DE-Backup (failover_priority)
        state = {"now": "🇦🇹 вена =0", "at_ok": False, "at_geo": "AT"}

        class _FakeClash:
            async def get_proxies(self) -> dict[str, Any]:
                return {
                    "vpn-select": {"type": "Selector", "now": state["now"], "all": ["🇦🇹 вена =0", "🇩🇪 DE-Backup"]},
                    "🇦🇹 вена =0": {"type": "Socks"},
                    "🇩🇪 DE-Backup": {"type": "Vless"},
                }

            async def get_connections(self) -> dict[str, Any]:
                return {"connections": []}

            async def measure_node_delay(self, tag: str, *a: Any, **kw: Any) -> dict[str, Any]:
                if tag == "🇦🇹 вена =0":
                    return {"ok": state["at_ok"], "delay_ms": 45 if state["at_ok"] else None, "error": "" if state["at_ok"] else "dial tcp 127.0.0.1:18100: i/o timeout"}
                return {"ok": True, "delay_ms": 80, "error": ""}

            async def select_outbound(self, _group: str, tag: str) -> bool:
                state["now"] = tag
                return True

            async def close_connections_by_node(self, _tag: str) -> int:
                return 1

        clash = _FakeClash()
        r1 = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=True))  # type: ignore[arg-type]
        assert r1["action"] == "failover_priority"
        assert r1["selected"] == "🇩🇪 DE-Backup"

        # 4) If priority node recovers as RU-tainted, DE-Backup must NOT failback (no ping-pong!)
        state["at_ok"] = True
        st.upsert_vpn_node_health({"node_tag": "🇦🇹 вена =0", "effective_geo": "RU", "geo_ru_tainted": True, "cb_state": "closed", "protocol_ok": True})
        r2 = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=True))  # type: ignore[arg-type]
        assert r2["selected"] == "🇩🇪 DE-Backup"
        assert r2["action"] != "failback_priority"

        # 5) Once priority node is non-RU and alive, failback_priority returns to it
        st.upsert_vpn_node_health({"node_tag": "🇦🇹 вена =0", "effective_geo": "AT", "geo_ru_tainted": False, "cb_state": "closed", "protocol_ok": True})
        r3 = asyncio.run(orch.reconcile_active_node(st, nodes, clash_client=clash, force=True))  # type: ignore[arg-type]
        assert r3["action"] == "failback_priority"
        assert r3["selected"] == "🇦🇹 вена =0"
    finally:
        st.close()


def test_block2_smartdns_timeout_explicit_reason_without_foreign_vpn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "geo.db"
    nk = _seed_db(db_path)
    st = Storage(db_path)
    try:
        # Only RU node configured -> no foreign VPN nodes!
        st.save_subscription(
            "ru_sub",
            "https://example.org/ru",
            [{"tag": "🇷🇺 Moscow", "protocol": "vless", "server": "198.51.100.50", "server_port": 443, "region": "ru", "enabled": True}],
        )
    finally:
        st.close()

    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    monkeypatch.setattr(eng, "_resolve_network_info", lambda _st=None, **_kw: (nk, "TestISP", 12389, "home"))

    res = eng.find_best_bypass_for_domain(
        "gemini.google.com",
        probe_fn=lambda _d, proxy_url=None, timeout=3.0: {"ok": False, "http_status": 403, "stage": "geo_block", "error": "geo_block"},
        dns_roll_fn=lambda _d, _nk: None,
    )
    assert res["ok"] is False
    assert "SmartDNS недоступен" in res["failure_reason"]
    assert "RU" in res["failure_reason"]
    st_chk = Storage(db_path)
    try:
        t_row = st_chk.conn.execute(
            "SELECT stage, error FROM domain_tests WHERE domain = ? ORDER BY id DESC LIMIT 1",
            ("gemini.google.com",),
        ).fetchone()
        assert t_row is not None
        assert t_row["stage"] == "geo_escalation"
        assert "SmartDNS недоступен" in str(t_row["error"] or "")
    finally:
        st_chk.close()


# ====================================================================
# BLOCK 3: Live Runtime Packet D Integration + Clean sing-box 1.14 Check
# ====================================================================


def test_block3_live_packet_d_hot_reload_preserves_game_sockets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "pktd_live.db"
    _seed_db(db_path)
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    reload_sb_called = []
    reload_w_called = []
    verify_calls = []
    deleted_ids: list[str] = []

    monkeypatch.setattr(eng, "reload_singbox", lambda *a, **kw: reload_sb_called.append(True) or {"ok": True})
    monkeypatch.setattr(eng, "reload_winws2", lambda *a, **kw: reload_w_called.append(True) or {"ok": True})
    monkeypatch.setattr(eng, "schedule_packet_d_verification", lambda dom, trig, pid: verify_calls.append((dom, trig, pid)))
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(eng, "flush_mismatched_direct_connections", lambda **_kw: 0)

    clock = [1000.0]
    eng.orchestrator.monitor._clock_fn = lambda: clock[0]

    conns_state = [
        {"id": "br-hang", "chains": ["direct"], "upload": 400, "download": 0, "metadata": {"host": "stalled.example", "process": "chrome.exe", "network": "tcp", "destinationPort": "443"}},
        {"id": "poe-sock", "chains": ["direct"], "upload": 400, "download": 0, "metadata": {"host": "realm.example", "process": "PathOfExile.exe", "network": "tcp", "destinationPort": "443"}},
        {"id": "cs2-sock", "chains": ["direct"], "upload": 400, "download": 0, "metadata": {"host": "valve.example", "process": "cs2.exe", "network": "tcp", "destinationPort": "443"}},
    ]

    class _FakeClashSync:
        def get_connections_sync(self) -> dict[str, Any]:
            return {"connections": list(conns_state)}

        def close_connections_by_ids_sync(self, cids: list[str]) -> int:
            deleted_ids.extend(cids)
            return len(cids)

    eng.clash_api = _FakeClashSync()  # type: ignore[assignment]

    # Tick 1 seeds flows
    snap1 = eng.get_connections_snapshot(include_live=True, run_packet_d=True)
    assert snap1["packet_d_actions"] == []

    # Tick 2 (+2.5s): chrome stalled socket triggers hot-reload + selective close; PoE & CS2 stay untouched!
    clock[0] = 1002.5
    snap2 = eng.get_connections_snapshot(include_live=True, run_packet_d=True)
    actions = snap2["packet_d_actions"]
    assert len(actions) == 1
    assert actions[0]["domain"] == "stalled.example"
    assert actions[0]["trigger"] == "tls_hang"
    assert actions[0]["hot_reloaded"] is True
    assert "br-hang" in deleted_ids
    assert "poe-sock" not in deleted_ids
    assert "cs2-sock" not in deleted_ids
    assert reload_sb_called == []
    assert reload_w_called == []
    assert verify_calls and verify_calls[0][0] == "stalled.example"
    assert (tmp_path / "configs" / "dpi_routes.tsv").is_file()
    assert (tmp_path / "configs" / "dpi_routes.ver").is_file()


def test_block3_singbox_114_check_zero_warnings(tmp_path: Path) -> None:
    sb_exe = Path(__file__).resolve().parents[1] / "bin" / "sing-box.exe"
    if not sb_exe.is_file():
        pytest.skip("bin/sing-box.exe not present")

    srv = RuleSetServer(preferred_port=0)
    base_url = srv.start()
    try:
        sb_path = tmp_path / "sing-box.json"
        cfg = generate_singbox_config(
            decisions=[
                Decision(network_key="AS1:home:", domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2"),
            ],
            vpn_nodes=[
                VpnNode(
                    tag="DE-1",
                    protocol="vless",
                    server="198.51.100.1",
                    server_port=443,
                    raw_outbound={"type": "vless", "tag": "DE-1", "server": "198.51.100.1", "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555"},
                )
            ],
            output_path=sb_path,
            ruleset_base_url=base_url,
            clash_api_secret="test-secret-abc",
        )
        assert "independent_cache" not in cfg["dns"]
        proc = subprocess.run(
            [str(sb_exe), "check", "-c", str(sb_path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        assert proc.returncode == 0, combined
        assert "WARN" not in combined.upper() and "DEPRECATED" not in combined.upper(), combined
    finally:
        srv.stop()
