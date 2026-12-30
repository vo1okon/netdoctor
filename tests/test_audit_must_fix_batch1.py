"""Targeted regression tests for pre-release audit must-fix items #1, #2, #3, #4, #6, #10, #11, #12b."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from netdoctor.config_gen import (
    _staged_ascii_path_for,
    build_singbox_rulesets_payload,
    build_winws2_launch_cmd,
    bump_dpi_routes_ver_atomic,
    generate_singbox_config,
    generate_xray_bridge_config,
    update_dpi_routes_atomic,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import AI_FAIL_CLOSED_EXCLUDED_DOMAINS
from netdoctor.models import Decision, Protocol, VpnNode
from netdoctor.storage import Storage
from netdoctor.ui_v2 import launcher as launcher_mod


def test_launcher_exit_app_waits_for_stop_services_before_mutex_release(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    events: list[str] = []
    captured_exit: dict[str, Any] = {}
    tray_ready = threading.Event()

    class _FakeEvent:
        def __init__(self) -> None:
            self._handlers: list[Any] = []

        def __iadd__(self, fn: Any) -> "_FakeEvent":
            self._handlers.append(fn)
            return self

    class _FakeWindow:
        native = None

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.events = SimpleNamespace(closing=_FakeEvent(), shown=_FakeEvent(), loaded=_FakeEvent())

        def hide(self) -> None:
            pass

    class _FakeServer:
        url = "http://127.0.0.1:49123"
        token = "tok"
        ctx = SimpleNamespace(notify_status_changed=lambda: None)

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def start(self, timeout: float = 5.0) -> None:
            pass

        def stop(self) -> None:
            events.append("server_stop")

    class _FakeTray:
        is_running = False
        icon_added = False

        def __init__(self, *, on_exit: Any, **_kw: Any) -> None:
            captured_exit["fn"] = on_exit
            tray_ready.set()

        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    def _fake_start(**_kw: Any) -> None:
        assert tray_ready.wait(timeout=3.0), "tray init thread did not register on_exit"
        captured_exit["fn"]()
        time.sleep(0.02)

    fake_webview = SimpleNamespace(
        create_window=lambda *_a, **_kw: _FakeWindow(),
        start=_fake_start,
    )

    def _slow_stop_services(self: Any) -> None:
        time.sleep(0.15)
        events.append("stop_services_done")

    monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: True)
    monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, 77))
    monkeypatch.setattr(
        launcher_mod,
        "release_single_instance_mutex",
        lambda _h: events.append("mutex_released"),
    )
    monkeypatch.setattr(launcher_mod, "ApiServerThread", _FakeServer)
    monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
    monkeypatch.setattr(NetdoctorEngine, "stop_services", _slow_stop_services)
    monkeypatch.setattr(NetdoctorEngine, "schedule_first_run_dns_pick", lambda *_a, **_kw: None)

    with patch.dict("sys.modules", {"webview": fake_webview}):
        launcher_mod.launch_ui_v2(
            db_path=str(tmp_path / "exit.db"),
            logs_dir=str(tmp_path / "logs"),
            configs_dir=str(tmp_path / "configs"),
            lists_dir=str(tmp_path / "lists"),
            bin_dir=str(tmp_path / "bin"),
            allow_legacy_fallback=False,
        )

    assert "stop_services_done" in events
    assert "mutex_released" in events
    assert events.index("stop_services_done") < events.index("mutex_released")


def test_launcher_browser_fallback_waits_for_stop_event_and_cleans_up(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    events: list[str] = []
    tray_exit_holder: dict[str, Any] = {}
    tray_started = threading.Event()

    class _FakeServer:
        url = "http://127.0.0.1:49222"
        token = "tok"
        ctx = SimpleNamespace(notify_status_changed=lambda: None)

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def start(self) -> None:
            events.append("server_start")

        def stop(self) -> None:
            events.append("server_stop")

    class _FakeTray:
        is_running = False
        icon_added = False

        def __init__(self, *, on_exit: Any, **_kw: Any) -> None:
            tray_exit_holder["fn"] = on_exit

        def start(self) -> None:
            tray_started.set()

        def stop(self) -> None:
            pass

    monkeypatch.setattr(launcher_mod, "is_webview2_runtime_installed", lambda: False)
    monkeypatch.setattr(launcher_mod, "acquire_single_instance_mutex", lambda: (True, 88))
    monkeypatch.setattr(
        launcher_mod,
        "release_single_instance_mutex",
        lambda _h: events.append("mutex_released"),
    )
    monkeypatch.setattr(launcher_mod, "ApiServerThread", _FakeServer)
    monkeypatch.setattr(launcher_mod, "NetdoctorTrayIcon", _FakeTray)
    monkeypatch.setattr(launcher_mod.webbrowser, "open", lambda _u: True)
    monkeypatch.setattr(
        NetdoctorEngine,
        "stop_services",
        lambda _self: events.append("stop_services"),
    )

    result_holder: dict[str, Any] = {}

    def _run() -> None:
        result_holder["res"] = launcher_mod.launch_ui_v2(
            db_path=str(tmp_path / "fb.db"),
            logs_dir=str(tmp_path / "logs"),
            configs_dir=str(tmp_path / "configs"),
            lists_dir=str(tmp_path / "lists"),
            bin_dir=str(tmp_path / "bin"),
            allow_legacy_fallback=True,
        )

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    assert tray_started.wait(timeout=3.0)
    time.sleep(0.15)
    assert th.is_alive(), "browser fallback must keep process alive until tray exit"
    assert "mutex_released" not in events
    assert "server_stop" not in events

    tray_exit_holder["fn"]()
    th.join(timeout=3.0)
    assert not th.is_alive()
    assert result_holder["res"] == {"fallback": "browser", "url": "http://127.0.0.1:49222"}
    assert "server_stop" in events
    assert "stop_services" in events
    assert "mutex_released" in events
    assert events.index("server_stop") < events.index("mutex_released")
    assert events.index("stop_services") < events.index("mutex_released")


def test_vpn_select_default_always_present_when_all_nodes_geo_ru_tainted(tmp_path: Path) -> None:
    node1 = VpnNode(
        tag="DE-1",
        protocol="vless",
        server="203.0.113.10",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "DE-1",
            "server": "203.0.113.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
        },
    )
    node2 = VpnNode(
        tag="NL-1",
        protocol="vless",
        server="203.0.113.11",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "NL-1",
            "server": "203.0.113.11",
            "server_port": 443,
            "uuid": "22222222-2222-2222-2222-222222222222",
        },
    )
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[node1, node2],
        quarantined_tags={"DE-1"},
        geo_ru_tainted_tags={"DE-1", "NL-1"},
        vpn_sticky_ip=True,
        ruleset_dir=tmp_path / "rules",
        write_rulesets=True,
    )
    vpn_sel = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-select")
    vpn_probe = next(o for o in cfg["outbounds"] if o["tag"] == "vpn-probe")
    assert vpn_sel["default"] in vpn_sel["outbounds"]
    assert vpn_probe["default"] in vpn_probe["outbounds"]


def test_update_and_bump_dpi_routes_sync_staged_ascii_in_order(tmp_path: Path, monkeypatch: Any) -> None:
    cfg_dir = tmp_path / "Тест с пробелом" / "configs"
    stage_dir = tmp_path / "ascii_stage"
    write_order: list[str] = []

    import netdoctor.config_gen as cg

    orig_atomic = cg._write_bytes_atomic

    def _tracking_atomic(path: Path, data: bytes) -> None:
        if path.parent == stage_dir:
            write_order.append(path.suffix)
        orig_atomic(path, data)

    monkeypatch.setattr(cg, "_write_bytes_atomic", _tracking_atomic)

    tsv_path, ver_path, ver1 = update_dpi_routes_atomic(
        cfg_dir,
        {"example.com": 2},
        stage_dir=stage_dir,
    )
    staged_tsv = _staged_ascii_path_for(tsv_path, stage_dir=stage_dir)
    staged_ver = _staged_ascii_path_for(ver_path, stage_dir=stage_dir)
    assert staged_tsv is not None and staged_ver is not None
    assert staged_tsv.read_bytes() == tsv_path.read_bytes()
    assert staged_ver.read_text(encoding="ascii").strip() == ver1
    assert write_order == [".tsv", ".ver"]

    # Force a stale staged .tsv and confirm bump syncs .tsv before .ver.
    write_order.clear()
    staged_tsv.write_bytes(b"stale.example\t1\n")
    ver2 = bump_dpi_routes_ver_atomic(cfg_dir, stage_dir=stage_dir)
    assert ver2 is not None and ver2 != ver1
    assert staged_tsv.read_bytes() == tsv_path.read_bytes()
    assert staged_ver.read_text(encoding="ascii").strip() == ver2
    assert write_order == [".tsv", ".ver"]


def test_partial_rollback_distinct_at_files_and_stale_xray_cleanup(tmp_path: Path) -> None:
    # 1. Partial snapshot rollback preserves unrelated domains added during probing.
    eng = NetdoctorEngine(
        db_path=str(tmp_path / "eng.db"),
        logs_dir=str(tmp_path / "logs"),
        configs_dir=str(tmp_path / "configs"),
        lists_dir=str(tmp_path / "lists"),
        bin_dir=str(tmp_path / "bin"),
    )
    try:
        update_dpi_routes_atomic(eng.configs_dir, {"a.example": 2, "keep.example": 3})
        snap = eng.stage_dpi_routes_temporary(["a.example", "temp.example"], "s", slot_override=5)
        assert snap["ok"] is True
        # Simulate another route written concurrently while probing was in progress.
        current, _ = eng._read_current_dpi_routes_map()
        current["concurrent.example"] = 4
        update_dpi_routes_atomic(eng.configs_dir, current)

        assert eng.restore_dpi_routes_snapshot(snap) is True
        restored, _ = eng._read_current_dpi_routes_map()
        assert restored["a.example"] == 2
        assert restored["keep.example"] == 3
        assert restored["concurrent.example"] == 4
        assert "temp.example" not in restored
    finally:
        eng._shutting_down = True
        eng.close_storage()

    # 2. Distinct @config filenames for TCP and UDP roles.
    big_args = ["--lua-desync=fake:blob=tls_google:repeats=6"] * 20
    tcp_cmd = build_winws2_launch_cmd(
        tmp_path / "bin" / "winws2.exe",
        big_args,
        configs_dir=tmp_path / "configs",
        bin_path=tmp_path / "bin",
        at_file_threshold=100,
        role="tcp",
    )
    udp_cmd = build_winws2_launch_cmd(
        tmp_path / "bin" / "winws2.exe",
        big_args,
        configs_dir=tmp_path / "configs",
        bin_path=tmp_path / "bin",
        at_file_threshold=100,
        role="udp",
    )
    assert tcp_cmd[1].startswith("@") and udp_cmd[1].startswith("@")
    assert tcp_cmd[1] != udp_cmd[1]
    at_names = {p.name for p in (tmp_path / "configs").glob("winws2_*_at.txt")}
    assert any(n.startswith("winws2_tcp_") for n in at_names)
    assert any(n.startswith("winws2_udp_") for n in at_names)

    # 3. Stale xray.json is deleted when no bridge nodes are present.
    stale_xray = tmp_path / "configs" / "xray.json"
    stale_xray.parent.mkdir(parents=True, exist_ok=True)
    stale_xray.write_text('{"stale": true}', encoding="utf-8")
    _, ports = generate_xray_bridge_config([], output_path=stale_xray)
    assert ports == {}
    assert not stale_xray.exists()


def test_ai_fail_closed_degraded_dns_and_pinned_vpn_priority(tmp_path: Path) -> None:
    # 1. has_clean_ai_vpn=False triggers ai_fail_closed exclusion in ruleset payload.
    payload = build_singbox_rulesets_payload(
        [],
        has_usable_vpn=True,
        has_clean_ai_vpn=False,
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ai_route="vpn_main",
    )
    ai_suffixes = {
        s
        for r in payload.get("rs-ai", [])
        for s in (r.get("domain_suffix") or [])
    }
    for excluded in AI_FAIL_CLOSED_EXCLUDED_DOMAINS:
        assert excluded not in ai_suffixes

    # 2. vpn_first_degraded switches vpn_dns_tag to dns-doh & pinned_vpn_inline precedes geosite-ru.
    node = VpnNode(
        tag="DE-Dead",
        protocol="vless",
        server="203.0.113.50",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "DE-Dead",
            "server": "203.0.113.50",
            "server_port": 443,
            "uuid": "33333333-3333-3333-3333-333333333333",
        },
    )
    pinned_dec = Decision(
        network_key="AS1:home:aa",
        domain="pinned-ru.ru",
        protocol=Protocol.TLS,
        layer="vpn",
        pinned=True,
        source="user",
    )
    cfg = generate_singbox_config(
        decisions=[pinned_dec],
        vpn_nodes=[node],
        quarantined_tags={"DE-Dead"},
        routing_mode="vpn_first",
        stack_mode="hybrid",
        ruleset_dir=tmp_path / "rules",
        write_rulesets=True,
    )
    dns_rules = cfg["dns"]["rules"]
    assert cfg["dns"]["final"] == "dns-doh"
    pinned_idx = next(
        i
        for i, r in enumerate(dns_rules)
        if "pinned-ru.ru" in (r.get("domain_suffix") or [])
    )
    geosite_ru_idx = next(
        i
        for i, r in enumerate(dns_rules)
        if "geosite-ru" in (r.get("rule_set") or [])
    )
    assert pinned_idx < geosite_ru_idx
    assert dns_rules[pinned_idx]["server"] == "dns-doh"


def test_storage_schema_cache_migration_once_and_atomic_upserts(tmp_path: Path) -> None:
    db_file = tmp_path / "st.db"
    st1 = Storage(db_file)
    try:
        st1.set_setting("k1", "v1")
        st1.set_vpn_sub_auto_update_settings(True, 12.0)
        pol = st1.set_vpn_selection_policy(
            mode="priority",
            priority_node="DE-1",
            ai_node="US-1",
            sticky_ip=False,
            priorities={"DE-1": 10},
        )
        assert pol["mode"] == "priority"
        assert pol["priority_node"] == "DE-1"
        assert pol["ai_node"] == "US-1"
        assert pol["sticky_ip"] is False
        assert pol["priorities"] == {"DE-1": 10}

        # Atomic upsert helpers.
        assert st1.set_bundle_pinned("nk1", "discord", True) is True
        assert st1.set_bundle_pinned("nk1", "discord", False) is True
        assert st1.set_app_route_mode(r"C:\Apps\Demo.exe", "vpn") is True
        assert st1.set_app_route_mode(r"C:\Apps\Demo.exe", "direct") is True
        assert st1.update_vpn_usage_status("sub.example.com", "demoted", demoted_strategy_id="s1", cooldown_until=100.0)
        assert st1.update_vpn_usage_status("sub.example.com", "active")
        usage = st1.get_vpn_usage_map()["sub.example.com"]
        assert usage["status"] == "active"
        assert usage["demoted_strategy_id"] == "s1"
        assert usage["cooldown_until"] == 100.0
    finally:
        st1.close()

    # After writing to the DB (mtime and size changed), reopening must NOT re-run _init_schema.
    with patch.object(Storage, "_init_schema", side_effect=AssertionError("should not re-init")) as mock_init:
        st2 = Storage(db_file)
        try:
            assert st2.get_setting("k1") == "v1"
        finally:
            st2.close()
        mock_init.assert_not_called()

    # Legacy migration picks latest updated_at DESC and does NOT re-run after clearing routing_policies.
    mig_db = tmp_path / "mig.db"
    st_m = Storage(mig_db)
    try:
        with st_m._lock, st_m.conn:
            st_m.conn.execute("DELETE FROM routing_policies")
            st_m.conn.execute("DELETE FROM settings WHERE key = 'legacy_policies_migrated'")
            st_m.conn.execute(
                """
                INSERT INTO decisions (
                    network_key, domain, protocol, layer, strategy_id, pinned, updated_at
                ) VALUES ('nk_old', 'dup.example', 'tls', 'direct', NULL, 1, '2026-01-01T00:00:00+00:00')
                """
            )
            st_m.conn.execute(
                """
                INSERT INTO decisions (
                    network_key, domain, protocol, layer, strategy_id, pinned, updated_at
                ) VALUES ('nk_new', 'dup.example', 'tls', 'vpn', NULL, 1, '2026-06-01T00:00:00+00:00')
                """
            )
        inserted = st_m.migrate_legacy_policies_if_empty()
        assert inserted >= 2
        dup_pol = [
            p for p in st_m.list_routing_policies(scope="domain", enabled_only=False)
            if p["target"] == "dup.example"
        ]
        assert len(dup_pol) == 1
        assert dup_pol[0]["action"] == "vpn"

        # Clear routing_policies and confirm migration flag prevents re-migration.
        with st_m._lock, st_m.conn:
            st_m.conn.execute("DELETE FROM routing_policies")
        assert st_m.migrate_legacy_policies_if_empty() == 0
        assert st_m.list_routing_policies(enabled_only=False) == []
    finally:
        st_m.close()
