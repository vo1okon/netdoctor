"""Regression tests for VPN node display colors, stale error clearing, sorting, and dead-node filtering."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from netdoctor.core.engine import NetdoctorEngine
from netdoctor.gui import classify_vpn_node_display
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )


def _create_app(tmp_path: Path):
    import tkinter as tk
    from netdoctor.gui import NetdoctorGuiApp

    eng = _make_engine(tmp_path)
    try:
        app = NetdoctorGuiApp(backend=eng, auto_start=False)
    except tk.TclError as exc:
        pytest.skip(f"Tcl/Tk display unavailable: {exc}")
    app.withdraw()
    app.update_idletasks()
    return app, eng


def test_alive_node_with_clean_egress_false_is_green_not_red(tmp_path: Path) -> None:
    node_ru = {
        "tag": "NL-RU-Exit",
        "display_name": "NL-RU-Exit",
        "region": "nl",
        "effective_geo": "RU",
        "geo_ru_tainted": True,
        "protocol": "vless",
        "transport": "tcp",
        "server": "198.51.100.10",
        "server_port": 443,
        "alive": True,
        "ping_ms": 140.0,
        "cb_state": "closed",
        "last_error": "",
        "clean_egress": False,
        "clean_egress_reason": "gemini_google_geo=RU",
    }
    health_txt, row_tag, tier = classify_vpn_node_display(node_ru)
    assert row_tag == "ok"
    assert "🟢" in health_txt
    assert "AI блок" in health_txt
    assert "Google GeoIP=RU" in health_txt
    assert tier == 3

    app, _eng = _create_app(tmp_path)
    try:
        app.last_snapshot = {
            "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
            "orchestrators": {"vpn": {"best_node": "", "ai_node": "", "ai_mode": "auto"}},
            "vpn_nodes": [node_ru],
            "subscriptions_meta": [],
        }
        app.populate_vpn_table([node_ru])
        children = app.vpn_tree.get_children()
        assert len(children) == 1
        assert app.vpn_tree.item(children[0], "tags") == ("ok",)
        vals = app.vpn_tree.item(children[0], "values")
        assert "🟢" in str(vals[7])
        assert "Google GeoIP=RU" in str(vals[7])
    finally:
        app.on_close()


def test_successful_probe_clears_stale_error_and_updates_signature(tmp_path: Path) -> None:
    app, eng = _create_app(tmp_path)
    storage = Storage(eng.db_path)
    try:
        node = {
            "tag": "DE-Node",
            "subscription_id": "sub_1",
            "display_name": "DE-Node",
            "region": "de",
            "protocol": "vless",
            "transport": "tcp",
            "server": "198.51.100.20",
            "server_port": 443,
        }
        # Seed a quarantined/dead DB state with stale error.
        storage.upsert_vpn_node_health(
            {
                "node_tag": "DE-Node",
                "subscription_id": "sub_1",
                "cb_state": "open",
                "consecutive_fails": 4,
                "quarantined_until": "2099-01-01T00:00:00+00:00",
                "ewma_rtt_ms": 210.0,
                "protocol_ok": 1,
                "egress_ip": "",
                "egress_country": "DE",
                "effective_geo": "DE",
                "geo_ru_tainted": 0,
                "geo_checked_at": "",
                "target_caps": {},
                "last_error": "timeout",
                "last_checked_at": "2026-01-01T00:00:00+00:00",
            }
        )
        dead_nodes = eng._merge_vpn_ping_cache(
            [node],
            health_map=storage.get_vpn_node_health_map(),
            policy={"mode": "auto"},
        )
        app.last_snapshot = {
            "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
            "orchestrators": {"vpn": {"best_node": "", "ai_node": "", "ai_mode": "auto"}},
            "vpn_nodes": dead_nodes,
            "subscriptions_meta": [],
        }
        app.populate_vpn_table(dead_nodes)
        sig_before = app._vpn_signature
        assert app.vpn_tree.item("n0", "tags") == ("bad",)

        # Live active node with valid ping must NOT be rendered red even with stale DB record.
        active_merged = eng._merge_vpn_ping_cache(
            [node],
            health_map=storage.get_vpn_node_health_map(),
            policy={"mode": "auto"},
            active_node_tag="DE-Node",
        )
        assert active_merged[0]["alive"] is True
        assert active_merged[0]["cb_state"] == "closed"
        assert active_merged[0]["consecutive_fails"] == 0
        assert active_merged[0]["last_error"] == ""

        # Successful record_node_result clears last_error and resets cb_state to closed.
        rec = eng.orchestrator.vpn.record_node_result(
            storage,
            node,
            ok=True,
            rtt_ms=115.0,
            protocol_ok=True,
        )
        assert rec["cb_state"] == "closed"
        assert rec["consecutive_fails"] == 0
        assert rec["last_error"] == ""

        alive_nodes = eng._merge_vpn_ping_cache(
            [node],
            health_map=storage.get_vpn_node_health_map(),
            policy={"mode": "auto"},
        )
        assert alive_nodes[0]["alive"] is True
        assert alive_nodes[0]["cb_state"] == "closed"
        assert alive_nodes[0]["last_error"] == ""

        app.populate_vpn_table(alive_nodes)
        assert app._vpn_signature != sig_before
        assert app.vpn_tree.item("n0", "tags") == ("ok",)
        assert "🟢" in str(app.vpn_tree.item("n0", "values")[7])
    finally:
        storage.close()
        app.on_close()


def test_sort_order_hide_dead_filter_and_summary_counter(tmp_path: Path) -> None:
    app, _eng = _create_app(tmp_path)
    try:
        nodes: list[dict[str, Any]] = [
            {
                "tag": "Dead-Open",
                "display_name": "Dead-Open",
                "region": "de",
                "protocol": "vless",
                "server": "198.51.100.1",
                "server_port": 443,
                "alive": False,
                "cb_state": "open",
                "consecutive_fails": 5,
                "last_error": "timeout",
            },
            {
                "tag": "Unchecked-Node",
                "display_name": "Unchecked-Node",
                "region": "fr",
                "protocol": "vless",
                "server": "198.51.100.2",
                "server_port": 443,
                "cb_state": "closed",
                "consecutive_fails": 0,
            },
            {
                "tag": "Alive-Slow",
                "display_name": "Alive-Slow",
                "region": "us",
                "protocol": "vless",
                "server": "198.51.100.3",
                "server_port": 443,
                "alive": True,
                "ping_ms": 320.0,
                "cb_state": "closed",
                "clean_egress": False,
                "clean_egress_reason": "gemini_google_geo=RU",
            },
            {
                "tag": "Alive-Fast",
                "display_name": "Alive-Fast",
                "region": "fi",
                "protocol": "vless",
                "server": "198.51.100.4",
                "server_port": 443,
                "alive": True,
                "ping_ms": 95.0,
                "cb_state": "closed",
                "clean_egress": True,
                "clean_egress_reason": "gemini_ok(FI)",
            },
            {
                "tag": "AI-Node",
                "display_name": "AI-Node",
                "region": "nl",
                "protocol": "vless",
                "server": "198.51.100.5",
                "server_port": 443,
                "alive": True,
                "ping_ms": 400.0,
                "is_ai_active": True,
                "cb_state": "closed",
                "clean_egress": True,
                "clean_egress_reason": "gemini_ok(NL)",
            },
            {
                "tag": "Main-Node",
                "display_name": "Main-Node",
                "region": "de",
                "protocol": "vless",
                "server": "198.51.100.6",
                "server_port": 443,
                "alive": True,
                "ping_ms": 180.0,
                "is_active": True,
                "cb_state": "closed",
                "clean_egress": False,
                "clean_egress_reason": "gemini_google_geo=RU",
            },
        ]
        app.last_snapshot = {
            "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": ""},
            "orchestrators": {"vpn": {"best_node": "Main-Node", "ai_node": "AI-Node", "ai_mode": "auto"}},
            "vpn_nodes": nodes,
            "subscriptions_meta": [],
        }
        app.populate_vpn_table(nodes)
        ordered_names = [
            str(app.vpn_tree.item(iid, "values")[1]).lstrip("▶ ").strip()
            for iid in app.vpn_tree.get_children()
        ]
        assert ordered_names == [
            "Main-Node",
            "AI-Node",
            "Alive-Fast",
            "Alive-Slow",
            "Unchecked-Node",
            "Dead-Open",
        ]
        summary_txt = str(app._vpn_summary_lbl.cget("text"))
        assert "Живых: 4 / 6 • Gemini OK: 2" in summary_txt

        # Hide dead toggle removes Dead-Open while keeping alive/unchecked rows and totals.
        app.vpn_hide_dead_var.set(True)
        app.on_vpn_hide_dead_toggle()
        filtered_names = [
            str(app.vpn_tree.item(iid, "values")[1]).lstrip("▶ ").strip()
            for iid in app.vpn_tree.get_children()
        ]
        assert "Dead-Open" not in filtered_names
        assert filtered_names == [
            "Main-Node",
            "AI-Node",
            "Alive-Fast",
            "Alive-Slow",
            "Unchecked-Node",
        ]
        summary_after = str(app._vpn_summary_lbl.cget("text"))
        assert "Живых: 4 / 6 • Gemini OK: 2" in summary_after
    finally:
        app.on_close()


def test_open_physical_connection_resolves_hostname_before_sock_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import socket
    from netdoctor import probes as probes_mod

    connected_addrs: list[tuple[str, int]] = []
    getaddrinfo_calls: list[tuple[str, int]] = []

    class _DummyWriter:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _run() -> None:
        loop = asyncio.get_running_loop()

        async def _fake_getaddrinfo(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
            getaddrinfo_calls.append((str(host), int(port)))
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", int(port), 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.42", int(port))),
            ]

        async def _fake_sock_connect(_sock: Any, addr: tuple[str, int]) -> None:
            connected_addrs.append(addr)

        async def _fake_open_connection(**_kw: Any) -> tuple[object, _DummyWriter]:
            return object(), _DummyWriter()

        monkeypatch.setattr(probes_mod.os, "name", "nt")
        monkeypatch.setattr(probes_mod, "detect_physical_egress_iface", lambda: 7)
        monkeypatch.setattr(probes_mod, "_apply_windows_unicast_if", lambda _sock, _idx: None)
        monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)
        monkeypatch.setattr(loop, "sock_connect", _fake_sock_connect)
        monkeypatch.setattr(probes_mod.asyncio, "open_connection", _fake_open_connection)

        _reader, writer = await probes_mod._open_physical_connection("auto.claudpath.com", 8443, timeout=2.0)
        writer.close()

    asyncio.run(_run())
    assert getaddrinfo_calls == [("auto.claudpath.com", 8443)]
    assert connected_addrs == [("198.51.100.42", 8443)]

