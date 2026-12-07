from __future__ import annotations

import asyncio
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from typing import Any

import pytest

import netdoctor.core.engine as engine_mod
import netdoctor.gui as gui_mod
import netdoctor.selector as sel_mod
from netdoctor.classifier import classify_probes
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.gui_backend import GuiBackend, merge_domain_and_live_rows
from netdoctor.models import (
    Decision,
    DiagnosticReport,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    TcpProbeResult,
    VerdictClass,
)
from netdoctor.selector import (
    BUDGET_PROFILES,
    DEFAULT_STRATEGIES,
    evaluate_domains_live_batch,
    get_budget_profile,
    run_strategy_pipeline,
    select_best_strategy,
)
from netdoctor.storage import Storage


def _seed_c_db(db_path: Path) -> str:
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
        st.save_decision(
            Decision(network_key=nk, domain="github.com", protocol=Protocol.TLS, layer="direct", strategy_id=None, status="active")
        )
        st.save_decision(
            Decision(network_key=nk, domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:comss_dns", status="active")
        )
        st.save_decision(
            Decision(network_key=nk, domain="discord.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_multisplit_pos2", status="active")
        )
        st.save_decision(
            Decision(network_key=nk, domain="blocked-ip.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", status="active")
        )
        return nk
    finally:
        st.close()


def test_c1_budget_profiles_and_unified_pipeline_ladder(tmp_path: Path) -> None:
    assert set(BUDGET_PROFILES.keys()) == {"calibration", "interactive", "background"}
    assert get_budget_profile("calibration")["max_waves"] == 1
    assert get_budget_profile("calibration")["hot_reload_dpi"] is False
    assert get_budget_profile("interactive")["allow_app_vpn_escalation"] is True
    assert get_budget_profile("background")["allow_app_vpn_escalation"] is False
    assert get_budget_profile("unknown_budget") == BUDGET_PROFILES["interactive"]

    db_path = tmp_path / "c1_pipe.db"
    nk = _seed_c_db(db_path)
    st = Storage(db_path)
    try:
        pinned_dec = Decision(
            network_key=nk,
            domain="pinned.example",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_multisplit_pos2",
            pinned=True,
        )
        res_bg = asyncio.run(
            run_strategy_pipeline(
                network_key=nk,
                domain="pinned.example",
                budget="background",
                existing_decision=pinned_dec,
            )
        )
        assert res_bg["skipped"] == "pinned"
        assert res_bg["decision"] == pinned_dec

        # Global SmartDNS disabled -> GEO_BLOCK on AI domain escalates cleanly to unified vpn-select
        st.set_setting("smartdns_enabled", "0")
        res_geo = asyncio.run(
            run_strategy_pipeline(
                network_key=nk,
                domain="chatgpt.com",
                verdicts=[VerdictClass.GEO_BLOCK],
                budget="interactive",
                storage=st,
                vpn_available=True,
            )
        )
        assert res_geo["decision"] is not None
        assert res_geo["decision"].layer == "vpn"
        assert res_geo["decision"].strategy_id == "vpn-select"

        # QUIC protocol preserves quic_fallback_tcp contract
        res_quic = asyncio.run(
            run_strategy_pipeline(
                network_key=nk,
                domain="discord.com",
                verdicts=[VerdictClass.QUIC_BLOCK],
                protocol=Protocol.QUIC,
                budget="interactive",
            )
        )
        assert res_quic["decision"] is not None
        assert res_quic["decision"].strategy_id == "quic_fallback_tcp"

        # select_best_strategy & evaluate_domains_live_batch delegate cleanly with budget
        dec_sel = asyncio.run(
            select_best_strategy(
                nk,
                "blocked-ip.example",
                "198.51.100.10",
                [VerdictClass.IP_BLOCK],
                vpn_available=True,
                budget="calibration",
            )
        )
        assert dec_sel.layer == "vpn"
        assert dec_sel.strategy_id == "vpn-select"

        batch = asyncio.run(
            evaluate_domains_live_batch(
                [("github.com", "1.1.1.1", [VerdictClass.OK]), ("blocked-ip.example", "198.51.100.10", [VerdictClass.IP_BLOCK])],
                nk,
                use_live_eval=False,
                vpn_available=True,
                budget="calibration",
            )
        )
        assert batch["github.com"].layer == "direct"
        assert batch["blocked-ip.example"].layer == "vpn"
    finally:
        st.close()


def test_c1_find_best_bypass_domain_app_bundle_and_background_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "c1_engine.db"
    nk = _seed_c_db(db_path)
    st = Storage(db_path)
    try:
        exe_path = r"C:\Games\TestGame\game.exe"
        st.upsert_app(exe_path, install_root=r"C:\Games\TestGame", route_mode="auto")
        st.upsert_app_domain(exe_path, "auth.game.example")
        st.save_subscription(
            "sub1",
            "https://example.invalid/sub",
            [
                {
                    "tag": "EU-1",
                    "display_name": "EU-1",
                    "subscription_id": "sub1",
                    "protocol": "vless",
                    "server": "198.51.100.20",
                    "server_port": 443,
                    "region": "eu",
                    "enabled": True,
                    "raw_outbound": {"type": "vless", "tag": "EU-1", "server": "198.51.100.20", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
                }
            ],
        )
    finally:
        st.close()

    eng = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "_reload_running_services", lambda *a, **kw: {"ok": True})

    # Domain bypass via unified pipeline (interactive) -> smartdns:<id>
    res_dom = eng.find_best_bypass_for_domain(
        "claude.ai",
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": bool(proxy_url), "latency_ms": 22.0, "stage": "geo_block" if not proxy_url else "ok"},
        dns_roll_fn=lambda dom, nkey: Decision(network_key=nkey, domain=dom, protocol=Protocol.TLS, layer="dns", strategy_id="smartdns:comss_dns", ttfb_ms=22.0),
        budget="interactive",
    )
    assert res_dom["ok"] is True
    assert res_dom["budget"] == "interactive"
    assert res_dom["winner"]["layer"] == "dns"
    assert res_dom["winner"]["strategy_id"] == "smartdns:comss_dns"

    # Background budget MUST forbid app route_mode escalation to vpn
    res_app_bg = eng.find_best_bypass_for_app(
        r"C:\Games\TestGame\game.exe",
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": bool(proxy_url), "ip_block": not proxy_url},
        udp_check_fn=lambda: {"ok": True},
        budget="background",
    )
    assert res_app_bg["ok"] is False
    assert res_app_bg["route_mode"] == "auto"

    # Interactive budget DOES escalate app route_mode to vpn
    res_app_int = eng.find_best_bypass_for_app(
        r"C:\Games\TestGame\game.exe",
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": bool(proxy_url), "ip_block": not proxy_url},
        udp_check_fn=lambda: {"ok": True},
        budget="interactive",
    )
    assert res_app_int["ok"] is True
    assert res_app_int["route_mode"] == "vpn"

    # Bundle wrapper forwards budget cleanly
    res_bundle_bg = eng.find_best_bypass_for_bundle(
        "custom_bg.exe",
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": False},
        udp_check_fn=lambda: {"ok": True},
        budget="background",
    )
    assert res_bundle_bg["mode"] == "direct_clean"


def test_c2_unified_connections_snapshot_preserves_all_layers_and_merges_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "c2_conns.db"
    nk = _seed_c_db(db_path)
    eng = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )

    live_rows = [
        {
            "process": "Discord.exe",
            "pid": 101,
            "remote_ip": "162.159.135.232",
            "remote_port": 443,
            "remote": "162.159.135.232:443",
            "protocol": "tls",
            "socket_status": "ESTABLISHED",
            "domain": "cdn.discord.com",
            "matched_domain": "discord.com",
            "layer": "dpi",
            "strategy_id": "tls_multisplit_pos2",
            "health": "protected",
            "active_healthy": True,
            "has_decision": True,
            "decision_status": "active",
        },
        {
            "process": "chrome.exe",
            "pid": 102,
            "remote_ip": "104.18.0.10",
            "remote_port": 443,
            "remote": "104.18.0.10:443",
            "protocol": "tls",
            "socket_status": "ESTABLISHED",
            "domain": "claude.ai",
            "matched_domain": "claude.ai",
            "layer": "dns",
            "strategy_id": "smartdns:comss_dns",
            "health": "protected",
            "active_healthy": True,
            "has_decision": True,
            "decision_status": "active",
        },
        {
            "process": "chrome.exe",
            "pid": 102,
            "remote_ip": "203.0.113.55",
            "remote_port": 443,
            "remote": "203.0.113.55:443",
            "protocol": "tls",
            "socket_status": "16KB_STALL",
            "domain": "live-only.example",
            "matched_domain": "",
            "layer": "direct",
            "strategy_id": None,
            "health": "needs_fix",
            "active_healthy": False,
            "has_decision": False,
            "decision_status": "active",
        },
    ]
    monkeypatch.setattr(eng.orchestrator.monitor, "scan_active_connections", lambda *a, **kw: list(live_rows))

    snap = eng.get_connections_snapshot(net_key=nk, include_live=True)
    assert snap["network_key"] == nk
    assert len(snap["active_connections"]) == 3

    by_dom = {(r["domain"], r["protocol"]): r for r in snap["all_connections"]}
    # All 4 decision layers preserved + live-only merged without duplicates
    assert ("github.com", "tls") in by_dom and by_dom[("github.com", "tls")]["layer"] == "direct"
    assert ("claude.ai", "tls") in by_dom and by_dom[("claude.ai", "tls")]["strategy_id"] == "smartdns:comss_dns"
    assert "SmartDNS" in by_dom[("claude.ai", "tls")]["strategy_description"]
    assert by_dom[("claude.ai", "tls")]["active_sockets"] == 1
    assert ("discord.com", "tls") in by_dom and by_dom[("discord.com", "tls")]["active_sockets"] == 1
    assert ("blocked-ip.example", "tls") in by_dom and by_dom[("blocked-ip.example", "tls")]["layer"] == "vpn"
    assert ("live-only.example", "tls") in by_dom
    assert by_dom[("live-only.example", "tls")]["source"] == "live"
    assert by_dom[("live-only.example", "tls")]["status"] == "degraded"

    scan = eng.scan_live_connections()
    assert scan["connections"] == snap["active_connections"]
    assert len(scan["all_connections"]) == len(snap["all_connections"])


def test_c2_and_c3_headless_gui_buttons_unified_pipeline_errors_and_github(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "c2_gui.db"
    _seed_c_db(db_path)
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
        snap = backend.get_status_snapshot()
        app.apply_snapshot(snap)

        # C3: GitHub button visible in Basic and Expert modes & calls webbrowser.open
        opened_urls: list[str] = []
        monkeypatch.setattr(webbrowser, "open", lambda url, **_kw: opened_urls.append(str(url)) or True)
        app.set_expert_mode(False, persist=False)
        assert hasattr(app, "github_btn")
        assert app.github_btn.cget("text") == "GitHub"
        assert bool(app.github_btn.winfo_manager())
        app.set_expert_mode(True, persist=False)
        assert bool(app.github_btn.winfo_manager())
        app.github_btn.invoke()
        assert opened_urls == ["https://github.com/vo1okon/netdoctor"]

        # C2: Verify run_bg surfaces worker exceptions to status & console
        def _boom() -> None:
            raise RuntimeError("boom_test_err")

        app.run_bg("Тест ошибки", _boom)
        deadline = time.monotonic() + 2.0
        while "Тест ошибки" in app._active_bg_labels and time.monotonic() < deadline:
            app._drain_post_queue()
            app.update()
            time.sleep(0.02)
        app._drain_post_queue()
        assert "boom_test_err" in str(app.status_var.get())
        assert "[ERROR] Тест ошибки: boom_test_err" in app.console.get("1.0", "end-1c")

        # C2: Verify all interactive buttons invoke unified pipeline with budget="interactive"
        calls: list[tuple[str, dict[str, Any]]] = []

        def _fake_find_dom(domain: str, **kw: Any) -> dict[str, Any]:
            calls.append(("domain", {"domain": domain, **kw}))
            return {
                "ok": True,
                "domain": domain,
                "winner": {"layer": "dns", "strategy_id": "smartdns:comss_dns", "latency_ms": 15.0},
                "tried": [{"layer": "dns", "strategy_id": "smartdns:comss_dns", "ok": True}],
                "hot_reloaded": False,
                "requires_admin": False,
                "rows": backend.get_domain_rows(),
            }

        def _fake_find_app(exe_path: str, **kw: Any) -> dict[str, Any]:
            calls.append(("app", {"exe_path": exe_path, **kw}))
            return {"ok": True, "exe_path": exe_path, "mode": "vpn", "winner": {"layer": "vpn", "mode": "vpn"}}

        def _fake_diag(domains: Any = None, **kw: Any) -> list[dict[str, Any]]:
            calls.append(("diag", {"domains": domains, **kw}))
            return backend.get_domain_rows()

        def _fake_auto_tune(**kw: Any) -> dict[str, Any]:
            calls.append(("auto_tune", kw))
            return {"ok": True, "reset": {}, "base_dns": None, "vpn_alive": 0, "diagnosed_count": 0}

        monkeypatch.setattr(backend, "find_best_bypass_for_domain", _fake_find_dom)
        monkeypatch.setattr(backend, "find_best_bypass_for_app", _fake_find_app)
        monkeypatch.setattr(backend, "run_diag_sync", _fake_diag)
        monkeypatch.setattr(backend, "auto_tune_all_sync", _fake_auto_tune)
        monkeypatch.setattr(app, "run_bg", lambda label, work, on_ok=None, on_err=None: (res := work(), on_ok(res) if on_ok else None))

        app.new_domain_var.set("chatgpt.com")
        app.on_check_new_domain()

        app.domain_tree.selection_set("discord.com|tls")
        app.on_domain_select()
        app.on_recheck_selected()
        app.on_find_best_bypass_selected()

        app.on_diag_all()
        app.on_auto_tune_all()

        app.set_home_fix_kind("domain")
        app.home_fix_domain_var.set("youtube.com")
        app.on_home_fix_target()

        # Monitor Active Connections: domain conn + raw-IP non-bundle app conn + _open_selected_conn_domain
        live_conns = [
            {
                "process": "chrome.exe",
                "pid": 300,
                "remote_ip": "203.0.113.88",
                "remote_port": 443,
                "remote": "203.0.113.88:443",
                "protocol": "tls",
                "socket_status": "SYN_SENT",
                "domain": "live-only.example",
                "matched_domain": "",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            },
            {
                "process": "custom_raw.exe",
                "pid": 301,
                "remote_ip": "203.0.113.99",
                "remote_port": 7777,
                "remote": "203.0.113.99:7777",
                "protocol": "udp",
                "socket_status": "NONE",
                "domain": "—",
                "matched_domain": "",
                "layer": "direct",
                "strategy_id": None,
                "health": "needs_fix",
            },
        ]
        app.populate_connections_table(live_conns, events=[])
        app.populate_domain_table(merge_domain_and_live_rows(app._db_domain_rows, live_conns))

        # Verify all 4 decision layers + live-only appear in domain_tree without drops
        iids = set(app.domain_tree.get_children())
        assert {"github.com|tls", "claude.ai|tls", "discord.com|tls", "blocked-ip.example|tls", "live-only.example|tls"} <= iids

        # Show live-only connection in Sites table
        app.selected_conn = live_conns[0]
        app._open_selected_conn_domain()
        assert app.selected_row is not None
        assert app.selected_row["domain"] == "live-only.example"

        # Heal domain connection & raw-IP app connection
        app.selected_conn = live_conns[0]
        app.on_heal_selected_connection()
        app.selected_conn = live_conns[1]
        app.on_heal_selected_connection()

        dom_calls = [c for kind, c in calls if kind == "domain"]
        app_calls = [c for kind, c in calls if kind == "app"]
        diag_calls = [c for kind, c in calls if kind == "diag"]
        assert len(dom_calls) == 5
        assert all(c.get("budget") == "interactive" for c in dom_calls)
        assert any(c["domain"] == "discord.com" and c.get("layers") == ("dpi",) for c in dom_calls)
        assert len(app_calls) == 1 and app_calls[0]["exe_path"] == "custom_raw.exe" and app_calls[0].get("budget") == "interactive"
        assert len(diag_calls) == 1 and diag_calls[0].get("budget") == "interactive"
        assert any(kind == "auto_tune" for kind, _ in calls)
    finally:
        app.destroy()


def test_c1_diagnostic_report_ip_block_no_summary_attr_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ip_block_probes = ProbesSummary(
        dns=DnsProbeResult(
            system="ok",
            doh="ok",
            system_ips=["149.154.167.220"],
            doh_ips=["149.154.167.220"],
        ),
        tcp=TcpProbeResult(result="timeout", target_ip="149.154.167.220"),
    )
    real_rep = classify_probes(domain="api.telegram.org", probes=ip_block_probes, bypass_active=False)
    assert isinstance(real_rep, DiagnosticReport)
    assert real_rep.verdicts == [VerdictClass.IP_BLOCK]
    assert not hasattr(real_rep, "summary")

    db_path = tmp_path / "c1_diag_rep.db"
    nk = _seed_c_db(db_path)
    st = Storage(db_path)
    try:
        exe_path = r"C:\Apps\Telegram\Telegram.exe"
        st.upsert_app(exe_path, install_root=r"C:\Apps\Telegram", route_mode="auto")
        st.upsert_app_domain(exe_path, "api.telegram.org")
        st.save_subscription(
            "sub1",
            "https://example.invalid/sub",
            [
                {
                    "tag": "EU-1",
                    "display_name": "EU-1",
                    "subscription_id": "sub1",
                    "protocol": "vless",
                    "server": "198.51.100.20",
                    "server_port": 443,
                    "region": "eu",
                    "enabled": True,
                    "raw_outbound": {
                        "type": "vless",
                        "tag": "EU-1",
                        "server": "198.51.100.20",
                        "server_port": 443,
                        "uuid": "11111111-1111-1111-1111-111111111111",
                    },
                }
            ],
        )
    finally:
        st.close()

    eng = GuiBackend(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "_reload_running_services", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr(eng, "reload_singbox", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(engine_mod, "_is_tcp_port_open", lambda _port: True)

    async def _fake_fast_triage(*_a: Any, **_kw: Any) -> ProbesSummary:
        return ip_block_probes

    async def _fake_probe_conn(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {"ok": True, "latency_ms": 35.0, "stage": "ok"}

    monkeypatch.setattr(sel_mod, "run_fast_triage_probes", _fake_fast_triage)
    monkeypatch.setattr(engine_mod, "run_fast_triage_probes", _fake_fast_triage)
    monkeypatch.setattr(engine_mod, "probe_domain_connectivity", _fake_probe_conn)

    # 1. selector.py:787
    res_pipe = asyncio.run(
        run_strategy_pipeline(
            network_key=nk,
            domain="api.telegram.org",
            budget="interactive",
            vpn_available=True,
            can_dns=False,
        )
    )
    assert res_pipe["decision"] is not None
    assert res_pipe["decision"].layer == "vpn"
    assert res_pipe["decision"].strategy_id == "vpn-select"
    assert res_pipe["tried"][0]["error"] == "ip_block"

    # 2. engine.py:3950
    res_dom = eng.find_best_bypass_for_domain(
        "api.telegram.org",
        dns_roll_fn=lambda dom, nkey: None,
        budget="interactive",
    )
    assert res_dom["ok"] is True
    assert res_dom["winner"]["layer"] == "vpn"
    assert res_dom["winner"]["strategy_id"] == "vpn-select"
    assert res_dom["tried"][0]["error"] == "ip_block"

    # 3. engine.py:4419
    res_app = eng.find_best_bypass_for_app(
        r"C:\Apps\Telegram\Telegram.exe",
        udp_check_fn=lambda: {"ok": True},
        budget="interactive",
    )
    assert res_app["ok"] is True
    assert res_app["route_mode"] == "vpn"
