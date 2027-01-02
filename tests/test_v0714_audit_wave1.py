"""v0.7.14 audit wave 1 regressions: watchdog, path traversal, Fail-Closed, ruleset drift, probes, scrubber."""

from __future__ import annotations

import asyncio
import json
import re
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from netdoctor import config_gen
from netdoctor.api.server import create_app
from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    write_singbox_rulesets_atomic,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.policy_engine import PolicyEngine
from netdoctor.diagnostics_bundle import scrub_secrets
from netdoctor.models import Decision, Protocol, VpnNode


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    dirs = {n: tmp_path / n for n in ("configs", "lists", "logs", "bin")}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return NetdoctorEngine(
        db_path=tmp_path / "test.db",
        configs_dir=dirs["configs"],
        lists_dir=dirs["lists"],
        logs_dir=dirs["logs"],
        bin_dir=dirs["bin"],
    )


def _ss_node(region: str) -> VpnNode:
    return VpnNode(
        tag=f"{region}-node",
        protocol="ss",
        server="198.51.100.5",
        server_port=8388,
        region=region,
        raw_outbound={
            "type": "shadowsocks",
            "tag": f"{region}-node",
            "server": "198.51.100.5",
            "server_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "dGVzdHBhc3N3b3JkMTIzNA==",
        },
    )


# 1. Path traversal -----------------------------------------------------------


def test_smartdns_ruleset_writer_rejects_path_traversal(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    evil = "rs-smartdns-..\\..\\evil"
    _, hashes, _ = write_singbox_rulesets_atomic(rules, {evil: [{"domain_suffix": ["x.com"]}], "rs-ai": []})
    assert evil not in hashes
    assert "rs-ai" in hashes
    assert not (tmp_path / "evil.json").exists()
    assert all(p.resolve().is_relative_to(rules.resolve()) for p in rules.glob("*.json"))


def test_safe_child_path_rejects_udp_hostlist_traversal(tmp_path: Path) -> None:
    lists = tmp_path / "lists"
    lists.mkdir()
    assert config_gen._safe_child_path(lists, "../../pwn_udp.txt", "../../pwn") is None
    assert config_gen._safe_child_path(lists, "a/b_udp.txt", "a/b") is None
    ok = config_gen._safe_child_path(lists, "tls_udp-1_udp.txt", "tls_udp-1")
    assert ok is not None and ok.parent == lists


# 2. stack/start without NameError ---------------------------------------------


def test_stack_start_failure_does_not_raise_nameerror(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html></html>", encoding="utf-8")
    eng = _make_engine(tmp_path)
    client = TestClient(create_app(eng, api_token="tok-123456", dist_dir=dist))
    with patch.object(eng, "start_autopilot", return_value={"ok": False, "error": "boom"}):
        resp = client.post("/api/v1/stack/start", headers={"X-Netdoctor-Token": "tok-123456"})
    assert resp.status_code == 200
    assert resp.json()["ok"] is False
    assert "boom" in resp.json()["message"]


# 3. Fail-Closed ------------------------------------------------------------------


def test_fail_closed_with_only_ru_nodes_rejects_rs_ai_above_apps_direct(tmp_path: Path) -> None:
    cfg_path = tmp_path / "sing-box.json"
    generate_singbox_config(
        decisions=[],
        vpn_nodes=[_ss_node("ru")],
        output_path=cfg_path,
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        stack_mode="hybrid",
        country_cc="ru",
        write_rulesets=True,
        enable_tun=False,
    )
    rules = json.loads(cfg_path.read_text(encoding="utf-8"))["route"]["rules"]
    idx_reject = next(
        i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-ai"] and r.get("action") == "reject"
    )
    idx_apps = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    assert idx_reject < idx_apps


# 4. sync_rulesets_live keeps settings; rs-ai has no bare microsoft.com ------------


def test_sync_rulesets_live_preserves_routing_settings(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = eng._get_storage()
    st.set_setting("routing_offload_enabled", "0")
    st.set_setting("routing_cdn_games_direct", "0")
    st.set_setting("routing_geo_services_mode", "always_vpn")
    st.set_setting("routing_telegram_route", "vpn")
    st.set_setting("routing_quic_policy", "allow")
    captured: dict = {}

    def _fake(_decisions, **kwargs):
        captured.update(kwargs)
        return {}

    with patch("netdoctor.core.engine.build_singbox_rulesets_payload", side_effect=_fake):
        eng.sync_rulesets_live()
    assert captured["offload_enabled"] is False
    assert captured["cdn_games_direct"] is False
    assert captured["geo_services_mode"] == "always_vpn"
    assert captured["telegram_route"] == "vpn"
    assert captured["quic_policy"] == "allow"


def test_rs_ai_has_no_bare_microsoft_com() -> None:
    payload = build_singbox_rulesets_payload(
        [], routing_mode="vpn_first", has_usable_vpn=True, has_clean_ai_vpn=True, country_cc="ru"
    )
    doms = {d for r in payload["rs-ai"] for d in r.get("domain_suffix", [])}
    assert "microsoft.com" not in doms


# 5. probe_stall truncated body / PolicyEngine dns --------------------------------


def test_probe_stall_truncated_body_is_not_ok() -> None:
    from netdoctor import probes

    head = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nContent-Type: text/plain\r\n\r\n"

    class _Writer:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open(*_a, **_k):
        reader = asyncio.StreamReader()
        reader.feed_data(head + b"x" * 100)
        reader.feed_eof()  # clean FIN long before Content-Length
        return reader, _Writer()

    async def _run():
        with patch.object(probes, "_open_physical_connection", _fake_open):
            return await probes.probe_stall("127.0.0.1", "example.com", timeout=3.0)

    res = asyncio.run(_run())
    assert res.result != "ok"

def test_policy_engine_accepts_dns_action(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    with patch("netdoctor.core.policy_engine.flush_windows_dns_cache"):
        pol = PolicyEngine(eng._get_storage()).upsert_policy("domain", "example.com", "dns")
    assert pol.action == "dns"


# 6. Scrubber -----------------------------------------------------------------------


def test_scrubber_covers_escaped_username_schemes_headers_and_clash_secret() -> None:
    name = "John Doe"
    text = "\n".join(
        [
            json.dumps({"process_path_regex": "C:\\\\Users\\\\" + re.escape(name) + "\\\\app.exe"}),
            "ssr://c2VjcmV0aG9zdDo4MDgwOm9yaWdpbg==",
            "socks4a://user:pw@10.0.0.1:1080",
            "naive+quic://user:pw@example.com",
            "X-Api-Key: abcd1234efgh",
            "clash at 127.0.0.1 using s3cr3t-clash-value",
        ]
    )
    out = scrub_secrets(text, extra_usernames=[name], extra_literals=["s3cr3t-clash-value"])
    assert "John" not in out and "Doe" not in out
    for leak in ("ssr://", "socks4a://", "naive+quic://", "abcd1234efgh", "s3cr3t-clash-value"):
        assert leak not in out
    assert "<USER>" in out


def test_bundle_reads_clash_api_secret_from_supervisor_state(tmp_path: Path) -> None:
    import zipfile

    from netdoctor import diagnostics_bundle as db

    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "supervisor_state.json").write_text(
        json.dumps({"meta": {"clash_api_secret": "supersecretclash99"}}), encoding="utf-8"
    )
    (logs / "netdoctor.log").write_text("GET /proxies using supersecretclash99\n", encoding="utf-8")
    zip_path = db.build_diagnostics_bundle(
        tmp_path,
        logs_dir=logs,
        configs_dir=tmp_path / "configs",
        db_path=tmp_path / "missing.db",
        reports_dir=tmp_path / "reports",
    )
    with zipfile.ZipFile(zip_path) as zf:
        blob = "".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist())
    assert "supersecretclash99" not in blob

# 7. Watchdog thread -------------------------------------------------------------------


def test_health_watchdog_starts_once_and_stops(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    eng._health_watchdog_interval_sec = 0.05
    eng._desired_running = True
    eng._stopping = False
    eng._shutting_down = False
    ticks = threading.Event()

    with patch.object(eng, "ensure_services_healthy", side_effect=lambda: ticks.set()):
        eng._start_health_watchdog_loop()
        first = eng._health_watchdog_thread
        eng._start_health_watchdog_loop()
        assert eng._health_watchdog_thread is first  # no duplicates
        assert first is not None and first.daemon
        assert ticks.wait(2.0)
        eng._stop_health_watchdog_loop()
        first.join(timeout=2.0)
        assert not first.is_alive()


def test_health_watchdog_survives_tick_errors(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    eng._health_watchdog_interval_sec = 0.02
    eng._desired_running = True
    eng._stopping = False
    eng._shutting_down = False
    calls: list[int] = []

    def _boom() -> None:
        calls.append(1)
        raise RuntimeError("tick failure")

    with patch.object(eng, "ensure_services_healthy", side_effect=_boom):
        eng._start_health_watchdog_loop()
        thread = eng._health_watchdog_thread
        deadline = threading.Event()
        for _ in range(100):
            if len(calls) >= 2:
                break
            deadline.wait(0.05)
        assert len(calls) >= 2
        assert thread is not None and thread.is_alive()
        eng._stop_health_watchdog_loop()
        thread.join(timeout=2.0)


def test_start_services_wires_watchdog(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    src = Path(config_gen.__file__).parent / "core" / "engine.py"
    text = src.read_text(encoding="utf-8")
    start = text.index("def start_services(")
    end = text.index("\n    def ", start + 10)
    assert "_start_health_watchdog_loop()" in text[start:end]
    stop = text.index("def stop_services(")
    assert "_stop_health_watchdog_loop()" in text[stop : text.index("\n    def ", stop + 10)]
    del eng
