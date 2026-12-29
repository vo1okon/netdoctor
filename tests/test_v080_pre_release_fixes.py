"""Regression tests for v0.8.0 pre-release fixes (Blocks 1-5)."""

from __future__ import annotations

import asyncio
import base64
import json
import sqlite3
import sys
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest

from netdoctor.api.routes_expert import _get_monitor_site_details
from netdoctor.api.routes_vpn import _build_vpn_overview
from netdoctor.config_gen import _collect_singbox_domain_buckets, generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.diagnostics_bundle import _extract_current_session_log, build_diagnostics_bundle
from netdoctor.models import Decision, Protocol, Strategy, VerdictClass
from netdoctor.selector import (
    DEFAULT_STRATEGIES,
    build_parallel_dpi_waves,
    evaluate_domain_parallel_waves,
)
from netdoctor.storage import Storage
from netdoctor.tray import build_native_launcher, ensure_gui_shortcuts
from netdoctor.vpn import _fetch_via_client, _pad_b64, parse_subscription_payload


# ---------------------------------------------------------------------------
# Block 1: Subscriptions (HTTP 400 fallback, formats, errors) & node checks
# ---------------------------------------------------------------------------


def test_pad_b64_handles_broken_padding_and_urlsafe() -> None:
    raw = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?type=tcp#DE-1"
    enc_broken = base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=") + "====="
    padded = _pad_b64(enc_broken)
    assert len(padded) % 4 == 0
    assert base64.b64decode(padded).decode("utf-8") == raw


def test_parse_base64_clash_yaml_and_happ_deeplink() -> None:
    clash_yaml = (
        "proxies:\n"
        "  - name: DE-Clash\n"
        "    type: vless\n"
        "    server: 198.51.100.2\n"
        "    port: 443\n"
        "    uuid: 11111111-1111-1111-1111-111111111111\n"
        "    tls: true\n"
        "    servername: example.org\n"
    )
    b64 = base64.b64encode(clash_yaml.encode("utf-8")).decode("ascii").rstrip("=")
    nodes = parse_subscription_payload(b64, subscription_id="sub_yaml")
    assert len(nodes) == 1
    assert nodes[0].server == "198.51.100.2"

    vless_uri = "vless://22222222-2222-2222-2222-222222222222@198.51.100.3:443?type=tcp#NL-1"
    wrapped = f"happ://add/{vless_uri}"
    nodes_dl = parse_subscription_payload(wrapped, subscription_id="sub_dl")
    assert len(nodes_dl) == 1
    assert nodes_dl[0].server == "198.51.100.3"


def test_fetch_subscription_retries_without_hwid_on_400_and_reports_clear_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_headers: list[dict[str, str]] = []
    valid_body = (
        "vless://33333333-3333-3333-3333-333333333333@198.51.100.10:443?type=tcp#FI-1\n"
        "vless://44444444-4444-4444-4444-444444444444@198.51.100.11:443?type=tcp#SE-1\n"
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if "x-hwid" in request.headers:
            return httpx.Response(400, text="")
        return httpx.Response(200, text=valid_body)

    orig_async_client = httpx.AsyncClient

    def _fake_client(**kw):
        kw.pop("event_hooks", None)
        return orig_async_client(transport=httpx.MockTransport(_handler), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _fake_client)
    nodes, _interval = asyncio.run(
        _fetch_via_client("https://your-durev.com/sub/test", subscription_id="s1", timeout=5.0)
    )
    assert len(nodes) == 2
    assert any("x-hwid" in h for h in seen_headers)
    assert any("x-hwid" not in h for h in seen_headers)

    def _html_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<!DOCTYPE html><html><body>Just a moment...</body></html>")

    def _fake_html_client(**kw):
        kw.pop("event_hooks", None)
        return orig_async_client(transport=httpx.MockTransport(_html_handler), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _fake_html_client)
    with pytest.raises(ValueError, match="HTML"):
        asyncio.run(_fetch_via_client("https://your-durev.com/sub/html", subscription_id="s1", timeout=5.0))

    def _timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    def _fake_timeout_client(**kw):
        kw.pop("event_hooks", None)
        return orig_async_client(transport=httpx.MockTransport(_timeout_handler), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _fake_timeout_client)
    with pytest.raises(ValueError, match="Таймаут"):
        asyncio.run(_fetch_via_client("https://your-durev.com/sub/to", subscription_id="s1", timeout=5.0))


def test_unprobed_node_is_not_marked_alive_in_vpn_overview() -> None:
    fake_engine = MagicMock()
    fake_engine.get_status_snapshot.return_value = {
        "orchestrators": {"vpn": {"best_node": "DE-Unprobed", "ai_node": "", "best_ping_ms": None}},
        "vpn_policy": {"mode": "auto", "priority_node": "", "ai_node": "", "sticky_ip": True},
        "vpn_sub_auto_update": {"enabled": True, "interval_hours": 6.0},
        "subscriptions_meta": [],
        "vpn_nodes": [
            {
                "tag": "DE-Unprobed",
                "display_name": "Germany 1",
                "protocol": "vless",
                "region": "eu",
                "cb_state": "closed",
                "consecutive_fails": 0,
                "alive": None,
                "ping_ms": None,
                "https_verified": False,
                "tunnel_verified": False,
            },
            {
                "tag": "NL-Alive",
                "display_name": "Netherlands 1",
                "protocol": "vless",
                "region": "eu",
                "cb_state": "closed",
                "consecutive_fails": 0,
                "alive": True,
                "ping_ms": 88.0,
                "https_verified": True,
                "verified_country": "NL",
            },
        ],
    }
    ov = _build_vpn_overview(fake_engine)
    by_tag = {n.tag: n for n in ov.nodes}
    assert by_tag["DE-Unprobed"].alive is False
    assert by_tag["DE-Unprobed"].status == "unknown"
    assert by_tag["NL-Alive"].alive is True
    assert by_tag["NL-Alive"].status == "alive"


# ---------------------------------------------------------------------------
# Block 2: YouTube / googlevideo.com in dpi_only
# ---------------------------------------------------------------------------


def test_dpi_waves_and_quic_reject_for_youtube_in_dpi_only() -> None:
    tls_strats = [s for s in DEFAULT_STRATEGIES if s.protocol == Protocol.TLS]
    waves = build_parallel_dpi_waves(tls_strats, domain="googlevideo.com", wave_size=8)
    assert waves
    wave1_ids = [s.id for s in waves[0]]
    assert wave1_ids[0] not in {"tls_multisplit_pos2", "tls_multisplit_sni"}
    assert wave1_ids[0] == "tls_fakedsplit_vk_kyber"
    assert any(
        sid in wave1_ids[:4]
        for sid in (
            "tls_fakedsplit_vk_kyber",
            "tls_fake_tls_auto_alt2_1103",
            "tls_alt13_1104_sochi_hostfakesplit",
            "tls_hostfakesplit_ozon",
        )
    )

    # Throughput=0 is rejected for googlevideo.com even when ok=True
    async def _zero_tp_probe(_dom, _ip, _strat, **_kw):
        return {"ok": True, "ttfb_ms": 50.0, "throughput_kbps": 0.0}

    no_win = asyncio.run(
        evaluate_domain_parallel_waves(
            "googlevideo.com",
            "142.250.1.1",
            "AS123:home:default",
            candidates=tls_strats[:4],
            probe_fn=_zero_tp_probe,
            wave_timeout=0.5,
            wave_size=4,
            max_waves=1,
        )
    )
    assert no_win is None

    buckets = _collect_singbox_domain_buckets(
        [],
        bypass_list=[],
        is_vpn_first=False,
    )
    assert "youtube.com" in buckets["quic_reject_set"]
    assert "googlevideo.com" in buckets["quic_reject_set"]


# ---------------------------------------------------------------------------
# Block 3: Sticky IP off -> vpn-auto (never direct) + 1 alive node + Monitor
# ---------------------------------------------------------------------------


def test_sticky_ip_false_uses_vpn_auto_with_one_alive_node(tmp_path: Path) -> None:
    from netdoctor.models import VpnNode

    single_node = {
        "tag": "DE-Single",
        "protocol": "vless",
        "server": "198.51.100.55",
        "server_port": 443,
        "enabled": True,
        "region": "eu",
        "raw_outbound": {
            "type": "vless",
            "tag": "DE-Single",
            "server": "198.51.100.55",
            "server_port": 443,
            "uuid": "55555555-5555-5555-5555-555555555555",
        },
    }
    cfg = generate_singbox_config(
        [],
        vpn_nodes=[VpnNode(**single_node)],
        vpn_selection_mode="auto",
        vpn_sticky_ip=False,
        write_rulesets=False,
        ruleset_dir=tmp_path / "rules",
    )
    outbounds = {o["tag"]: o for o in cfg["outbounds"] if isinstance(o, dict) and o.get("tag")}
    assert "vpn-auto" in outbounds
    assert outbounds["vpn-auto"]["outbounds"] == ["DE-Single"]
    assert outbounds["vpn-select"]["default"] == "vpn-auto"
    assert outbounds["vpn-select"]["default"] != "direct"

    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = eng._get_storage()
    st.save_subscription(sub_id="s1", url_or_uri="https://example.invalid/sub", nodes=[single_node], name="Test")
    st.set_vpn_selection_policy(mode="auto", priority_node="", sticky_ip=True)

    mock_clash = MagicMock()
    mock_clash.get_proxies_sync.return_value = {
        "vpn-select": {"now": "DE-Single", "all": ["vpn-auto", "DE-Single", "direct"]},
        "vpn-auto": {"now": "DE-Single"},
        "DE-Single": {"history": [{"delay": 50}]},
    }
    mock_clash.select_outbound_sync.return_value = True
    eng.clash_api = mock_clash
    eng._collect_processes_state = lambda: {"sing-box": {"running": True}}  # type: ignore[method-assign]
    eng.trigger_apply_configs = lambda **_kw: {"ok": True}  # type: ignore[method-assign]

    res = eng.set_vpn_sticky_ip(False)
    assert res["ok"] is True
    assert res["sticky_ip"] is False
    mock_clash.select_outbound_sync.assert_called_with("vpn-select", "vpn-auto")


def test_monitor_inspector_matches_catalog_vpn_layer(tmp_path: Path) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = eng._get_storage()
    st.save_subscription(
        sub_id="s1",
        url_or_uri="https://example.invalid/sub",
        nodes=[
            {
                "tag": "DE-1",
                "protocol": "vless",
                "server": "198.51.100.77",
                "server_port": 443,
                "enabled": True,
                "region": "eu",
                "raw_outbound": {"type": "vless", "tag": "DE-1", "server": "198.51.100.77", "server_port": 443},
            }
        ],
        name="Test",
    )
    details = _get_monitor_site_details(eng, "chatgpt.com")
    assert details.site.effective_layer == "vpn"
    assert details.rule_source == "catalog"
    assert "Каталог" in details.rule_source_label


# ---------------------------------------------------------------------------
# Block 4: Diagnostics bundle session scoping & v0.7.10 columns
# ---------------------------------------------------------------------------


def test_diagnostics_bundle_session_only_and_v0710_health_columns(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_text = (
        "2026-12-26 10:00:00 INFO [netdoctor] Tako logging initialized (logs_dir=x)\n"
        "2026-12-26 10:05:00 ERROR [netdoctor] YESTERDAY_OLD_ERROR\n"
        "2026-12-27 12:00:00 INFO [netdoctor] Tako logging initialized (logs_dir=x)\n"
        "2026-12-27 12:01:00 WARNING [netdoctor] TODAY_SESSION_WARNING\n"
    )
    (logs_dir / "netdoctor.log").write_text(log_text, encoding="utf-8")
    sliced = _extract_current_session_log(log_text)
    assert "YESTERDAY_OLD_ERROR" not in sliced
    assert "TODAY_SESSION_WARNING" in sliced

    db_path = tmp_path / "netdoctor.db"
    st = Storage(db_path)
    st.close()
    conn = sqlite3.connect(db_path)
    existing = {c[1] for c in conn.execute("PRAGMA table_info(vpn_node_health)").fetchall()}
    for col, col_type in (
        ("https_verified", "INTEGER DEFAULT 0"),
        ("verified_country", "TEXT DEFAULT ''"),
        ("http_ttfb_ms", "INTEGER"),
        ("ru_egress", "INTEGER DEFAULT 0"),
    ):
        if col not in existing:
            conn.execute(f"ALTER TABLE vpn_node_health ADD COLUMN {col} {col_type}")
    conn.execute(
        "INSERT OR REPLACE INTO vpn_node_health "
        "(node_tag, cb_state, consecutive_fails, https_verified, verified_country, http_ttfb_ms, ru_egress) "
        "VALUES (?, 'closed', 0, 1, 'NL', 142, 0)",
        ("NL-1",),
    )
    conn.commit()
    conn.close()

    zip_path = build_diagnostics_bundle(
        tmp_path,
        user_comment="test",
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        logs_dir=logs_dir,
        reports_dir=tmp_path / "reports",
    )
    with zipfile.ZipFile(zip_path, "r") as zf:
        summary = zf.read("SUMMARY.md").decode("utf-8")
        assert "YESTERDAY_OLD_ERROR" not in summary
        assert "TODAY_SESSION_WARNING" in summary
        snap = json.loads(zf.read("db_snapshot.json").decode("utf-8"))
        rows = snap["vpn_node_health"]
        assert len(rows) == 1
        assert rows[0]["https_verified"] == 1
        assert rows[0]["verified_country"] == "NL"
        assert rows[0]["http_ttfb_ms"] == 142
        assert rows[0]["ru_egress"] == 0


# ---------------------------------------------------------------------------
# Block 5: Native Tako.exe launcher & Tako.lnk target
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only native launcher compilation")
def test_build_native_launcher_and_shortcut(tmp_path: Path) -> None:
    exe = build_native_launcher(tmp_path)
    assert exe is not None
    assert exe.is_file()
    assert exe.name == "Tako.exe"
    assert exe.stat().st_size > 10_000

    res = ensure_gui_shortcuts(tmp_path, include_desktop=False)
    assert len(res) == 1
    assert res[0]["ok"] is True
    assert Path(res[0]["target"]).resolve() == exe.resolve()
    assert res[0]["run_as_admin"] is True


# ---------------------------------------------------------------------------
# Block 6: dpi_only YouTube <64KB/read_cap, full-pool waves, Discord probe
# ---------------------------------------------------------------------------


def test_youtube_page_under_64kb_not_rejected_and_probe_stall_read_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netdoctor import probes as probes_mod

    tls_strats = [s for s in DEFAULT_STRATEGIES if s.protocol == Protocol.TLS]

    async def _short_page_probe(_dom, _ip, _strat, **_kw):
        return {"ok": True, "ttfb_ms": 80.0, "throughput_kbps": 0.0}

    yt_win = asyncio.run(
        evaluate_domain_parallel_waves(
            "www.youtube.com",
            "142.250.1.1",
            "AS42610:home:default",
            candidates=tls_strats[:4],
            probe_fn=_short_page_probe,
            wave_timeout=0.5,
            wave_size=4,
            max_waves=1,
        )
    )
    assert yt_win is not None
    assert yt_win.layer == "dpi"

    # probe_stall must read beyond the old 32768 cap when expected_min_bytes=65536
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n" + (b"x" * 70000)

    class _FakeWriter:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_open(*_a, **_kw):
        reader = asyncio.StreamReader()
        reader.feed_data(payload)
        reader.feed_eof()
        return reader, _FakeWriter()

    monkeypatch.setattr(probes_mod, "_open_physical_connection", _fake_open)
    sres = asyncio.run(
        probes_mod.probe_stall(
            "142.250.1.1",
            "rr1---sn-test.googlevideo.com",
            expected_min_bytes=65536,
            timeout=2.0,
        )
    )
    assert sres.result == "ok"
    assert sres.bytes_read >= 65536


def test_deep_search_continues_beyond_two_waves() -> None:
    tls_strats = [s for s in DEFAULT_STRATEGIES if s.protocol == Protocol.TLS]
    assert len(tls_strats) >= 10

    waves = build_parallel_dpi_waves(
        tls_strats,
        domain="www.youtube.com",
        wave_size=4,
        max_waves=2,
        deep_search=True,
    )
    assert len(waves) > 2
    flat_ids = [s.id for w in waves for s in w]
    assert len(flat_ids) == len(tls_strats)

    # First 8 strategies fail; 10th strategy (wave 3) succeeds.
    winning_id = flat_ids[9]
    tried_ids: list[str] = []

    async def _late_winner_probe(_dom, _ip, strat, **_kw):
        tried_ids.append(strat.id)
        if strat.id == winning_id:
            return {"ok": True, "ttfb_ms": 95.0, "throughput_kbps": 1500.0}
        return {"ok": False, "ttfb_ms": 0.0, "throughput_kbps": 0.0}

    dec = asyncio.run(
        evaluate_domain_parallel_waves(
            "www.youtube.com",
            "142.250.1.1",
            "AS42610:home:default",
            candidates=tls_strats,
            probe_fn=_late_winner_probe,
            wave_timeout=0.5,
            wave_size=4,
            max_waves=2,
            deep_search=True,
        )
    )
    assert dec is not None
    assert dec.layer == "dpi"
    assert dec.strategy_id == winning_id
    assert len(tried_ids) > 8


def test_discord_health_check_uses_lightweight_endpoint_and_no_em_dash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import contextmanager
    from netdoctor.core.engine import DPI_ONLY_NEEDS_VPN_REASON

    assert "—" not in DPI_ONLY_NEEDS_VPN_REASON

    seen: list[tuple[str, str]] = []

    class _FakeResp:
        def __init__(self, code: int) -> None:
            self.status_code = code

    class _FakeClient:
        def __init__(self, **_kw) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_exc) -> None:
            pass

        @contextmanager
        def stream(self, method: str, url: str, **_kw):
            seen.append((method, url))
            if method == "HEAD" and url == "https://discord.com/robots.txt" and len(seen) == 1:
                yield _FakeResp(405)
                return
            yield _FakeResp(204 if "generate_204" in url else 200)

    monkeypatch.setattr(httpx, "Client", _FakeClient)

    eng = NetdoctorEngine(
        db_path=tmp_path / "netdoctor.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    res = eng.run_dpi_health_check(timeout_sec=2.0)
    assert res["youtube"]["status"] == "ok"
    assert res["discord"]["status"] == "ok"
    assert any(u == "https://discord.com/robots.txt" and m == "HEAD" for m, u in seen)
    assert not any("api/v10/gateway" in u for _m, u in seen)
    assert any(u == "https://www.youtube.com/generate_204" and m == "GET" for m, u in seen)
    # 405 on HEAD triggers GET fallback
    if ("HEAD", "https://discord.com/robots.txt") in seen and seen[0][1] == "https://discord.com/robots.txt":
        assert ("GET", "https://discord.com/robots.txt") in seen
