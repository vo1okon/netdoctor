"""Unit regressions for UnansweredWatch, certificate_check/dns_stub, ranker filters, and block_picture."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from netdoctor.api.routes_expert import _classify_site_diagnosis_with_picture, build_block_picture
from netdoctor.core.strategy_ranker import StrategyRanker, is_non_dpi_failure
from netdoctor.models import Decision, DnsProbeResult, NetworkFingerprint, NetworkKind, Protocol
from netdoctor.orchestrators import RealtimeConnectionMonitor, UnansweredWatch
from netdoctor.probes import _analyze_peer_certificate, check_tls_certificate_and_dns_stub
from netdoctor.storage import Storage


def _make_sock(ip: str, port: int = 443, status: str = "SYN_SENT", lport: int = 54321) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        raddr=SimpleNamespace(ip=ip, port=port),
        laddr=SimpleNamespace(ip="192.168.1.10", port=lport),
    )


def _make_clash_conn(
    ip: str,
    host: str,
    *,
    port: int = 443,
    upload: int = 0,
    download: int = 0,
    age_sec: float = 0.0,
) -> dict:
    start_iso = (datetime.now(timezone.utc) - timedelta(seconds=age_sec)).isoformat()
    return {
        "id": f"c-{ip}-{host}",
        "upload": upload,
        "download": download,
        "start": start_iso,
        "chains": ["DIRECT"],
        "metadata": {
            "network": "tcp",
            "destinationIP": ip,
            "destinationPort": str(port),
            "host": host,
        },
    }


def _make_fake_backend(tmp_path: Path, *, stack_mode: str = "dpi_only", with_vpn: bool = False):
    db_path = tmp_path / "netdoctor.db"
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(exist_ok=True)
    st = Storage(db_path)
    net_key = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="TestISP"))
    st.set_setting("stack_mode", stack_mode)
    st.set_setting("auto_heal_enabled", "1")
    if with_vpn:
        st.save_subscription(
            "sub-test",
            "https://example.invalid/sub",
            [{"tag": "vpn-de-1", "type": "vless", "server": "9.9.9.1", "port": 443, "enabled": True}],
        )
    st.close()
    synced = {"count": 0}
    backend = SimpleNamespace(
        db_path=db_path,
        logs_dir=logs_dir,
        hosts_path=None,
        bin_dir=tmp_path / "bin",
        configs_dir=tmp_path / "configs",
        _collect_processes_state=lambda: {"sing-box": {"running": True}},
        _resolve_network_info=lambda _st: (net_key, None, None, None),
        _seed_default_strategies=lambda _st: None,
        clash_api=SimpleNamespace(get_connections_sync=lambda: {"connections": []}),
        sync_rulesets_live=lambda: synced.__setitem__("count", synced["count"] + 1),
        trigger_apply_configs=lambda: synced.__setitem__("count", synced["count"] + 1),
    )
    return backend, net_key, synced


def test_unanswered_watch_syn_sent_threshold_and_closed_ips_ttl() -> None:
    t = 100.0
    uw = UnansweredWatch(clock_fn=lambda: t)
    sock = _make_sock("198.51.100.10", 443, "SYN_SENT")
    ip_map = {"198.51.100.10": "rutracker.org"}

    res1 = uw.observe_tick([sock], [], ip_map, now=t)
    assert res1["outage_suppressed"] is False
    assert res1["confirmed"] == []

    res2 = uw.observe_tick([sock], [], ip_map, now=t + 6.9)
    assert res2["confirmed"] == []

    res3 = uw.observe_tick([sock], [], ip_map, now=t + 7.1)
    assert len(res3["confirmed"]) == 1
    ip, dom, elapsed = res3["confirmed"][0]
    assert ip == "198.51.100.10"
    assert dom == "rutracker.org"
    assert elapsed >= 7.0

    uw.mark_ip_closed(ip, domain=dom, ttl_sec=3600.0, now=t + 7.1)
    assert uw.is_ip_closed(ip, now=t + 3600.0) is True
    assert uw.is_ip_closed(ip, now=t + 3607.2) is False


def test_unanswered_watch_suppresses_outage_at_8_ips_and_skips_ru() -> None:
    t = 200.0
    uw = UnansweredWatch(clock_fn=lambda: t)
    socks = [_make_sock(f"198.51.100.{i}") for i in range(1, 9)]
    ip_map = {f"198.51.100.{i}": f"blocked{i}.example" for i in range(1, 9)}

    assert uw.observe_tick(socks, [], ip_map, now=t)["outage_suppressed"] is True
    res_later = uw.observe_tick(socks, [], ip_map, now=t + 10.0)
    assert res_later["outage_suppressed"] is True
    assert res_later["confirmed"] == []

    ru_sock = _make_sock("198.51.100.50")
    uw.observe_tick([ru_sock], [], {"198.51.100.50": "ya.ru"}, now=t)
    res_ru = uw.observe_tick([ru_sock], [], {"198.51.100.50": "ya.ru"}, now=t + 10.0)
    assert res_ru["confirmed"] == []


def test_auto_heal_unanswered_watch_dpi_only_marks_closed_ip_and_needs_vpn(tmp_path: Path) -> None:
    backend, net_key, _synced = _make_fake_backend(tmp_path, stack_mode="dpi_only", with_vpn=False)
    mon = RealtimeConnectionMonitor()
    clock = [100.0]
    mon._clock_fn = lambda: clock[0]
    mon.ip_to_domain["198.51.100.42"] = "rutracker.org"
    backend.clash_api = SimpleNamespace(
        get_connections_sync=lambda: {
            "connections": [_make_clash_conn("198.51.100.42", "rutracker.org", upload=0, download=0, age_sec=9.0)]
        }
    )

    with (
        patch.object(mon, "_read_inet_connections", return_value=[_make_sock("198.51.100.42")]),
        patch.object(mon, "scan_active_connections", return_value=[]),
        patch.object(mon, "_collect_fix_candidates", return_value=[]),
    ):
        mon._last_inet_conns = [_make_sock("198.51.100.42")]
        asyncio.run(mon.auto_heal_connections(backend))

    assert mon.unanswered_watch.is_ip_closed("198.51.100.42", now=clock[0]) is True
    st = Storage(backend.db_path)
    try:
        latest = st.get_latest_domain_test(net_key, "rutracker.org")
        assert latest is not None
        assert latest["stage"] == "ip_block"
        assert "needs_vpn" in str(latest["error"])
        verdict = st.get_verdict(net_key, "rutracker.org", Protocol.TLS)
        assert verdict is not None
        assert any(str(v.value) == "ip_block" for v in verdict.verdicts)
    finally:
        st.close()


def test_auto_heal_unanswered_watch_hybrid_escalates_to_vpn_and_skips_pinned(tmp_path: Path) -> None:
    backend, net_key, synced = _make_fake_backend(tmp_path, stack_mode="hybrid", with_vpn=True)
    st = Storage(backend.db_path)
    st.save_decision(
        Decision(
            network_key=net_key,
            domain="pinned.example",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=None,
            status="active",
            pinned=True,
        )
    )
    st.close()

    mon = RealtimeConnectionMonitor()
    mon._clock_fn = lambda: 500.0
    backend.clash_api = SimpleNamespace(
        get_connections_sync=lambda: {
            "connections": [
                _make_clash_conn("198.51.100.77", "rutracker.org", upload=0, download=0, age_sec=8.5),
                _make_clash_conn("198.51.100.78", "pinned.example", upload=0, download=0, age_sec=8.5),
            ]
        }
    )

    with (
        patch.object(
            mon,
            "_read_inet_connections",
            return_value=[_make_sock("198.51.100.77"), _make_sock("198.51.100.78")],
        ),
        patch.object(mon, "scan_active_connections", return_value=[]),
        patch.object(mon, "_collect_fix_candidates", return_value=[]),
    ):
        # Populate _last_inet_conns directly since scan_active_connections is mocked
        mon._last_inet_conns = [_make_sock("198.51.100.77"), _make_sock("198.51.100.78")]
        res = asyncio.run(mon.auto_heal_connections(backend))

    assert any(h["domain"] == "rutracker.org" and h["layer"] == "vpn" for h in res["healed"])
    assert not any(h["domain"] == "pinned.example" for h in res["healed"])
    assert synced["count"] >= 1

    st2 = Storage(backend.db_path)
    try:
        decs = {d.domain: d for d in st2.get_decisions(net_key, active_only=False)}
        assert decs["rutracker.org"].layer == "vpn"
        assert decs["pinned.example"].layer == "direct"
    finally:
        st2.close()


def test_analyze_peer_certificate_variants() -> None:
    ok_res = _analyze_peer_certificate(
        {"issuer": "Let's Encrypt", "san_dns": ["*.example.com"], "common_names": []},
        "sub.example.com",
    )
    assert ok_res["ok"] is True
    assert ok_res["reason"] == "ok"

    mismatch = _analyze_peer_certificate(
        {"issuer": "DigiCert", "san_dns": ["other.net"], "common_names": ["other.net"]},
        "example.com",
    )
    assert mismatch["ok"] is False
    assert mismatch["reason"] == "cert_mismatch"

    ru_ca = _analyze_peer_certificate(
        {"issuer": "Russian Trusted Root CA", "san_dns": ["example.com"], "common_names": []},
        "example.com",
    )
    assert ru_ca["ok"] is False
    assert ru_ca["russian_trusted_ca"] is True
    assert ru_ca["reason"] == "russian_trusted_ca"

    isp_stub = _analyze_peer_certificate(
        {"issuer": "ISP", "san_dns": ["warning.rt.ru"], "common_names": []},
        "example.com",
    )
    assert isp_stub["ok"] is False
    assert isp_stub["isp_stub_cert"] is True
    assert isp_stub["reason"] == "isp_stub_cert"


def test_check_tls_certificate_and_dns_stub_detects_doh_mismatch() -> None:
    fake_dns = DnsProbeResult(
        system="ok",
        doh="ok",
        system_ips=["203.0.113.5"],
        doh_ips=["104.16.132.229"],
    )
    with (
        patch("netdoctor.probes.probe_dns", new=AsyncMock(return_value=fake_dns)),
        patch("netdoctor.probes._open_physical_connection", new=AsyncMock(side_effect=OSError("skip tls"))),
    ):
        res = asyncio.run(check_tls_certificate_and_dns_stub("example.com", "203.0.113.5", timeout=1.0))
    assert res["ok"] is False
    assert res["dns_stub"] is True
    assert res["stage"] == "dns_stub"


def test_is_non_dpi_failure_and_ranker_do_not_penalize(tmp_path: Path) -> None:
    for st in ("dns_stub", "cert_mismatch", "russian_trusted_ca", "isp_stub_cert", "ip_block", "syn_timeout", "needs_vpn"):
        assert is_non_dpi_failure(stage=st) is True
    assert is_non_dpi_failure(error="certificate_verify_failed: mismatch") is True
    assert is_non_dpi_failure(stage="stall_16kb", error="timeout") is False

    db = Storage(tmp_path / "ranker.db")
    try:
        ranker = StrategyRanker(db)
        assert ranker.record_outcome("nk1", "general", "s1", ok=False, stage="dns_stub") is False
        assert ranker.record_outcome("nk1", "general", "s1", ok=False, stage="cert_mismatch") is False
        assert ranker.record_outcome("nk1", "general", "s1", ok=False, stage="ip_block") is False
        assert db.get_strategy_stat_for_id("nk1", "s1") is None
    finally:
        db.close()


def test_block_picture_mappings() -> None:
    assert build_block_picture(stage="stall_16kb", has_problem=True) == (
        "stalled",
        "Обрыв ~16 КБ",
        "Обрыв по объёму (~16 КБ ТСПУ)",
    )
    assert build_block_picture(stage="0B_stall", has_problem=True) == (
        "stalled",
        "Зависает · ↓ 0 B",
        "Зависание после рукопожатия (↓ 0 Б)",
    )
    assert build_block_picture(stage="ip_block", has_problem=True) == (
        "ip_block",
        "Блок по IP",
        "Блокировка по IP — нужен VPN",
    )
    assert build_block_picture(stage="syn_timeout", has_problem=True) == (
        "ip_block",
        "Блок по IP",
        "Блокировка по IP — нужен VPN",
    )
    assert build_block_picture(stage="dns_stub", has_problem=True) == (
        "dns_poison",
        "Заглушка DNS / TLS",
        "Заглушка DNS / чужой сертификат",
    )
    assert build_block_picture(stage="cert_mismatch", has_problem=True) == (
        "dns_poison",
        "Заглушка DNS / TLS",
        "Заглушка DNS / чужой сертификат",
    )
    assert build_block_picture(stage="sni_dpi", has_problem=True) == (
        "dpi_rst",
        "Сброс по SNI",
        "Сброс по SNI (ТСПУ)",
    )
    diag, label, has_problem, pic = _classify_site_diagnosis_with_picture(
        {"status": "active", "consecutive_fails": 1, "last_test_ok": False, "last_test_stage": "needs_vpn"}
    )
    assert (diag, label, has_problem, pic) == (
        "ip_block",
        "Блок по IP",
        True,
        "Блокировка по IP — нужен VPN",
    )
