"""Regression tests for YouTube rs-vpn bleed-over and manual DNS selection persistence."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from netdoctor.config_gen import build_singbox_rulesets_payload
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> tuple[NetdoctorEngine, str]:
    db_path = tmp_path / "reg.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="TestISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
    finally:
        st.close()
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    return eng, nk


def test_companion_vpn_decision_does_not_pull_youtube_into_rs_vpn() -> None:
    # lh3.googleusercontent.com is in youtube.companion_domains, so a VPN decision on it
    # must NOT expand backwards to youtube.com / googlevideo.com / wide-youtube.l.google.com.
    decisions = [
        Decision(
            network_key="net1",
            domain="lh3.googleusercontent.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
        ),
    ]
    payload = build_singbox_rulesets_payload(
        decisions,
        smartdns_domains=["chatgpt.com"],
        smartdns_available=False,
        has_usable_vpn=True,
    )
    vpn_doms = set(payload["rs-vpn"][0]["domain_suffix"])
    assert "lh3.googleusercontent.com" in vpn_doms
    assert "youtube.com" not in vpn_doms
    assert "googlevideo.com" not in vpn_doms
    assert "wide-youtube.l.google.com" not in vpn_doms
    # Undecided smartdns catalog domains must not be dumped into rs-vpn when smartdns_available=False.
    assert "chatgpt.com" not in vpn_doms


def test_primary_youtube_vpn_decision_expands_companions_respecting_dpi_decisions() -> None:
    decisions = [
        Decision(
            network_key="net1",
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
        ),
        Decision(
            network_key="net1",
            domain="ytimg.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id=DEFAULT_STRATEGIES[0].id,
        ),
    ]
    payload = build_singbox_rulesets_payload(decisions, has_usable_vpn=True)
    vpn_doms = set(payload["rs-vpn"][0]["domain_suffix"])
    ai_doms = set(payload["rs-ai"][0]["domain_suffix"])
    assert {"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com"} <= vpn_doms
    assert any("wide-youtube.l.google.com" == d or "wide-youtube.l.google.com".endswith("." + d) for d in ai_doms)


def test_manual_dns_selection_persists_through_apply_and_roll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, nk = _make_engine(tmp_path)
    monkeypatch.setattr(eng, "_resolve_network_info", lambda _st=None: (nk, "TestISP", 8402, "home"))
    monkeypatch.setattr(eng, "_reload_running_services", lambda **_kw: {"ok": True})
    monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: None)

    async def _fake_select_live_doh(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {
            "id": "cloudflare",
            "name": "Cloudflare",
            "ip": "1.1.1.1",
            "doh_url": "https://cloudflare-dns.com/dns-query",
            "alive": True,
            "ping_ms": 10.0,
        }

    monkeypatch.setattr(eng.orchestrator.dns, "select_live_doh_server", _fake_select_live_doh)

    selected = eng.select_dns_server("quad9")
    assert selected["id"] == "quad9"
    assert selected["dns_selection_mode"] == "manual"

    st = Storage(eng.db_path)
    try:
        assert st.get_setting("active_dns_id", "") == "quad9"
        assert st.get_setting("dns_selection_mode", "") == "manual"
        assert st.get_setting(f"base_dns_id:{nk}", "") == "quad9"
    finally:
        st.close()

    async def _fake_roll_base_dns(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {
            "selected": {
                "id": "cloudflare",
                "name": "Cloudflare",
                "ip": "1.1.1.1",
                "doh_url": "https://cloudflare-dns.com/dns-query",
                "alive": True,
                "ping_ms": 9.0,
            },
            "tested": 1,
            "alive": 1,
            "all_results": [],
        }

    monkeypatch.setattr(eng.orchestrator.dns, "roll_base_dns", _fake_roll_base_dns)

    roll_res = eng.roll_base_dns_sync()
    assert roll_res["ok"] is True
    assert roll_res["dns_selection_mode"] == "manual"
    assert roll_res["selected"]["id"] == "quad9"

    st2 = Storage(eng.db_path)
    try:
        assert st2.get_setting("active_dns_id", "") == "quad9"
        assert st2.get_setting("dns_selection_mode", "") == "manual"
    finally:
        st2.close()
