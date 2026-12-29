"""Regression tests for hybrid (VPN) mode fixes: H9, AdaptiveDemotion, H7, and H8."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from netdoctor.config_gen import (
    build_dpi_routes_and_palette,
    build_singbox_rulesets_payload,
    generate_singbox_config,
)
from netdoctor.core.demotion import AdaptiveDemotionManager, DEMOTION_SOURCE
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import is_dpi_primary_domain
from netdoctor.models import Decision, Protocol, Strategy, VpnNode
from netdoctor.storage import Storage
from netdoctor.supervisor import enable_windows_smhnr_guard, restore_windows_smhnr_guard


def _make_node(tag: str = "Node-NL") -> VpnNode:
    return VpnNode(
        tag=tag,
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "example.com"},
        },
    )


def _make_strategy(sid: str = "s_cf_1") -> Strategy:
    return Strategy(
        id=sid,
        name=sid,
        family="general",
        protocol=Protocol.TLS,
        args_template=["--dpi-desync=fake"],
        success_score=0.9,
    )


def test_h9_vpn_and_ai_above_apps_direct_ruleset_and_inline(tmp_path: Path) -> None:
    decisions = [
        Decision(
            network_key="k",
            domain="custom-vpn.example",
            protocol=Protocol.TLS,
            layer="vpn",
            strategy_id="vpn-select",
            status="active",
            pinned=True,
        ),
        Decision(
            network_key="k",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="s_cf_1",
            status="active",
            pinned=True,
        ),
    ]
    bundle_rules = {
        "direct_processes": ["Discord.exe"],
        "dpi_auth_domains": ["discord.com"],
        "vpn_domains": ["spotifycdn.com"],
    }

    # Ruleset mode
    cfg_rs = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[_make_node()],
        output_path=tmp_path / "sb_rs.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        bundle_rules=bundle_rules,
        extra_bypass_processes=["javaw.exe"],
    )
    rules_rs = cfg_rs["route"]["rules"]
    assert rules_rs[0]["outbound"] == "direct" and "javaw.exe" in rules_rs[0]["process_name"]
    i_quic_r = next(i for i, r in enumerate(rules_rs) if r.get("rule_set") == ["rs-quic-reject"])
    i_pinned_vpn = next(
        i for i, r in enumerate(rules_rs)
        if "custom-vpn.example" in (r.get("domain_suffix") or ()) and r.get("outbound") == "vpn-select"
    )
    i_ai = next(i for i, r in enumerate(rules_rs) if r.get("rule_set") == ["rs-ai"])
    i_vpn = next(i for i, r in enumerate(rules_rs) if r.get("rule_set") == ["rs-vpn"])
    i_apps_dir = next(i for i, r in enumerate(rules_rs) if r.get("rule_set") == ["rs-apps-direct"])
    assert i_quic_r < i_pinned_vpn < i_ai < i_vpn < i_apps_dir

    # Discord.exe still in rs-apps-direct, discord.com in rs-direct
    rs_direct = json.loads((tmp_path / "rules" / "rs-direct.json").read_text(encoding="utf-8"))
    assert "discord.com" in set(rs_direct["rules"][0]["domain_suffix"])

    # Inline fallback mode
    cfg_in = generate_singbox_config(
        decisions=decisions,
        vpn_nodes=[_make_node()],
        output_path=tmp_path / "sb_in.json",
        ruleset_dir=None,
        routing_mode="vpn_first",
        bundle_rules=bundle_rules,
    )
    rules_in = cfg_in["route"]["rules"]
    i_pin_in = next(
        i for i, r in enumerate(rules_in)
        if "custom-vpn.example" in (r.get("domain_suffix") or ()) and r.get("outbound") == "vpn-select"
    )
    i_ai_in = next(
        i for i, r in enumerate(rules_in)
        if "openai.com" in (r.get("domain_suffix") or ()) and r.get("outbound") == "vpn-select"
    )
    i_vpn_in = next(
        i for i, r in enumerate(rules_in)
        if "spotifycdn.com" in (r.get("domain_suffix") or ()) and r.get("outbound") == "vpn-select"
    )
    i_dir_proc_in = next(
        i for i, r in enumerate(rules_in)
        if r.get("process_name") == ["Discord.exe"] and r.get("outbound") == "direct"
    )
    assert i_pin_in < i_ai_in < i_vpn_in < i_dir_proc_in


def test_h9_geo_vpn_excluded_from_dpi_routes_and_rs_direct_unless_pinned() -> None:
    strat = _make_strategy("s_cf_1")
    decisions = [
        Decision(
            network_key="k",
            domain="image-cdn-fa.spotifycdn.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="s_cf_1",
            status="active",
            pinned=False,
        ),
        Decision(
            network_key="k",
            domain="spotify.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="direct",
            status="active",
            pinned=True,
        ),
        Decision(
            network_key="k",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="s_cf_1",
            status="active",
            pinned=False,
        ),
    ]
    _, _, routes, _ = build_dpi_routes_and_palette(
        decisions,
        {"s_cf_1": strat},
        bundle_dpi_domains=["image-cdn-fa.spotifycdn.com", "discord.com"],
        bundle_pass_domains=["image-cdn-fa.spotifycdn.com"],
        is_vpn_first=True,
        country_cc="ru",
        geo_services_mode="auto_region",
    )
    assert "image-cdn-fa.spotifycdn.com" not in routes
    assert routes.get("spotify.com") == 0
    assert routes.get("discord.com", 0) > 0

    payload = build_singbox_rulesets_payload(
        decisions,
        bypass_domains=[],
        has_usable_vpn=True,
        routing_mode="vpn_first",
        country_cc="ru",
        geo_services_mode="auto_region",
        bundle_rules={"direct_domains": ["image-cdn-fa.spotifycdn.com"], "dpi_auth_domains": ["image-cdn-fa.spotifycdn.com"]},
    )
    rs_direct_doms = set(payload["rs-direct"][0]["domain_suffix"]) if payload["rs-direct"] else set()
    rs_vpn_doms = set(payload["rs-vpn"][0]["domain_suffix"]) if payload["rs-vpn"] else set()
    assert "image-cdn-fa.spotifycdn.com" not in rs_direct_doms
    assert "spotify.com" in rs_direct_doms
    assert "spotifycdn.com" in rs_vpn_doms


def test_adaptive_demotion_never_writes_direct_for_discord_or_unisolated_probe(tmp_path: Path) -> None:
    st = Storage(tmp_path / "nd.db")
    st.upsert_strategies([_make_strategy("s_cf_1")])
    dm = AdaptiveDemotionManager()

    for host in ("discord.com", "cdn.discordapp.com"):
        st.upsert_vpn_usage_batch(
            [{"host": host, "bytes_delta": 50 * 1024 * 1024, "visits_delta": 5, "updated_at": 100.0}]
        )
        direct_called = False

        def _fake_direct(_h: str) -> dict:
            nonlocal direct_called
            direct_called = True
            return {"ok": True, "status_code": 200, "latency_ms": 50.0, "isolated_direct": True}

        res = dm.probe_and_demote_host(
            host,
            storage=st,
            network_key="k",
            direct_probe_fn=_fake_direct,
            dpi_probe_fn=lambda _h, _s: {"ok": True, "status_code": 200, "latency_ms": 80.0},
            now=200.0,
        )
        assert direct_called is False
        assert res["action"] == "demoted_dpi"
        assert res["layer"] == "dpi"

    # Non-catalog host with unisolated direct probe must NOT demote to direct.
    other = "unisolated-test.example"
    st.upsert_vpn_usage_batch(
        [{"host": other, "bytes_delta": 10 * 1024 * 1024, "visits_delta": 4, "updated_at": 100.0}]
    )
    res_other = dm.probe_and_demote_host(
        other,
        storage=st,
        network_key="k",
        direct_probe_fn=lambda _h: {"ok": True, "status_code": 200, "latency_ms": 40.0, "isolated_direct": False},
        dpi_probe_fn=lambda _h, _s: {"ok": False, "status_code": None},
        now=200.0,
    )
    assert res_other["action"] == "vpn_verified"
    assert st.get_decision_row("k", other, Protocol.TLS.value) is None
    st.close()


def test_cleanup_dpi_primary_direct_demotions_preserves_pinned(tmp_path: Path) -> None:
    st = Storage(tmp_path / "cleanup.db")
    st.save_decision(
        Decision(
            network_key="k",
            domain="discord.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=DEMOTION_SOURCE,
            status="active",
            pinned=False,
            source=DEMOTION_SOURCE,
        ),
        source=DEMOTION_SOURCE,
    )
    st.save_decision(
        Decision(
            network_key="k",
            domain="cdn.discordapp.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=DEMOTION_SOURCE,
            status="active",
            pinned=False,
            source=DEMOTION_SOURCE,
        ),
        source=DEMOTION_SOURCE,
    )
    st.save_decision(
        Decision(
            network_key="k",
            domain="gateway.discord.gg",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id="direct",
            status="active",
            pinned=True,
            source="user",
        ),
        source="user",
    )
    st.save_decision(
        Decision(
            network_key="k",
            domain="youtube.com",
            protocol=Protocol.TLS,
            layer="direct",
            strategy_id=None,
            status="active",
            pinned=False,
            source="runtime",
        ),
        source="runtime",
    )
    st.upsert_vpn_usage_batch(
        [{"host": "discord.com", "bytes_delta": 55 * 1024 * 1024, "visits_delta": 4, "updated_at": 100.0}]
    )
    st.update_vpn_usage_status("discord.com", "demoted_direct", demoted_strategy_id=DEMOTION_SOURCE)

    cleaned = st.cleanup_dpi_primary_direct_demotions(is_dpi_primary_domain, DEMOTION_SOURCE)
    assert cleaned >= 4
    assert st.get_decision_row("k", "discord.com", Protocol.TLS.value) is None
    assert st.get_decision_row("k", "cdn.discordapp.com", Protocol.TLS.value) is None
    assert st.get_decision_row("k", "youtube.com", Protocol.TLS.value) is None
    assert st.get_decision_row("k", "gateway.discord.gg", Protocol.TLS.value) is not None
    assert st.get_vpn_usage("discord.com")["status"] == "tracking"
    st.close()


def test_schedule_demotion_tick_passes_isolated_slot0_direct_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "eng.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
    )
    eng.configs_dir.mkdir(parents=True, exist_ok=True)
    tsv_path = eng.configs_dir / "dpi_routes.tsv"
    tsv_path.write_text("example.org\t3\n", encoding="ascii")

    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"sing-box": {"running": True}})
    monkeypatch.setattr("netdoctor.core.engine.time.sleep", lambda _s: None)
    monkeypatch.setattr("netdoctor.core.demotion._default_direct_http_probe", lambda *_a, **_kw: _async_val({"ok": False, "status_code": None}))

    captured: dict = {}

    def _fake_schedule(**kwargs):
        captured.update(kwargs)
        # Exercise direct_probe_fn and assert slot=0 is staged during probe and restored afterward.
        res = kwargs["direct_probe_fn"]("example.org")
        captured["direct_res"] = res
        return True

    monkeypatch.setattr(eng.demotion, "schedule_tick_if_due", _fake_schedule)
    staged_calls: list[dict] = []
    orig_stage = eng.stage_dpi_routes_temporary

    def _spy_stage(*args, **kwargs):
        res = orig_stage(*args, **kwargs)
        staged_calls.append({"args": args, "kwargs": kwargs, "tsv_during": tsv_path.read_text(encoding="ascii")})
        return res

    monkeypatch.setattr(eng, "stage_dpi_routes_temporary", _spy_stage)

    assert eng.schedule_demotion_tick_if_due() is True
    assert captured["direct_probe_fn"] is not None
    assert staged_calls and staged_calls[0]["kwargs"].get("slot_override") == 0
    assert "example.org\t0" in staged_calls[0]["tsv_during"]
    assert captured["direct_res"]["isolated_direct"] is True
    assert "example.org\t3" in tsv_path.read_text(encoding="ascii")


async def _async_val(val):
    return val


def test_h7_stun_sniff_and_route_in_healthy_vpn_first_only(tmp_path: Path) -> None:
    from netdoctor.core.geo_region import GeoRegionManager

    rules_dir = tmp_path / "rules"
    srs = GeoRegionManager(rules_dir=rules_dir).get_valid_geoip_srs_path("ru")
    assert srs is not None
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_node()],
        output_path=tmp_path / "sb.json",
        ruleset_dir=rules_dir,
        routing_mode="vpn_first",
        country_cc="ru",
        geoip_local_srs_path=srs,
        local_country_action="direct",
    )
    rules = cfg["route"]["rules"]
    i_stun_sniff = next(
        i for i, r in enumerate(rules)
        if r.get("action") == "sniff" and r.get("network") == "udp" and r.get("port") == [3478, 5349, 19302]
    )
    i_apps_dir = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    i_geoip = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["geoip-local"])
    i_stun_vpn = next(i for i, r in enumerate(rules) if r.get("protocol") == "stun" and r.get("outbound") == "vpn-select")
    i_catchall = next(i for i, r in enumerate(rules) if r.get("protocol") == ["tls", "http"])
    assert i_stun_sniff < i_apps_dir < i_geoip < i_stun_vpn < i_catchall

    # Degraded VPN & no_vpn must NOT emit STUN -> vpn-select
    cfg_deg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_node()],
        output_path=tmp_path / "sb_deg.json",
        ruleset_dir=tmp_path / "rules_deg",
        routing_mode="vpn_first",
        quarantined_tags={"Node-NL"},
    )
    assert not any(r.get("protocol") == "stun" for r in cfg_deg["route"]["rules"])
    assert cfg_deg["dns"]["final"] == "dns-doh"

    cfg_novpn = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        output_path=tmp_path / "sb_novpn.json",
        ruleset_dir=tmp_path / "rules_novpn",
        routing_mode="no_vpn",
    )
    assert not any(r.get("protocol") == "stun" for r in cfg_novpn["route"]["rules"])


def test_h8_dns_port53_hijack_and_rs_direct_doh_in_vpn_first(tmp_path: Path) -> None:
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_make_node()],
        output_path=tmp_path / "sb.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
    )
    dns_rules = cfg["dns"]["rules"]
    assert any(r.get("server") == "dns-local" and r.get("rule_set") == ["geosite-ru"] for r in dns_rules)
    assert any(r.get("server") == "dns-doh" and r.get("rule_set") == ["rs-direct"] for r in dns_rules)
    assert any(r.get("server") == "dns-local" and ".local" in (r.get("domain_suffix") or ()) for r in dns_rules)

    route_rules = cfg["route"]["rules"]
    i_port53 = next(i for i, r in enumerate(route_rules) if r.get("port") == 53 and r.get("action") == "hijack-dns")
    i_priv = next(i for i, r in enumerate(route_rules) if r.get("ip_is_private") is True)
    assert i_port53 < i_priv


def test_h8_smhnr_guard_idempotent_and_reversible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict[str, tuple[int, int]] = {"DisableSmartNameResolution": (0, 4)}

    fake_winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE="HKLM",
        KEY_READ=1,
        KEY_SET_VALUE=2,
        REG_DWORD=4,
    )

    class _FakeKey:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    fake_winreg.OpenKey = lambda *_a, **_kw: _FakeKey()
    fake_winreg.CreateKeyEx = lambda *_a, **_kw: _FakeKey()

    def _query(_k, name):
        if name not in store:
            raise FileNotFoundError(name)
        return store[name]

    def _set(_k, name, _r, typ, val):
        store[name] = (val, typ)

    def _del(_k, name):
        if name not in store:
            raise FileNotFoundError(name)
        del store[name]

    fake_winreg.QueryValueEx = _query
    fake_winreg.SetValueEx = _set
    fake_winreg.DeleteValue = _del

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    monkeypatch.setattr("netdoctor.supervisor._flush_dns_cache_safe", lambda: None)

    assert enable_windows_smhnr_guard(tmp_path) is True
    assert store["DisableSmartNameResolution"] == (1, 4)
    # Double-enable must remain idempotent and keep original saved value (0).
    assert enable_windows_smhnr_guard(tmp_path) is True
    saved = json.loads((tmp_path / "smhnr_guard_state.json").read_text(encoding="utf-8"))
    assert saved == {"existed": True, "value": 0, "type": 4}

    assert restore_windows_smhnr_guard(tmp_path) is True
    assert store["DisableSmartNameResolution"] == (0, 4)
    assert not (tmp_path / "smhnr_guard_state.json").is_file()

    # Case where value did not exist before guard.
    store.clear()
    assert enable_windows_smhnr_guard(tmp_path) is True
    assert store["DisableSmartNameResolution"] == (1, 4)
    assert restore_windows_smhnr_guard(tmp_path) is True
    assert "DisableSmartNameResolution" not in store
