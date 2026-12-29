"""Regression tests for Stage 3: honest Monitor UI, DPI rule labels, subdomain slot matching, and policy sync."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from netdoctor.api.routes_expert import (
    _detect_stalled_hosts,
    _get_monitor_site_details,
    _list_monitor_connections,
    _list_monitor_sites,
)
from netdoctor.api.server import create_app
from netdoctor.config_gen import build_dpi_palette, build_singbox_rulesets_payload
from netdoctor.core.domain_utils import lookup_domain_suffix_value, lookup_dpi_slot_match
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.models import Decision, NetworkFingerprint, Protocol
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=str(tmp_path / "s3.db"),
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=Path("bin"),
    )


def test_unified_suffix_matcher_and_hot_reload_subdomain_slot(tmp_path: Path) -> None:
    routes = {"googlevideo.com": 1, "rr2---sn-pass.googlevideo.com": 0}
    assert lookup_dpi_slot_match("rr3---sn-live.googlevideo.com", routes) == ("googlevideo.com", 1)
    assert lookup_dpi_slot_match("rr2---sn-pass.googlevideo.com", routes) == ("rr2---sn-pass.googlevideo.com", 0)
    assert lookup_domain_suffix_value("a.b.example.org", {"example.org": "hit"}) == ("example.org", "hit")

    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)
        nk = st.upsert_network(NetworkFingerprint(asn=1, kind="home", isp="ISP"))
        st.save_network_profile(nk, best_tls_strategy="tls_fakedsplit_vk_kyber")

        hr = eng.apply_dpi_route_hot_reload(
            "app.example.org",
            "tls_fakedsplit_vk_kyber",
            layer="dpi",
            storage=st,
            net_key=nk,
            save=True,
        )
        assert hr["ok"] is True
        assert hr["strategy_slot"] > 0
    finally:
        eng.close_storage()


def test_monitor_subdomain_strategy_stalled_diagnosis_and_dpi_rule_label(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)
        nk = st.upsert_network(NetworkFingerprint(asn=1, kind="home", isp="ISP"))
        st.save_network_profile(nk, best_tls_strategy="tls_fakedsplit_vk_kyber")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="googlevideo.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_fakedsplit_vk_kyber",
            )
        )
        strats = {s.id: s for s in st.get_strategies()}
        _, pal = build_dpi_palette(strats, isp_best_tls="tls_fakedsplit_vk_kyber", start_index=1)
        eng._dpi_palette_index = dict(pal)
        eng._dpi_routes_cache = {
            "googlevideo.com": pal["tls_fakedsplit_vk_kyber"],
            "rr2---sn-zero.googlevideo.com": 0,
        }

        fake_conns = {
            "active_connections": [
                {
                    "id": "c1",
                    "host": "rr3---sn-demo.googlevideo.com",
                    "process": "msedge.exe",
                    "rule": "final",
                    "clash_rule": "final",
                    "clash_chains": ["direct"],
                    "upload_bytes": 3686,
                    "download_bytes": 0,
                    "age_sec": 5.2,
                },
                {
                    "id": "c2",
                    "host": "rr2---sn-zero.googlevideo.com",
                    "process": "msedge.exe",
                    "rule": "final",
                    "clash_rule": "final",
                    "clash_chains": ["direct"],
                    "upload_bytes": 1000,
                    "download_bytes": 4096,
                    "age_sec": 5.0,
                },
            ]
        }

        assert _detect_stalled_hosts(fake_conns["active_connections"]) == {"rr3---sn-demo.googlevideo.com"}

        with patch.object(eng, "get_connections_snapshot", return_value=fake_conns):
            sites = _list_monitor_sites(
                eng,
                q="",
                layer="all",
                limit=50,
                host_last_seen={"rr3---sn-demo.googlevideo.com": 100.0, "rr2---sn-zero.googlevideo.com": 100.0},
                host_last_layer={"rr3---sn-demo.googlevideo.com": "dpi", "rr2---sn-zero.googlevideo.com": "dpi"},
            )
            by_d = {it.domain: it for it in sites.items}
            assert by_d["rr3---sn-demo.googlevideo.com"].strategy_id == "tls_fakedsplit_vk_kyber"
            assert by_d["rr3---sn-demo.googlevideo.com"].diagnosis == "stalled"
            assert by_d["rr3---sn-demo.googlevideo.com"].diagnosis_label == "Зависает · ↓ 0 B"
            assert by_d["rr3---sn-demo.googlevideo.com"].has_problem is True
            # Explicit slot 0 (pass) must keep strategy_id=None
            assert by_d["rr2---sn-zero.googlevideo.com"].strategy_id is None
            assert by_d["rr2---sn-zero.googlevideo.com"].diagnosis == "ok"

            conns = _list_monitor_connections(eng, q="", layer="all")
            c1 = next(c for c in conns.items if c.host == "rr3---sn-demo.googlevideo.com")
            assert c1.rule == "DPI · tls_fakedsplit_vk_kyber"

            details = _get_monitor_site_details(eng, "rr3---sn-demo.googlevideo.com")
            assert details.site.strategy_id == "tls_fakedsplit_vk_kyber"
            assert details.site.diagnosis == "stalled"
    finally:
        eng.close_storage()


def test_put_policies_syncs_to_decisions_and_rulesets(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    st = eng._get_storage()
    eng._seed_default_strategies(st)
    nk = st.upsert_network(NetworkFingerprint(asn=1, kind="home", isp="ISP"))
    st.save_network_profile(nk, best_tls_strategy="tls_fakedsplit_vk_kyber")

    app = create_app(engine=eng, api_token="tok")
    headers = {"X-Netdoctor-Token": "tok"}
    try:
        with TestClient(app) as client:
            r1 = client.put(
                "/api/v1/policies",
                json={"scope": "domain", "target": "custom-dpi.example", "action": "dpi"},
                headers=headers,
            )
            assert r1.status_code == 200
            r2 = client.put(
                "/api/v1/policies",
                json={"scope": "service", "target": "soundcloud", "action": "dpi"},
                headers=headers,
            )
            assert r2.status_code == 200

            decs = {d.domain: d for d in st.get_decisions(nk, active_only=True) if d.protocol == Protocol.TLS}
            assert "custom-dpi.example" in decs and decs["custom-dpi.example"].layer == "dpi"
            assert "soundcloud.com" in decs and decs["soundcloud.com"].layer == "dpi"

            rs = build_singbox_rulesets_payload(list(decs.values()), routing_mode="no_vpn")
            doh = set(rs["rs-doh"][0]["domain_suffix"])
            assert "custom-dpi.example" in doh
            assert "soundcloud.com" in doh

            r_del = client.request(
                "DELETE",
                "/api/v1/policies",
                json={"scope": "domain", "target": "custom-dpi.example"},
                headers=headers,
            )
            assert r_del.status_code == 200
            decs_after = {d.domain for d in st.get_decisions(nk, active_only=True) if d.protocol == Protocol.TLS}
            assert "custom-dpi.example" not in decs_after
    finally:
        eng.close_storage()


def test_monitor_details_consistent_dpi_layer_and_autopick_no_duplicate_toast(tmp_path: Path) -> None:
    from types import SimpleNamespace

    shard = "rr1---sn-8ph2xajvh-8v1s.googlevideo.com"
    eng = _make_engine(tmp_path)
    st = eng._get_storage()
    st.set_setting("stack_mode", "dpi_only")
    eng._seed_default_strategies(st)
    nk = st.upsert_network(NetworkFingerprint(asn=1, kind="home", isp="ISP"))
    st.save_network_profile(nk, best_tls_strategy="tls_alt12_1104_sferum_seqovl")
    st.save_decision(
        Decision(
            network_key=nk,
            domain="googlevideo.com",
            protocol=Protocol.TLS,
            layer="dpi",
            strategy_id="tls_alt12_1104_sferum_seqovl",
        )
    )
    strats = {s.id: s for s in st.get_strategies()}
    _, pal = build_dpi_palette(strats, isp_best_tls="tls_alt12_1104_sferum_seqovl", start_index=1)
    eng._dpi_palette_index = dict(pal)
    eng._dpi_routes_cache = {"googlevideo.com": pal["tls_alt12_1104_sferum_seqovl"]}

    fake_conns = {
        "active_connections": [
            {
                "id": "c-ggc",
                "host": shard,
                "process": "msedge.exe",
                "rule": "final",
                "clash_rule": "final",
                "clash_chains": ["direct"],
                "upload_bytes": 1200,
                "download_bytes": 0,
                "age_sec": 6.0,
            }
        ]
    }
    fake_ctx = SimpleNamespace(
        host_last_seen={shard: 100.0},
        host_session_bytes={shard: 1200},
        host_last_layer={shard: "direct"},
    )
    try:
        with patch.object(eng, "get_connections_snapshot", return_value=fake_conns):
            details = _get_monitor_site_details(eng, shard, ctx=fake_ctx)
            assert details.site.strategy_id == "tls_alt12_1104_sferum_seqovl"
            assert details.site.effective_layer == "dpi"
            assert details.active_sockets_count == 1
            assert details.active_sockets[0].rule == "DPI · tls_alt12_1104_sferum_seqovl"

            app = create_app(engine=eng, api_token="tok")
            broadcasts: list[tuple[str, str]] = []

            async def _fake_broadcast(level: str, message: str) -> None:
                broadcasts.append((level, message))

            app.state.ctx.host_last_seen[shard] = 100.0
            app.state.ctx.host_last_layer[shard] = "direct"
            app.state.ctx.broadcast_toast = _fake_broadcast

            with (
                patch.object(
                    eng,
                    "find_best_bypass_for_domain",
                    return_value={
                        "ok": False,
                        "winner": None,
                        "needs_vpn": True,
                        "failure_reason": "Для домена нужен VPN",
                    },
                ),
                TestClient(app) as client,
            ):
                r = client.post(
                    f"/api/v1/monitor/sites/{shard}/autopick",
                    headers={"X-Netdoctor-Token": "tok"},
                )
            assert r.status_code == 200
            body = r.json()
            assert body["ok"] is False
            assert body["effective_layer"] == "dpi"
            assert broadcasts == []
    finally:
        eng.close_storage()
