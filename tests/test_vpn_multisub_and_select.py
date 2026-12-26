"""Tests for multi-subscription merging, info/RU filtering, and 2-phase E2E VPN selection."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from netdoctor.core import engine as engine_mod
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.orchestrators import VpnLayerOrchestrator
from netdoctor.storage import Storage
from netdoctor.vpn import parse_subscription_payload


def _vless_uri(host: str, port: int, uid: str, tag: str) -> str:
    return f"vless://{uid}@{host}:{port}?security=tls&type=tcp#{tag}"


def test_multisub_merge_dedup_refresh_and_delete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "nd.db"
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {})
    monkeypatch.setattr(eng, "_reload_running_services", lambda *a, **kw: {})
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {})

    sub1_url = "https://alpha.example.org/sub1"
    sub2_url = "https://beta.example.org/sub2"
    shared_uuid = "11111111-2222-3333-4444-555555555555"

    payloads = {
        sub1_url: "\n".join(
            [
                _vless_uri("de1.vpn.example", 443, "aaaaaaaa-1111-1111-1111-111111111111", "DE-Alpha"),
                _vless_uri("shared.vpn.example", 443, shared_uuid, "NL-Shared"),
            ]
        ),
        sub2_url: "\n".join(
            [
                _vless_uri("fi1.vpn.example", 443, "bbbbbbbb-2222-2222-2222-222222222222", "FI-Beta"),
                _vless_uri("shared.vpn.example", 443, shared_uuid, "NL-Shared"),
            ]
        ),
    }

    async def fake_fetch(url: str, subscription_id: str = "default", timeout: float = 10.0, proxy_url: str | None = None) -> list[Any]:
        return parse_subscription_payload(payloads[url], subscription_id=subscription_id)

    monkeypatch.setattr(engine_mod, "fetch_subscription", fake_fetch)
    monkeypatch.setattr("netdoctor.vpn.fetch_subscription", fake_fetch)

    assert eng.add_vpn_subscription(sub1_url, name="AlphaSub") == 2
    assert eng.add_vpn_subscription(sub2_url, name="BetaSub") == 2

    st = Storage(db_path)
    try:
        subs = st.get_subscriptions()
        assert len(subs) == 2
        assert {s["name"] for s in subs} == {"AlphaSub", "BetaSub"}
        assert all(s["nodes_count"] == 2 and s["updated_at"] for s in subs)

        merged = st.get_all_subscription_nodes()
        # 4 raw nodes across 2 subs, 1 duplicate server:port:uuid collapsed -> 3 nodes
        assert len(merged) == 3
        by_srv = {n["server"]: n for n in merged}
        assert set(by_srv) == {"de1.vpn.example", "shared.vpn.example", "fi1.vpn.example"}
        assert by_srv["de1.vpn.example"]["sub_name"] == "AlphaSub"
        assert by_srv["de1.vpn.example"]["sub_url"] == sub1_url
        assert by_srv["fi1.vpn.example"]["sub_name"] == "BetaSub"
        assert by_srv["fi1.vpn.example"]["sub_url"] == sub2_url

        sub2_id = next(s["id"] for s in subs if s["name"] == "BetaSub")
    finally:
        st.close()

    # Refresh only sub2: sub1 stays intact, sub2 gets updated node
    payloads[sub2_url] = _vless_uri("se1.vpn.example", 443, "cccccccc-3333-3333-3333-333333333333", "SE-BetaNew")
    res = eng.refresh_vpn_subscriptions(sub_id=sub2_id)
    assert list(res.keys()) == [sub2_id]
    assert res[sub2_id] == 1

    st = Storage(db_path)
    try:
        merged_after_refresh = {n["server"]: n for n in st.get_all_subscription_nodes()}
        assert set(merged_after_refresh) == {"de1.vpn.example", "shared.vpn.example", "se1.vpn.example"}
    finally:
        st.close()

    # Delete sub2: only sub1 nodes remain
    assert eng.delete_vpn_subscription(sub2_id) is True
    st = Storage(db_path)
    try:
        subs_left = st.get_subscriptions()
        assert len(subs_left) == 1
        assert subs_left[0]["name"] == "AlphaSub"
        assert {n["server"] for n in st.get_all_subscription_nodes()} == {"de1.vpn.example", "shared.vpn.example"}
    finally:
        st.close()


def test_filter_info_banners_and_exclude_ru_nodes() -> None:
    raw = "\n".join(
        [
            _vless_uri("1.1.1.1", 443, "11111111-1111-1111-1111-111111111111", "Дата окончания 2027-01-01"),
            _vless_uri("1.1.1.1", 443, "11111111-1111-1111-1111-111111111112", "Трафик: осталось 50 ГБ"),
            _vless_uri("1.1.1.1", 443, "11111111-1111-1111-1111-111111111113", "Канал @my_vpn_channel"),
            _vless_uri("1.1.1.1", 443, "11111111-1111-1111-1111-111111111114", "TG: поддержка подписки"),
            _vless_uri("1.1.1.1", 443, "11111111-1111-1111-1111-111111111115", "Expire 2027 Traffic Info"),
            _vless_uri("0.0.0.0", 443, "11111111-1111-1111-1111-111111111116", "DE Real Looking Name"),
            _vless_uri("real-de.example.org", 443, "11111111-1111-1111-1111-111111111117", "🇩🇪 Germany 1"),
            _vless_uri("real-ru.example.org", 443, "11111111-1111-1111-1111-111111111118", "🇷🇺 Moscow RU"),
        ]
    )
    nodes = parse_subscription_payload(raw, subscription_id="s1")
    tags = [n.tag for n in nodes]
    assert len(nodes) == 2
    assert any("Germany" in t for t in tags)
    assert any("Moscow" in t for t in tags)

    orch = VpnLayerOrchestrator()
    node_dicts = [n.model_dump(mode="json") for n in nodes]

    async def tcp_ok(node: dict[str, Any]) -> tuple[bool, float | None, str]:
        return True, (5.0 if "Moscow" in node["tag"] else 45.0), "ok"

    async def e2e_ok(node: dict[str, Any]) -> dict[str, Any]:
        if "Moscow" in node["tag"]:
            return {"ok": True, "latency_ms": 12.0, "country": "RU"}
        return {"ok": True, "latency_ms": 55.0, "country": "DE"}

    health = asyncio.run(
        orch.check_health(
            node_dicts,
            tcp_probe_fn=tcp_ok,
            e2e_probe_fn=e2e_ok,
            e2e_top_n=10,
        )
    )
    assert health["best_node"] == "🇩🇪 Germany 1"


def test_two_phase_120_nodes_rejects_tcp_fake_and_ru_egress() -> None:
    nodes: list[dict[str, Any]] = []
    # 1) Cheap TCP fake (5ms TCP, fails E2E HTTPS)
    nodes.append(
        {
            "tag": "NL-TcpFake",
            "display_name": "NL-TcpFake",
            "protocol": "vless",
            "server": "fake.nl.example.org",
            "server_port": 443,
            "region": "eu",
            "enabled": True,
            "raw_outbound": {"uuid": "aaaaaaaa-0000-0000-0000-000000000001"},
        }
    )
    # 2) Non-RU tag node whose actual exit IP is RU (fast 15ms E2E, country="RU")
    nodes.append(
        {
            "tag": "FI-ActuallyRU",
            "display_name": "FI-ActuallyRU",
            "protocol": "vless",
            "server": "sneaky.fi.example.org",
            "server_port": 443,
            "region": "eu",
            "enabled": True,
            "raw_outbound": {"uuid": "aaaaaaaa-0000-0000-0000-000000000002"},
        }
    )
    # 3) Real foreign node (slower TCP 40ms, real E2E 75ms, country="DE")
    nodes.append(
        {
            "tag": "DE-RealFast",
            "display_name": "DE-RealFast",
            "protocol": "vless",
            "server": "real.de.example.org",
            "server_port": 443,
            "region": "eu",
            "enabled": True,
            "raw_outbound": {"uuid": "aaaaaaaa-0000-0000-0000-000000000003"},
        }
    )
    # 4) 118 extra nodes to exceed 100+ scale
    for i in range(118):
        nodes.append(
            {
                "tag": f"DE-Bulk-{i:03d}",
                "display_name": f"DE-Bulk-{i:03d}",
                "protocol": "vless",
                "server": f"bulk{i}.de.example.org",
                "server_port": 443,
                "region": "eu",
                "enabled": True,
                "raw_outbound": {"uuid": f"bbbbbbbb-0000-0000-0000-{i:012d}"},
            }
        )

    tcp_calls = 0
    e2e_calls: list[str] = []

    async def fake_tcp(node: dict[str, Any]) -> tuple[bool, float | None, str]:
        nonlocal tcp_calls
        tcp_calls += 1
        t = node["tag"]
        if t == "NL-TcpFake":
            return True, 5.0, "ok"
        if t == "FI-ActuallyRU":
            return True, 12.0, "ok"
        if t == "DE-RealFast":
            return True, 35.0, "ok"
        idx = int(t.rsplit("-", 1)[-1])
        return (idx < 30), 80.0 + idx, ("ok" if idx < 30 else "timeout")

    async def fake_e2e(node: dict[str, Any]) -> dict[str, Any]:
        t = node["tag"]
        e2e_calls.append(t)
        if t == "NL-TcpFake":
            return {"ok": False, "error": "tls_reset"}
        if t == "FI-ActuallyRU":
            return {"ok": True, "latency_ms": 15.0, "country": "RU"}
        if t == "DE-RealFast":
            return {"ok": True, "latency_ms": 75.0, "country": "DE"}
        return {"ok": True, "latency_ms": 220.0, "country": "DE"}

    orch = VpnLayerOrchestrator()
    health = asyncio.run(
        orch.check_health(
            nodes,
            tcp_probe_fn=fake_tcp,
            e2e_probe_fn=fake_e2e,
            e2e_top_n=8,
            phase1_concurrency=16,
        )
    )
    assert tcp_calls == 121
    assert len(e2e_calls) <= 8
    by_tag = {n["tag"]: n for n in health["nodes"]}
    assert by_tag["NL-TcpFake"]["alive"] is False
    assert by_tag["FI-ActuallyRU"]["geo_ru_tainted"] is True
    assert health["best_node"] == "DE-RealFast"
    assert health["best_ping_ms"] == 75.0
