from __future__ import annotations

import asyncio
import base64
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from netdoctor.config_gen import (
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_xray_bridge_config,
    needs_xray_bridge,
)
from netdoctor.core.services import resolve_offload_target
from netdoctor.models import Decision, NetworkFingerprint, NetworkKind, Protocol, VpnNode
from netdoctor.orchestrators import VpnToDpiOffloadManager
from netdoctor.probes import probe_dpi_payload, select_probe_host_for_target
from netdoctor.storage import Storage


_TEST_PQ_KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).decode("ascii").rstrip("=")


def _pq_vless_node(tag: str = "PQ-NL-1", encryption: str = f"mlkem768x25519plus.xorpub.0rtt.{_TEST_PQ_KEY}") -> VpnNode:
    return VpnNode(
        tag=tag,
        display_name=tag,
        subscription_id="sub-pq",
        protocol="vless",
        server="198.51.100.42",
        server_port=443,
        region="eu",
        enabled=True,
        raw_outbound={
            "type": "vless",
            "tag": tag,
            "server": "198.51.100.42",
            "server_port": 443,
            "uuid": "22222222-2222-2222-2222-222222222222",
            "encryption": encryption,
            "tls": {"enabled": True, "server_name": "pq.example.com"},
        },
    )


def _plain_vless_node(tag: str = "PLAIN-DE-1", encryption: str | None = "none") -> VpnNode:
    ob: dict[str, Any] = {
        "type": "vless",
        "tag": tag,
        "server": "198.51.100.11",
        "server_port": 443,
        "uuid": "33333333-3333-3333-3333-333333333333",
        "tls": {"enabled": True, "server_name": "plain.example.com"},
    }
    if encryption is not None:
        ob["encryption"] = encryption
    return VpnNode(
        tag=tag,
        display_name=tag,
        subscription_id="sub-plain",
        protocol="vless",
        server="198.51.100.11",
        server_port=443,
        region="eu",
        enabled=True,
        raw_outbound=ob,
    )


def test_block0_pq_vless_routed_via_xray_and_singbox_check_ok(tmp_path: Path) -> None:
    pq = _pq_vless_node()
    plain = _plain_vless_node(encryption="none")

    assert needs_xray_bridge(pq) is True
    assert needs_xray_bridge(plain) is False

    xray_path = tmp_path / "xray.json"
    sb_path = tmp_path / "sing-box.json"
    xcfg, bridge_ports = generate_xray_bridge_config([pq, plain], output_path=xray_path)
    assert pq.tag in bridge_ports
    assert plain.tag not in bridge_ports

    xray_vless = [o for o in xcfg["outbounds"] if o.get("protocol") == "vless"]
    assert len(xray_vless) == 1
    assert xray_vless[0]["settings"]["vnext"][0]["users"][0]["encryption"] == pq.raw_outbound["encryption"]

    sb_cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[pq, plain],
        output_path=sb_path,
        xray_bridge_ports=bridge_ports,
        xray_config_path=xray_path,
        enable_tun=False,
        routing_mode="vpn_first",
        ruleset_dir=tmp_path / "rules",
    )
    by_tag = {o.get("tag"): o for o in sb_cfg["outbounds"]}
    assert by_tag[pq.tag]["type"] == "socks"
    assert by_tag[pq.tag]["server"] == "127.0.0.1"
    assert by_tag[pq.tag]["server_port"] == bridge_ports[pq.tag]
    assert "encryption" not in by_tag[plain.tag]
    assert all("encryption" not in o for o in sb_cfg["outbounds"])

    # Unbridged PQ-VLESS is skipped rather than crashing sing-box.
    sb_unbridged = generate_singbox_config(
        decisions=[],
        vpn_nodes=[pq, plain],
        xray_bridge_ports={},
        enable_tun=False,
        routing_mode="vpn_first",
    )
    assert pq.tag not in {o.get("tag") for o in sb_unbridged["outbounds"]}
    assert all("encryption" not in o for o in sb_unbridged["outbounds"])

    xray_bin = Path("bin/xray.exe")
    sb_bin = Path("bin/sing-box.exe")
    if xray_bin.is_file():
        xr = subprocess.run([str(xray_bin), "run", "-test", "-c", str(xray_path)], capture_output=True, text=True, check=False)
        assert xr.returncode == 0, xr.stdout + xr.stderr
    if sb_bin.is_file():
        sr = subprocess.run([str(sb_bin), "check", "-c", str(sb_path)], capture_output=True, text=True, check=False)
        assert sr.returncode == 0, sr.stdout + sr.stderr


def test_resolve_offload_target_policies() -> None:
    yt = resolve_offload_target("rr3---sn-4g5e6nze.googlevideo.com")
    assert yt.policy == "atomic_cluster"
    assert yt.key == "cluster:youtube"
    for dom in ("youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com", "youtu.be", "jnn-pa.googleapis.com"):
        assert dom in yt.domains

    tw = resolve_offload_target("video-weaver.arn03.hls.ttvnw.net")
    assert tw.policy == "atomic_cluster"
    assert tw.key == "cluster:twitch"
    assert {"twitch.tv", "ttvnw.net", "jtvnw.net"}.issubset(set(tw.domains))

    for forbidden in ("akamaized.net", "a123.akamaized.net", "d111111abcdef8.cloudfront.net", "fastly.net", "cloudflare.net", "edgekey.net", "edgesuite.net", "gemini.google.com", "chatgpt.com", "spotify.com"):
        res = resolve_offload_target(forbidden)
        assert res.policy == "never", f"{forbidden} -> {res}"

    unknown = resolve_offload_target("cdn.media.rare-cinema.example")
    assert unknown.policy == "standalone"
    assert unknown.key == "rare-cinema.example"
    assert unknown.domains == ("rare-cinema.example",)

    # Prefer recent concrete stream shard for YouTube without hardcoding YouTube in probes.py.
    assert (
        select_probe_host_for_target(yt, ["www.youtube.com", "rr5---sn-abc.googlevideo.com"])
        == "rr5---sn-abc.googlevideo.com"
    )


def test_traffic_threshold_triggers_only_above_threshold() -> None:
    now = [100.0]
    mgr = VpnToDpiOffloadManager(traffic_threshold_bytes=12 * 1024 * 1024, traffic_window_sec=60.0, clock_fn=lambda: now[0])

    # Small traffic (< 12 MB) does not trigger.
    small = [
        {"id": "c1", "chains": ["DE-1", "vpn-select"], "download": 4 * 1024 * 1024, "upload": 0, "metadata": {"host": "rare-cinema.example"}},
        {"id": "c2", "chains": ["DE-1", "vpn-select"], "download": 50 * 1024 * 1024, "upload": 0, "metadata": {"host": "gemini.google.com"}},
        {"id": "c3", "chains": ["DE-1", "vpn-select"], "download": 50 * 1024 * 1024, "upload": 0, "metadata": {"host": "d123.cloudfront.net"}},
    ]
    assert mgr.record_vpn_connections(small, now=100.0) == []

    # Pushing rare-cinema.example over 12 MB triggers standalone target; never targets remain ignored.
    heavy = [
        {"id": "c1", "chains": ["DE-1", "vpn-select"], "download": 13 * 1024 * 1024, "upload": 0, "metadata": {"host": "rare-cinema.example"}},
        {"id": "c2", "chains": ["DE-1", "vpn-select"], "download": 80 * 1024 * 1024, "upload": 0, "metadata": {"host": "gemini.google.com"}},
        {"id": "c3", "chains": ["DE-1", "vpn-select"], "download": 80 * 1024 * 1024, "upload": 0, "metadata": {"host": "d123.cloudfront.net"}},
    ]
    ready = mgr.record_vpn_connections(heavy, now=110.0)
    assert [t.key for t in ready] == ["rare-cinema.example"]


class _FakeWriter:
    def write(self, data: bytes) -> None:
        pass

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


class _FakeReader:
    def __init__(self, chunks: list[bytes | Exception]) -> None:
        self._chunks = list(chunks)

    async def read(self, n: int) -> bytes:
        if not self._chunks:
            return b""
        item = self._chunks.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_honest_probe_rejects_16kb_stall_and_204_accepts_128kb() -> None:
    async def _open_stall_16kb(host: str, ip: str, timeout: float):
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n"
        return _FakeReader([head, b"x" * 16384, ConnectionResetError("reset at 16KB")]), _FakeWriter()

    r_stall = asyncio.run(probe_dpi_payload("rr1---sn-test.googlevideo.com", ip="1.2.3.4", min_bytes=131072, open_conn_fn=_open_stall_16kb))
    assert r_stall["ok"] is False
    assert r_stall["stage"] == "stall_16kb"

    async def _open_204(host: str, ip: str, timeout: float):
        return _FakeReader([b"HTTP/1.1 204 No Content\r\n\r\n", b""]), _FakeWriter()

    r_204 = asyncio.run(probe_dpi_payload("youtube.com", ip="1.2.3.4", path="/generate_204", min_bytes=131072, open_conn_fn=_open_204))
    assert r_204["ok"] is False
    assert r_204["stage"] == "empty_or_204"

    async def _open_ok_128kb(host: str, ip: str, timeout: float):
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n"
        return _FakeReader([head, b"a" * 65536, b"b" * 70000]), _FakeWriter()

    r_ok = asyncio.run(probe_dpi_payload("rr1---sn-test.googlevideo.com", ip="1.2.3.4", min_bytes=131072, min_kbps=10.0, open_conn_fn=_open_ok_128kb))
    assert r_ok["ok"] is True
    assert r_ok["bytes_read"] >= 131072


class _FakeClash:
    def __init__(self) -> None:
        self.closed_vpn_domains: list[list[str]] = []
        self.closed_direct_domains: list[list[str]] = []

    def close_vpn_connections_for_domains_sync(self, domains) -> int:
        doms = list(domains)
        self.closed_vpn_domains.append(doms)
        return len(doms)

    def close_direct_connections_for_domains_sync(self, domains) -> int:
        doms = list(domains)
        self.closed_direct_domains.append(doms)
        return len(doms)


class _FakeBackend:
    def __init__(self) -> None:
        self.call_order: list[str] = []
        self.dpi_calls: list[tuple[str, str | None, str]] = []
        self.sync_count = 0
        self.clash_api = _FakeClash()

    def apply_dpi_route_hot_reload(self, domain: str, strategy_id: str | None, *, layer: str = "dpi", storage=None, net_key=None, save: bool = True):
        self.call_order.append(f"dpi:{layer}")
        self.dpi_calls.append((domain, strategy_id, layer))
        return {"ok": True}

    def sync_rulesets_live(self, *, storage=None):
        self.call_order.append("singbox:sync")
        self.sync_count += 1
        return {"ok": True}


def test_atomic_offload_and_canary_rollback_with_60m_cooldown(tmp_path: Path) -> None:
    st = Storage(tmp_path / "offload.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        target = resolve_offload_target("youtube.com")
        backend = _FakeBackend()
        now = [1000.0]
        mgr = VpnToDpiOffloadManager(clock_fn=lambda: now[0], canary_window_sec=28.0, canary_confirm_bytes=256 * 1024, rollback_cooldown_sec=3600.0)

        async def _good_probe(host: str, **kw):
            return {"ok": True, "bytes_read": 140000, "kbps": 5000.0}

        res = asyncio.run(mgr.execute_atomic_offload(target, "fake_tls_auto_1", backend, st, nk, probe_fn=_good_probe, now=1000.0))
        assert res["ok"] is True
        assert res["stage"] == "offloaded_canary"
        # Strict ordering: DPI routes written BEFORE sing-box ruleset sync.
        assert backend.call_order == ["dpi:dpi", "singbox:sync"]
        assert backend.clash_api.closed_vpn_domains

        decs = st.get_decisions(nk, active_only=True)
        by_dom = {d.domain: d for d in decs}
        for dom in target.domains:
            assert by_dom[dom].layer == "dpi"
            assert by_dom[dom].pinned is True

        # Verify sing-box rulesets & dns-doh ipv4_only for offloaded cluster.
        rulesets = build_singbox_rulesets_payload(decs, has_usable_vpn=True, routing_mode="vpn_first")
        direct_doms = set(rulesets["rs-direct"][0]["domain_suffix"])
        doh_doms = set(rulesets["rs-doh"][0]["domain_suffix"])
        assert set(target.domains).issubset(direct_doms)
        assert set(target.domains).issubset(doh_doms)

        sb_cfg = generate_singbox_config(
            decisions=decs,
            vpn_nodes=[_plain_vless_node()],
            routing_mode="vpn_first",
            ruleset_dir=tmp_path / "rules",
            enable_tun=False,
        )
        doh_rules = [r for r in sb_cfg["dns"]["rules"] if r.get("server") == "dns-doh"]
        assert doh_rules and all(r.get("strategy") == "ipv4_only" for r in doh_rules)

        # Simulate 3 short 16KB failures closing in canary -> instant atomic rollback + 60m cooldown.
        for i in range(3):
            cid = f"fail-{i}"
            mgr.evaluate_canaries(
                [{"id": cid, "chains": ["direct"], "download": 16384, "upload": 0, "metadata": {"host": "rr1---sn-x.googlevideo.com"}}],
                backend, st, nk, now=1001.0 + i * 2,
            )
            rb_events = mgr.evaluate_canaries([], backend, st, nk, now=1002.0 + i * 2)

        assert any(e.get("stage") == "rolled_back" for e in rb_events)
        assert mgr.is_on_cooldown(target.key, now=1000.0 + 3500.0) is True
        assert mgr.is_on_cooldown(target.key, now=1000.0 + 3700.0) is False
        assert backend.clash_api.closed_direct_domains

        decs_after = {d.domain: d for d in st.get_decisions(nk, active_only=True)}
        for dom in target.domains:
            assert decs_after[dom].layer == "vpn"
            assert decs_after[dom].strategy_id == "vpn-select"

        # Healthy canary (>= 256 KB direct) confirms offload on another target.
        tw = resolve_offload_target("twitch.tv")
        res_tw = asyncio.run(mgr.execute_atomic_offload(tw, "fake_tls_auto_1", backend, st, nk, probe_fn=_good_probe, now=2000.0))
        assert res_tw["ok"] is True
        conf = mgr.evaluate_canaries(
            [{"id": "tw-1", "chains": ["direct"], "download": 300 * 1024, "upload": 0, "metadata": {"host": "video.ttvnw.net"}}],
            backend, st, nk, now=2005.0,
        )
        assert any(e.get("stage") == "confirmed" and e.get("key") == tw.key for e in conf)
    finally:
        st.close()
