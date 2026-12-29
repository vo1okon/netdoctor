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
            assert by_dom[dom].pinned is False
            assert by_dom[dom].status == "offloaded"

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
        assert sb_cfg["dns"]["strategy"] == "ipv4_only"
        doh_rules = [r for r in sb_cfg["dns"]["rules"] if r.get("server") == "dns-doh"]
        assert doh_rules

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
            assert decs_after[dom].pinned is False
            assert decs_after[dom].status == "active"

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


def test_staging_before_probe_and_restore_on_all_fail(tmp_path: Path) -> None:
    from netdoctor.config_gen import update_dpi_routes_atomic

    st = Storage(tmp_path / "stage.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        cfg_dir = tmp_path / "configs"
        update_dpi_routes_atomic(cfg_dir, {"existing.example": 2})

        class _StagingBackend(_FakeBackend):
            def __init__(self) -> None:
                super().__init__()
                self.configs_dir = cfg_dir
                self._dpi_palette_index = {
                    "strat_a": 2,
                    "strat_b": 3,
                }
                self.staged_history: list[tuple[list[str], str]] = []
                self.restored_count = 0

            def stage_dpi_routes_temporary(self, domains, strategy_id, *, storage=None, net_key=None):
                doms = list(domains)
                self.staged_history.append((doms, strategy_id))
                slot = self._dpi_palette_index[strategy_id]
                prev_raw = (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii")
                prev_map = {
                    ln.split("\t")[0]: int(ln.split("\t")[1])
                    for ln in prev_raw.splitlines()
                    if "\t" in ln
                }
                merged = {**prev_map, **{d: slot for d in doms}}
                update_dpi_routes_atomic(cfg_dir, merged)
                return {"ok": True, "prev_routes": prev_map, "had_tsv": True, "strategy_id": strategy_id, "slot": slot}

            def restore_dpi_routes_snapshot(self, snapshot):
                self.restored_count += 1
                update_dpi_routes_atomic(cfg_dir, dict(snapshot["prev_routes"]))
                return True

        backend = _StagingBackend()
        target = resolve_offload_target("rare-cinema.example")
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0, rollback_cooldown_sec=3600.0)
        seen_during_probe: list[tuple[str, str]] = []

        async def _fail_probe(host: str, *, target=None, strategy_id=None, **kw):
            tsv_text = (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii")
            seen_during_probe.append((strategy_id, tsv_text))
            return {"ok": False, "stage": "timeout", "error": "timed out"}

        res = asyncio.run(
            mgr.execute_atomic_offload(target, "strat_a", backend, st, nk, probe_fn=_fail_probe, now=500.0)
        )
        assert res["ok"] is False
        assert res["stage"] == "probe_failed"
        # Candidate strategy MUST be written into dpi_routes.tsv BEFORE probe runs.
        assert seen_during_probe
        assert any("rare-cinema.example\t2" in txt for sid, txt in seen_during_probe if sid == "strat_a")
        assert any("rare-cinema.example\t3" in txt for sid, txt in seen_during_probe if sid == "strat_b")
        # All failed -> temporary entries removed, original dpi_routes.tsv restored, cooldown set.
        assert backend.restored_count == 1
        final_tsv = (cfg_dir / "dpi_routes.tsv").read_text(encoding="ascii").strip()
        assert final_tsv == "existing.example\t2"
        assert mgr.is_on_cooldown(target.key, now=501.0) is True
        assert backend.sync_count == 0
    finally:
        st.close()


def test_two_phase_probe_googlevideo_404_phase_a_and_youtube_payload_phase_b() -> None:
    from netdoctor.probes import probe_dpi_two_phase, select_two_phase_probe_hosts

    yt = resolve_offload_target("rr3---sn-4g5e6nze.googlevideo.com")
    stream_h, payload_h = select_two_phase_probe_hosts(
        yt, ["accounts.youtube.com", "rr2---sn-2ohpa5-5c.googlevideo.com"]
    )
    assert stream_h is None
    assert payload_h == "www.youtube.com"

    local_ggc = "rr2---sn-8ph2xajvh-n8vs.googlevideo.com"
    disc_calls: list[str] = []

    async def _fake_discover(url: str, rx: str, *, timeout: float = 4.0) -> str | None:
        disc_calls.append(url)
        return local_ggc

    # Case 1: www.youtube.com returns 200 + >=128KB (Phase 1 ok), local GGC returns HTTP 404 (Phase 2 ok).
    async def _open_ok(host: str, ip: str, timeout: float):
        if host.endswith(".googlevideo.com"):
            assert host == local_ggc
            return _FakeReader([b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"]), _FakeWriter()
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n"
        return _FakeReader([head, b"y" * 70000, b"z" * 70000]), _FakeWriter()

    r_ok = asyncio.run(
        probe_dpi_two_phase(
            yt,
            recent_hosts=["accounts.youtube.com", "rr2---sn-2ohpa5-5c.googlevideo.com"],
            min_bytes=131072,
            min_kbps=10.0,
            discover_fn=_fake_discover,
            open_conn_fn=_open_ok,
        )
    )
    assert r_ok["ok"] is True
    assert r_ok["phase"] == "ok"
    assert r_ok["payload_host"] == "www.youtube.com"
    assert r_ok["stream_host"] == local_ggc
    assert r_ok["discovered_stream_host"] == local_ggc
    assert r_ok["phase_2"]["ok"] is True
    assert r_ok["phase_2"]["status_code"] == 404
    assert r_ok["phase_2"]["stage"] == "sni_ok"
    assert r_ok["bytes_read"] >= 131072
    assert len(disc_calls) == 1

    # Case 2: www.youtube.com returns HTTP 404 even with big body -> Phase 1 rejects before discovery.
    async def _open_bad_phase_1(host: str, ip: str, timeout: float):
        head = b"HTTP/1.1 404 Not Found\r\nContent-Length: 200000\r\n\r\n"
        return _FakeReader([head, b"y" * 140000]), _FakeWriter()

    r_bad = asyncio.run(
        probe_dpi_two_phase(
            yt,
            recent_hosts=["accounts.youtube.com", "rr2---sn-2ohpa5-5c.googlevideo.com"],
            min_bytes=131072,
            min_kbps=10.0,
            discover_fn=_fake_discover,
            open_conn_fn=_open_bad_phase_1,
        )
    )
    assert r_bad["ok"] is False
    assert r_bad["phase"] == "phase_1_payload"
    assert r_bad["stage"] == "http_404"
    assert len(disc_calls) == 1  # Not called when Phase 1 fails.


def test_offload_respects_manual_vpn_and_direct_pins(tmp_path: Path) -> None:
    st = Storage(tmp_path / "pin.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        target = resolve_offload_target("youtube.com")
        st.save_decision(
            Decision(
                network_key=nk,
                domain="youtube.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
                pinned=True,
            )
        )
        backend = _FakeBackend()
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0)
        called = []

        async def _probe(host: str, **kw):
            called.append(host)
            return {"ok": True}

        res = asyncio.run(mgr.execute_atomic_offload(target, "strat_a", backend, st, nk, probe_fn=_probe, now=100.0))
        assert res["ok"] is False
        assert res["stage"] == "pinned_skip"
        assert called == []
        assert backend.call_order == []
    finally:
        st.close()


def test_updater_check_falls_back_to_releases_latest_redirect(tmp_path: Path) -> None:
    import httpx
    from netdoctor.updater import GITHUB_RELEASES_API, GITHUB_RELEASES_LATEST_PAGE, check_for_updates

    async def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == GITHUB_RELEASES_API:
            return httpx.Response(403, json={"message": "API rate limit exceeded"})
        if str(request.url) == GITHUB_RELEASES_LATEST_PAGE:
            return httpx.Response(
                302,
                headers={"location": "https://github.com/vo1okon/netdoctor/releases/tag/v0.5.9"},
            )
        raise AssertionError(f"Unexpected URL: {request.url}")

    async def _run() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as cli:
            return await check_for_updates(current_version="0.5.5", force=True, client=cli)

    res = asyncio.run(_run())
    assert res["ok"] is True
    assert res["latest_version"] == "0.5.9"
    assert res["release_tag"] == "v0.5.9"
    assert res["update_available"] is True
    assert res["download_url"] == "https://github.com/vo1okon/netdoctor/archive/refs/tags/v0.5.9.zip"


def test_cleanup_orphaned_skips_cmdline_for_unrelated_processes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import netdoctor.supervisor as sup_mod

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    unrelated_cmdline_calls: list[str] = []

    class _FakeProc:
        def __init__(self, pid: int, name: str, exe: str = "", cmd: list[str] | None = None) -> None:
            self.pid = pid
            self.info = {"pid": pid, "name": name}
            self._exe = exe
            self._cmd = cmd or []

        def exe(self) -> str:
            if self.info["name"].lower() in ("chrome.exe", "svchost.exe"):
                unrelated_cmdline_calls.append(f"exe:{self.info['name']}")
            return self._exe

        def cmdline(self) -> list[str]:
            if self.info["name"].lower() in ("chrome.exe", "svchost.exe"):
                unrelated_cmdline_calls.append(f"cmd:{self.info['name']}")
            return self._cmd

        def terminate(self) -> None:
            pass

    target_exe = str((bin_dir / "sing-box.exe").resolve())
    fake_procs = [
        _FakeProc(101, "chrome.exe", r"C:\Program Files\Chrome\chrome.exe", ["chrome.exe"]),
        _FakeProc(102, "svchost.exe", r"C:\Windows\System32\svchost.exe", ["svchost.exe"]),
        _FakeProc(103, "sing-box.exe", target_exe, [target_exe, "run"]),
    ]
    monkeypatch.setattr(sup_mod.psutil, "process_iter", lambda attrs: fake_procs)
    monkeypatch.setattr(sup_mod, "terminate_process_tree", lambda pid, **kw: True)
    cleaned = sup_mod.cleanup_orphaned_service_processes(bin_dir)
    assert cleaned == ["sing-box"]
    assert unrelated_cmdline_calls == []


def test_v057_default_stage_reload_delay_exceeds_lua_1s_throttle() -> None:
    mgr = VpnToDpiOffloadManager()
    assert mgr.stage_reload_delay_sec >= 1.1


def test_v057_collect_candidates_pulls_active_tsv_strategies(tmp_path: Path) -> None:
    from netdoctor.config_gen import update_dpi_routes_atomic

    st = Storage(tmp_path / "cand.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        cfg_dir = tmp_path / "configs"
        update_dpi_routes_atomic(
            cfg_dir,
            {
                "accounts.youtube.com": 3,
                "i.ytimg.com": 3,
                "example.com": 1,
                "other.org": 4,
            },
        )

        class _PaletteBackend:
            configs_dir = cfg_dir
            _dpi_palette_index = {
                "pass": 1,
                "tls_alpha": 2,
                "tls_alt13_1104_sochi_hostfakesplit": 3,
                "tls_beta_fakedsplit": 4,
                "tls_gamma_multidisorder": 5,
                "tls_delta_seqovl": 6,
                "tls_eps": 7,
                "tls_zeta": 8,
                "tls_eta": 9,
                "tls_theta": 10,
                "tls_iota": 11,
            }

        mgr = VpnToDpiOffloadManager()
        target = resolve_offload_target("youtube.com")
        cands = mgr.collect_candidate_strategies(target, None, _PaletteBackend(), st, nk)
        assert cands[0] == "tls_alt13_1104_sochi_hostfakesplit"
        assert len(cands) == 8
        assert len(cands) == len(set(cands))
        assert all(c not in ("pass", "1", "none", "") for c in cands)
    finally:
        st.close()


def test_v057_connectivity_tests_use_valid_probe_urls_for_headless_cdns(tmp_path: Path) -> None:
    from netdoctor.core.engine import NetdoctorEngine

    engine = NetdoctorEngine(
        db_path=tmp_path / "conn.db",
        configs_dir=tmp_path / "cfg",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    seen: list[tuple[str, str]] = []

    async def _fake_probe(dom: str, *, url: str = "", service_group: str = "", proxy_url=None, timeout: float = 3.5):
        seen.append((dom, url))
        return {
            "domain": dom,
            "service_group": service_group,
            "url": url,
            "ok": True,
            "status_code": 200,
            "latency_ms": 42.0,
            "stage": "https",
            "error": "",
        }

    res = engine.run_connectivity_tests(
        domains=["googlevideo.com", "ytimg.com"],
        include_key_services=False,
        probe_fn=_fake_probe,
    )
    assert ("googlevideo.com", "https://googlevideo.com/") in seen
    assert ("ytimg.com", "https://i.ytimg.com/") in seen
    by_dom = {r["domain"]: r for r in res["results"]}
    assert by_dom["googlevideo.com"]["probe_host"] == "googlevideo.com"
    assert by_dom["ytimg.com"]["probe_host"] == "i.ytimg.com"


def test_v058_discover_local_stream_host_gzip_and_chunked() -> None:
    import gzip
    from netdoctor.probes import discover_local_stream_host

    yt = resolve_offload_target("youtube.com")
    assert yt.payload_probe_host == "www.youtube.com"
    assert yt.stream_discovery_url == "https://www.youtube.com/watch?v=jNQXAC9IVRw"
    assert yt.stream_probe_path == "/generate_204"
    assert yt.stream_host_regex

    html = (
        '<html><script>var u="https://rr2---sn-8ph2xajvh-n8vs.googlevideo.com/videoplayback?expire=1";</script></html>'
    ).encode("utf-8")
    gz = gzip.compress(html)
    mid = len(gz) // 2
    chunk1, chunk2 = gz[:mid], gz[mid:]
    wire = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Encoding: gzip\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        + f"{len(chunk1):x}\r\n".encode("ascii")
        + chunk1
        + b"\r\n"
        + f"{len(chunk2):x}\r\n".encode("ascii")
        + chunk2
        + b"\r\n0\r\n\r\n"
    )

    async def _open_gz(host: str, ip: str, timeout: float):
        return _FakeReader([wire[:40], wire[40:100], wire[100:]]), _FakeWriter()

    found = asyncio.run(
        discover_local_stream_host(
            yt.stream_discovery_url,
            yt.stream_host_regex,
            ip="142.250.74.78",
            open_conn_fn=_open_gz,
        )
    )
    assert found == "rr2---sn-8ph2xajvh-n8vs.googlevideo.com"


def test_v058_offload_caches_local_shard_and_rejects_phase2_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import netdoctor.orchestrators as orch_mod
    from netdoctor.config_gen import update_dpi_routes_atomic

    st = Storage(tmp_path / "v058.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        cfg_dir = tmp_path / "configs"
        update_dpi_routes_atomic(cfg_dir, {"existing.example": 3})

        class _StageBackend(_FakeBackend):
            configs_dir = cfg_dir
            _dpi_palette_index = {
                "strat_bad_ggc": 3,
                "strat_good_ggc": 2,
            }

            def __init__(self) -> None:
                super().__init__()
                self.current_strat = ""

            def stage_dpi_routes_temporary(self, domains, strategy_id, *, storage=None, net_key=None):
                self.current_strat = strategy_id
                return {"ok": True, "prev_routes": {"existing.example": 3}, "had_tsv": True, "strategy_id": strategy_id, "slot": self._dpi_palette_index[strategy_id]}

            def restore_dpi_routes_snapshot(self, snapshot):
                return True

        backend = _StageBackend()
        target = resolve_offload_target("youtube.com")
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0)
        mgr.record_vpn_connections(
            [
                {"id": "c1", "chains": ["DE-1", "vpn-select"], "download": 1024, "upload": 0, "metadata": {"host": "accounts.youtube.com"}},
                {"id": "c2", "chains": ["DE-1", "vpn-select"], "download": 1024, "upload": 0, "metadata": {"host": "rr2---sn-2ohpa5-5c.googlevideo.com"}},
            ],
            now=100.0,
        )

        local_ggc = "rr2---sn-8ph2xajvh-n8vs.googlevideo.com"
        disc_calls: list[str] = []
        probe_log: list[tuple[str, str | None, str]] = []

        async def _fake_discover(url: str, rx: str, *, timeout: float = 4.0) -> str | None:
            disc_calls.append(url)
            return local_ggc

        async def _fake_two_phase(tgt, *, recent_hosts=(), min_bytes=131072, cached_stream_host=None, discover_fn=None, **kw):
            sid = backend.current_strat
            discovered = None
            sh = cached_stream_host
            if not sh and discover_fn is not None:
                sh = await discover_fn(tgt.stream_discovery_url, tgt.stream_host_regex, timeout=4.0)
                discovered = sh
            probe_log.append((sid, sh, tgt.payload_probe_host))
            # First candidate passes www.youtube.com (Phase 1) but fails local GGC (Phase 2).
            if sid == "strat_bad_ggc":
                return {
                    "ok": False,
                    "phase": "phase_2_stream",
                    "stage": "timeout",
                    "stream_host": sh,
                    "payload_host": tgt.payload_probe_host,
                    "discovered_stream_host": discovered,
                }
            # Second candidate passes both phases using cached local GGC.
            return {
                "ok": True,
                "phase": "ok",
                "bytes_read": 150000,
                "stream_host": sh,
                "payload_host": tgt.payload_probe_host,
                "discovered_stream_host": discovered,
            }

        monkeypatch.setattr(orch_mod, "probe_dpi_two_phase", _fake_two_phase)

        res = asyncio.run(
            mgr.execute_atomic_offload(
                target,
                "strat_bad_ggc",
                backend,
                st,
                nk,
                discover_fn=_fake_discover,
                now=100.0,
            )
        )
        assert res["ok"] is True
        assert res["strategy_id"] == "strat_good_ggc"
        assert len(disc_calls) == 1  # Discovered once and cached for second candidate!
        assert probe_log == [
            ("strat_bad_ggc", local_ggc, "www.youtube.com"),
            ("strat_good_ggc", local_ggc, "www.youtube.com"),
        ]
        assert mgr.get_cached_local_stream_host(target.key, now=1000.0) == local_ggc
        # Cache cleared on network change.
        mgr.reset_network_state("other:net:key")
        assert mgr.get_cached_local_stream_host(target.key, now=1000.0) is None
    finally:
        st.close()


def test_v058_collect_candidates_guarantees_proven_video_strategies(tmp_path: Path) -> None:
    from netdoctor.core.services import get_strategy_family
    from netdoctor.core.strategy_ranker import StrategyRanker

    st = Storage(tmp_path / "proven.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        ranker = StrategyRanker(st)
        yt_family = get_strategy_family("youtube.com")
        for sid in (
            "tls_alt12_1104_sferum_seqovl",
            "tls_fake_tls_auto_alt2_1103",
            "tls_alt1_199_fake_fakedsplit",
            "tls_multidisorder_seqovl",
        ):
            ranker.record_outcome(nk, yt_family, sid, True, ttfb_ms=80.0)

        class _PaletteBackend:
            configs_dir = tmp_path / "cfg"
            _dpi_palette_index = {
                "pass": 1,
                "tls_alt12_1104_sferum_seqovl": 2,
                "tls_other_1": 3,
                "tls_other_2": 4,
                "tls_other_3": 5,
                "tls_other_4": 6,
                "tls_other_5": 7,
                "tls_fake_tls_auto_alt2_1103": 8,
                "tls_other_6": 9,
                "tls_alt1_199_fake_fakedsplit": 26,
                "tls_multidisorder_seqovl": 33,
            }

        mgr = VpnToDpiOffloadManager()
        target = resolve_offload_target("youtube.com")
        cands = mgr.collect_candidate_strategies(target, None, _PaletteBackend(), st, nk, max_candidates=8)
        assert len(cands) == 8
        for expected in (
            "tls_alt12_1104_sferum_seqovl",
            "tls_fake_tls_auto_alt2_1103",
            "tls_alt1_199_fake_fakedsplit",
            "tls_multidisorder_seqovl",
        ):
            assert expected in cands
    finally:
        st.close()


# ---- v0.5.9 regression tests ----

def test_v059_offloaded_status_isolation_and_pin_log_throttle(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    import logging

    decs = [
        # Old unpinned dpi_only decision MUST stay out of rs-direct in vpn_first.
        Decision(network_key="k", domain="rutracker.org", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="active", pinned=False),
        Decision(network_key="k", domain="rbxcdn.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="active", pinned=False),
        # Explicitly offloaded decision (pinned=False, status="offloaded") MUST enter rs-direct & rs-doh.
        Decision(network_key="k", domain="youtube.com", protocol=Protocol.TLS, layer="dpi", strategy_id="tls_alt12_1104_sferum_seqovl", status="offloaded", pinned=False),
        # Never-offload cluster marked offloaded MUST still stay out of rs-direct.
        Decision(network_key="k", domain="spotify.com", protocol=Protocol.TLS, layer="dpi", strategy_id="s1", status="offloaded", pinned=False),
    ]
    payload = build_singbox_rulesets_payload(decs, has_usable_vpn=True, routing_mode="vpn_first")
    rs_direct = set(payload["rs-direct"][0]["domain_suffix"])
    rs_doh = set(payload["rs-doh"][0]["domain_suffix"])
    assert "youtube.com" in rs_direct
    assert "youtube.com" in rs_doh
    assert "rutracker.org" not in rs_direct
    assert "rbxcdn.com" not in rs_direct
    assert "spotify.com" not in rs_direct

    # Throttle manual-pin skip log to once per 5 minutes per target.key.
    st = Storage(tmp_path / "throttle.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.save_decision(
            Decision(network_key=nk, domain="youtube.com", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select", pinned=True)
        )
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0)
        target = resolve_offload_target("youtube.com")
        backend = _FakeBackend()

        with caplog.at_level(logging.INFO, logger="netdoctor.orchestrators"):
            asyncio.run(mgr.execute_atomic_offload(target, "s1", backend, st, nk, now=1000.0))
            asyncio.run(mgr.execute_atomic_offload(target, "s1", backend, st, nk, now=1015.0))
            asyncio.run(mgr.execute_atomic_offload(target, "s1", backend, st, nk, now=1299.0))
            asyncio.run(mgr.execute_atomic_offload(target, "s1", backend, st, nk, now=1305.0))
        skip_logs = [r for r in caplog.records if "skipped (manual pin)" in r.message]
        assert len(skip_logs) == 2
    finally:
        st.close()


def test_v059_find_best_bypass_never_auto_pins_and_keeps_spotify_cluster(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from netdoctor.core.engine import NetdoctorEngine

    # Spotify cluster contains spotifycdn.com and has offload_policy=never.
    sp = resolve_offload_target("spotifycdn.com")
    assert sp.policy == "never"
    assert sp.key == "cluster:spotify"
    assert resolve_offload_target("audio-ak-spotify-com.akamaized.net").key == "cluster:spotify"

    eng = NetdoctorEngine(
        db_path=tmp_path / "fb.db",
        configs_dir=tmp_path / "cfg",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.save_decision(Decision(network_key=nk, domain="scdn.co", protocol=Protocol.TLS, layer="direct", status="active", pinned=False))
        st.save_subscription("sub1", "https://sub.example.com/list", [_plain_vless_node().model_dump(mode="json")])
    finally:
        st.close()

    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "sync_rulesets_live", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "apply_dpi_route_hot_reload", lambda *a, **kw: {"ok": True, "hot_reloaded": False})

    # 1) Standalone domain with direct ok -> NOT auto-pinned even in interactive budget.
    res_direct = eng.find_best_bypass_for_domain(
        "mobalytics.gg",
        budget="interactive",
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": True, "latency_ms": 20.0},
    )
    assert res_direct["ok"] is True
    assert res_direct["winner"]["layer"] == "direct"
    st = Storage(eng.db_path)
    try:
        mob = next(d for d in st.get_decisions(nk, active_only=True) if d.domain == "mobalytics.gg")
        assert mob.pinned is False
    finally:
        st.close()

    # 2) spotifycdn.com MUST NOT pick direct and MUST sync unpinned direct peer scdn.co to vpn.
    res_sp = eng.find_best_bypass_for_domain(
        "spotifycdn.com",
        budget="interactive",
        dns_roll_fn=lambda d, k: None,
        probe_fn=lambda dom, proxy_url=None, timeout=3.0: {"ok": proxy_url is not None, "latency_ms": 55.0},
    )
    assert res_sp["ok"] is True
    assert res_sp["winner"]["layer"] == "vpn"
    st = Storage(eng.db_path)
    try:
        decs = {d.domain: d for d in st.get_decisions(nk, active_only=True)}
        assert decs["spotifycdn.com"].layer == "vpn"
        assert decs["spotifycdn.com"].pinned is False
        assert decs["scdn.co"].layer == "vpn"
        assert decs["scdn.co"].pinned is False
    finally:
        st.close()


def test_v059_singbox_apps_direct_above_quic_and_declarative_spotify_4070(tmp_path: Path) -> None:
    from netdoctor.core.services import get_cluster_raw_tcp_rules

    raw_rules = get_cluster_raw_tcp_rules()
    assert any(r["id"] == "spotify" and "Spotify.exe" in r["process_names"] and 4070 in r["raw_tcp_ports"] for r in raw_rules)

    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[_plain_vless_node()],
        output_path=tmp_path / "sb.json",
        ruleset_dir=tmp_path / "rules",
        routing_mode="vpn_first",
        enable_tun=True,
    )
    rules = cfg["route"]["rules"]
    i_apps_dir = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-apps-direct"])
    i_quic_rej = next(i for i, r in enumerate(rules) if r.get("rule_set") == ["rs-quic-reject"])
    i_sp_4070 = next(
        i for i, r in enumerate(rules)
        if r.get("process_name") == ["Spotify.exe"] and r.get("port") == [4070] and r.get("network") == "tcp" and r.get("outbound") == "vpn-select"
    )
    assert i_quic_rej < i_apps_dir < i_sp_4070

    # When spotify.com is explicitly pinned in rs-direct, the :4070 rule MUST NOT be emitted.
    cfg_dir = generate_singbox_config(
        decisions=[
            Decision(network_key="k", domain="spotify.com", protocol=Protocol.TLS, layer="direct", status="active", pinned=True),
        ],
        vpn_nodes=[_plain_vless_node()],
        output_path=tmp_path / "sb_dir.json",
        ruleset_dir=tmp_path / "rules_dir",
        routing_mode="vpn_first",
        enable_tun=True,
    )
    assert not any(
        r.get("process_name") == ["Spotify.exe"] and r.get("port") == [4070]
        for r in cfg_dir["route"]["rules"]
    )


def test_v059_youtube_discovery_fail_closed_and_proven_strategies_first(tmp_path: Path) -> None:
    from netdoctor.probes import probe_dpi_two_phase

    yt = resolve_offload_target("youtube.com")
    disc_attempts = 0

    async def _empty_discover(url: str, rx: str, *, timeout: float = 6.0) -> str | None:
        nonlocal disc_attempts
        disc_attempts += 1
        return None

    async def _open_ok_p1(host: str, ip: str, timeout: float):
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n"
        return _FakeReader([head, b"y" * 140000]), _FakeWriter()

    res = asyncio.run(
        probe_dpi_two_phase(
            yt,
            min_bytes=131072,
            min_kbps=10.0,
            discover_fn=_empty_discover,
            open_conn_fn=_open_ok_p1,
        )
    )
    assert res["ok"] is False
    assert res["stage"] == "discovery_failed"
    assert res["phase"] == "phase_2_discovery"
    assert res["phase1_ms"] is not None
    assert res["phase2_ms"] is None
    assert disc_attempts == 2  # initial + 1 fast retry

    st = Storage(tmp_path / "rank.db")
    try:
        from netdoctor.core.services import get_strategy_family
        from netdoctor.core.strategy_ranker import StrategyRanker

        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        ranker = StrategyRanker(st)
        yt_family = get_strategy_family("youtube.com")
        for sid, wins, ttfb in (
            ("tls_alt12_1104_sferum_seqovl", 6, 60.0),
            ("tls_fake_tls_auto_alt2_1103", 5, 70.0),
            ("tls_alt1_199_fake_fakedsplit", 4, 80.0),
            ("tls_multidisorder_seqovl", 3, 90.0),
        ):
            for _ in range(wins):
                ranker.record_outcome(nk, yt_family, sid, True, ttfb_ms=ttfb)
        ranker.record_outcome(nk, yt_family, "tls_rostelecom_multidisorder", False)

        class _RankBackend:
            configs_dir = tmp_path / "cfg"
            _dpi_palette_index = {
                "pass": 1,
                "tls_rostelecom_multidisorder": 21,
                "tls_alt12_1104_sferum_seqovl": 2,
                "tls_fake_tls_auto_alt2_1103": 8,
                "tls_alt1_199_fake_fakedsplit": 26,
                "tls_multidisorder_seqovl": 33,
            }

        mgr = VpnToDpiOffloadManager()
        cands = mgr.collect_candidate_strategies(yt, "tls_rostelecom_multidisorder", _RankBackend(), st, nk, max_candidates=8)
        assert cands[:4] == [
            "tls_alt12_1104_sferum_seqovl",
            "tls_fake_tls_auto_alt2_1103",
            "tls_alt1_199_fake_fakedsplit",
            "tls_multidisorder_seqovl",
        ]
        assert cands.index("tls_rostelecom_multidisorder") >= 4
    finally:
        st.close()


@pytest.mark.parametrize(
    "probe_result",
    [
        {"ok": False, "stage": "http_404", "error": "bad_status_404"},
        {"ok": False, "stage": "http_403", "error": "bad_status_403"},
        {"ok": False, "stage": "tls", "error": "SSLCertVerificationError: cert mismatch"},
        {"ok": False, "stage": "http_302", "error": "insufficient_response"},
    ],
)
def test_v059_cdn_early_exit_after_first_candidate(tmp_path: Path, probe_result: dict[str, Any]) -> None:
    st = Storage(tmp_path / "early.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        target = resolve_offload_target("cdn.userplay.live")
        assert target.payload_probe_host is None
        mgr = VpnToDpiOffloadManager(stage_reload_delay_sec=0.0, rollback_cooldown_sec=300.0)
        calls: list[str] = []

        async def _probe(host: str, *, target=None, strategy_id=None, **kw):
            calls.append(str(strategy_id))
            return dict(probe_result)

        class _MultiBackend(_FakeBackend):
            configs_dir = tmp_path / "cfg"
            _dpi_palette_index = {f"strat_{i}": i + 2 for i in range(6)}

        res = asyncio.run(mgr.execute_atomic_offload(target, "strat_0", _MultiBackend(), st, nk, probe_fn=_probe, now=100.0))
        assert res["ok"] is False
        assert len(calls) == 1
        assert len(res["tried_strategies"]) == 1
        assert mgr.is_on_cooldown(target.key, now=100.0 + 3500.0) is True
        assert mgr.is_on_cooldown(target.key, now=100.0 + 3700.0) is False
    finally:
        st.close()


def test_v059_vpn_infra_filter_probe_host_vpn_select_and_app_dedup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from netdoctor.core.app_graph import AppGraphIndexer
    from netdoctor.core.engine import NetdoctorEngine
    from netdoctor.self_exclusion import collect_vpn_infrastructure_domains

    reality_node = {
        "tag": "R-1",
        "protocol": "vless",
        "server": "edge.your-durev.com",
        "server_port": 443,
        "enabled": True,
        "raw_outbound": {
            "type": "vless",
            "server": "edge.your-durev.com",
            "tls": {"enabled": True, "server_name": "www.microsoft.com", "reality": {"enabled": True, "public_key": "abc"}},
        },
    }
    tls_node = {
        "tag": "T-1",
        "protocol": "trojan",
        "server": "198.51.100.77",
        "server_port": 443,
        "enabled": True,
        "raw_outbound": {
            "type": "trojan",
            "server": "198.51.100.77",
            "tls": {"enabled": True, "server_name": "panel.myvpn.example"},
        },
    }
    infra = collect_vpn_infrastructure_domains([reality_node, tls_node], [{"url_or_uri": "https://sub.your-durev.com/api"}])
    assert "edge.your-durev.com" in infra
    assert "sub.your-durev.com" in infra
    assert "panel.myvpn.example" in infra
    assert "www.microsoft.com" not in infra  # Reality camouflage SNI must NOT be excluded.

    eng = NetdoctorEngine(
        db_path=tmp_path / "infra.db",
        configs_dir=tmp_path / "cfg",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    st = Storage(eng.db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        st.save_subscription("s1", "https://sub.your-durev.com/api", [reality_node])
        st.save_decision(Decision(network_key=nk, domain="your-durev.com", protocol=Protocol.TLS, layer="direct", status="active"))
        st.save_decision(
            Decision(
                network_key=nk,
                domain="spotifycdn.com",
                probe_host="blend-playlist-covers.spotifycdn.com",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
                status="active",
            )
        )
    finally:
        st.close()

    rows = eng.get_domain_rows()
    assert all("your-durev.com" not in r["domain"] for r in rows)

    seen_urls: list[tuple[str, str]] = []

    async def _fake_probe(dom: str, *, url: str = "", service_group: str = "", proxy_url=None, timeout: float = 3.5):
        seen_urls.append((dom, url))
        return {"domain": dom, "url": url, "ok": True, "status_code": 200, "latency_ms": 12.0, "stage": "https", "error": ""}

    eng.run_connectivity_tests(
        domains=["your-durev.com", "spotifycdn.com"],
        include_key_services=False,
        probe_fn=_fake_probe,
    )
    assert seen_urls == [("spotifycdn.com", "https://blend-playlist-covers.spotifycdn.com/")]

    monkeypatch.setattr(eng, "trigger_apply_configs", lambda *a, **kw: {"ok": True})
    monkeypatch.setattr(eng, "_reload_running_services", lambda *a, **kw: {"ok": True})
    pinned = eng.pin_domain_strategy("example.org", "tls", "vpn", None, pinned=True)
    assert pinned["strategy_id"] == "vpn-select"

    # Deduplicate duplicate spotify.exe cards preserving publisher, raw sockets, domains, and highest route_mode.
    st_ag = Storage(tmp_path / "ag.db")
    try:
        ag = AppGraphIndexer()
        st_ag.upsert_app(r"C:\Users\A\AppData\Roaming\Spotify\Spotify.exe", publisher="Spotify AB", has_raw_sockets=True, route_mode="direct")
        st_ag.upsert_app_domain(r"C:\Users\A\AppData\Roaming\Spotify\Spotify.exe", "spotify.com")
        st_ag.upsert_app(r"C:\Program Files\Spotify\spotify.exe", publisher="", has_raw_sockets=False, route_mode="auto")
        groups = ag.list_app_groups(st_ag)
        sp_groups = [g for g in groups if g["root_name"].lower() == "spotify.exe"]
        assert len(sp_groups) == 1
        assert sp_groups[0]["publisher"] == "Spotify AB"
        assert sp_groups[0]["has_raw_sockets"] is True
        assert "spotify.com" in sp_groups[0]["domains"]
        assert sp_groups[0]["route_mode"] == "direct"
    finally:
        st_ag.close()


# ---- v0.5.10 regression tests ----

def test_v0510_discord_declarative_profile_and_cf_candidate_ranking(tmp_path: Path) -> None:
    from netdoctor.probes import select_two_phase_probe_hosts

    dc = resolve_offload_target("discord.com")
    assert dc.policy == "atomic_cluster"
    assert dc.key == "cluster:discord"
    assert dc.payload_probe_host == "discord.com"
    assert dc.payload_probe_path == "/"
    assert dc.secondary_probe_hosts == ("gateway.discord.gg", "cdn.discordapp.com")
    assert dc.canary_idle_probe_confirm is True

    # Even with noisy recent_hosts, payload_probe_host stays "discord.com".
    assert select_probe_host_for_target(dc, ["stable.dl2.discordapp.net"]) == "discord.com"
    stream_h, payload_h = select_two_phase_probe_hosts(dc, ["stable.dl2.discordapp.net"])
    assert stream_h is None
    assert payload_h == "discord.com"

    # Per-family ranked Cloudflare TLS strategies stay at top instead of unranked video strategies.
    st = Storage(tmp_path / "dc_rank.db")
    try:
        from netdoctor.core.services import get_strategy_family
        from netdoctor.core.strategy_ranker import StrategyRanker

        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        ranker = StrategyRanker(st)
        dc_family = get_strategy_family("discord.com")
        for sid, wins, ttfb in (
            ("tls_hostfakesplit_ozon", 8, 50.0),
            ("tls_alt1_199_fake_fakedsplit", 6, 60.0),
            ("tls_alt12_1104_sferum_seqovl", 4, 70.0),
            ("tls_fakedsplit_vk_kyber", 3, 80.0),
            ("tls_alt13_1104_sochi_hostfakesplit", 2, 90.0),
        ):
            for _ in range(wins):
                ranker.record_outcome(nk, dc_family, sid, True, ttfb_ms=ttfb)
        ranker.record_outcome(nk, dc_family, "tls_rostelecom_multidisorder", False)

        class _CfBackend:
            configs_dir = tmp_path / "cfg"
            _dpi_palette_index = {
                "pass": 1,
                "tls_rostelecom_multidisorder": 26,
                "tls_multidisorder_seqovl": 33,
                "tls_fake_tls_auto_alt2_1103": 8,
                "tls_other_1": 20,
                "tls_other_2": 21,
                "tls_other_3": 22,
                "tls_other_4": 23,
                "tls_hostfakesplit_ozon": 16,
                "tls_alt1_199_fake_fakedsplit": 5,
                "tls_alt12_1104_sferum_seqovl": 2,
                "tls_fakedsplit_vk_kyber": 11,
                "tls_alt13_1104_sochi_hostfakesplit": 24,
            }

        mgr = VpnToDpiOffloadManager()
        cands = mgr.collect_candidate_strategies(dc, "tls_rostelecom_multidisorder", _CfBackend(), st, nk, max_candidates=8)
        assert cands[:5] == [
            "tls_hostfakesplit_ozon",
            "tls_alt1_199_fake_fakedsplit",
            "tls_alt12_1104_sferum_seqovl",
            "tls_fakedsplit_vk_kyber",
            "tls_alt13_1104_sochi_hostfakesplit",
        ]
    finally:
        st.close()


def test_v0510_phase2_secondary_probe_hosts_accepts_4xx_and_rejects_failures() -> None:
    from netdoctor.probes import probe_dpi_two_phase

    dc = resolve_offload_target("discord.com")

    # 1) Secondary hosts returning 404/403/426 after TLS handshake pass Phase 2.
    def _make_opener(sec_outcomes: dict[str, Any]):
        async def _open(host: str, ip: str, timeout: float):
            if host == "discord.com":
                head = b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n"
                return _FakeReader([head, b"d" * 140000]), _FakeWriter()
            outcome = sec_outcomes[host]
            if isinstance(outcome, Exception):
                raise outcome
            return _FakeReader([outcome]), _FakeWriter()
        return _open

    for codes in (
        {"gateway.discord.gg": b"HTTP/1.1 404 Not Found\r\n\r\n", "cdn.discordapp.com": b"HTTP/1.1 403 Forbidden\r\n\r\n"},
        {"gateway.discord.gg": b"HTTP/1.1 426 Upgrade Required\r\n\r\n", "cdn.discordapp.com": b"HTTP/1.1 404 Not Found\r\n\r\n"},
    ):
        res_ok = asyncio.run(
            probe_dpi_two_phase(
                dc,
                recent_hosts=["stable.dl2.discordapp.net"],
                min_bytes=131072,
                min_kbps=10.0,
                open_conn_fn=_make_opener(codes),
            )
        )
        assert res_ok["ok"] is True
        assert res_ok["phase"] == "ok"
        assert res_ok["payload_host"] == "discord.com"
        assert res_ok["phase1_ms"] is not None
        assert res_ok["phase2_ms"] is not None
        assert len(res_ok["secondary_results"]) == 2
        assert all(r["ok"] is True and r["stage"] == "sni_ok" for r in res_ok["secondary_results"])

    # 2) TimeoutError, TLS reset, or HTTP 500 on any secondary host fails Phase 2.
    for bad_outcome in (
        TimeoutError("sec timeout"),
        ConnectionResetError("tls reset"),
        b"HTTP/1.1 500 Internal Server Error\r\n\r\n",
    ):
        res_fail = asyncio.run(
            probe_dpi_two_phase(
                dc,
                min_bytes=131072,
                min_kbps=10.0,
                open_conn_fn=_make_opener(
                    {"gateway.discord.gg": b"HTTP/1.1 404 Not Found\r\n\r\n", "cdn.discordapp.com": bad_outcome}
                ),
            )
        )
        assert res_fail["ok"] is False
        assert res_fail["phase"] == "phase_2_secondary"
        assert res_fail["stream_host"] == "cdn.discordapp.com"
        assert res_fail["phase2_ms"] is not None


def test_v0510_canary_idle_probe_confirm_and_rollback(tmp_path: Path) -> None:
    st = Storage(tmp_path / "idle_canary.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
        dc = resolve_offload_target("discord.com")
        backend = _FakeBackend()
        mgr = VpnToDpiOffloadManager(canary_window_sec=28.0, canary_confirm_bytes=256 * 1024, rollback_cooldown_sec=3600.0)

        async def _good_offload_probe(host: str, **kw):
            return {"ok": True, "bytes_read": 140000, "kbps": 4000.0}

        # Case 1: 0 bytes in canary window + control probe ok=True -> confirmed (idle_probe), stays offloaded.
        res1 = asyncio.run(mgr.execute_atomic_offload(dc, "tls_hostfakesplit_ozon", backend, st, nk, probe_fn=_good_offload_probe, now=1000.0))
        assert res1["ok"] is True
        probe_calls: list[str] = []

        async def _ctrl_ok(tgt):
            probe_calls.append(tgt.key)
            return {"ok": True, "phase": "ok"}

        events_ok = asyncio.run(mgr.evaluate_canaries_async([], backend, st, nk, probe_fn=_ctrl_ok, now=1030.0))
        assert probe_calls == ["cluster:discord"]
        assert any(e.get("stage") == "confirmed" and e.get("reason") == "idle_probe" and e.get("key") == "cluster:discord" for e in events_ok)
        decs_ok = {d.domain: d for d in st.get_decisions(nk, active_only=True)}
        assert decs_ok["discord.com"].layer == "dpi"
        assert decs_ok["discord.com"].status == "offloaded"

        # Case 2: 0 bytes in canary window + control probe ok=False -> rollback to vpn (pinned=False, 3600s cooldown).
        mgr2 = VpnToDpiOffloadManager(canary_window_sec=28.0, canary_confirm_bytes=256 * 1024, rollback_cooldown_sec=3600.0)
        res2 = asyncio.run(mgr2.execute_atomic_offload(dc, "tls_hostfakesplit_ozon", backend, st, nk, probe_fn=_good_offload_probe, now=2000.0))
        assert res2["ok"] is True
        probe_calls2: list[str] = []

        async def _ctrl_fail(tgt):
            probe_calls2.append(tgt.key)
            return {"ok": False, "phase": "phase_2_secondary", "stage": "timeout"}

        events_fail = asyncio.run(mgr2.evaluate_canaries_async([], backend, st, nk, probe_fn=_ctrl_fail, now=2030.0))
        assert probe_calls2 == ["cluster:discord"]
        assert any(e.get("stage") == "rolled_back" and e.get("key") == "cluster:discord" for e in events_fail)
        assert mgr2.is_on_cooldown("cluster:discord", now=2030.0 + 3500.0) is True
        assert mgr2.is_on_cooldown("cluster:discord", now=2030.0 + 3700.0) is False
        decs_fail = {d.domain: d for d in st.get_decisions(nk, active_only=True)}
        for dom in dc.domains:
            assert decs_fail[dom].layer == "vpn"
            assert decs_fail[dom].strategy_id == "vpn-select"
            assert decs_fail[dom].pinned is False
            assert decs_fail[dom].status == "active"
    finally:
        st.close()
