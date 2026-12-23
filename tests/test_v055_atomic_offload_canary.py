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
    assert ("googlevideo.com", "https://www.youtube.com/") in seen
    assert ("ytimg.com", "https://i.ytimg.com/") in seen
    by_dom = {r["domain"]: r for r in res["results"]}
    assert by_dom["googlevideo.com"]["probe_host"] == "www.youtube.com"
    assert by_dom["ytimg.com"]["probe_host"] == "i.ytimg.com"


def test_v057_override_layer_changed_auto_picks_dpi_strategy() -> None:
    from netdoctor.gui import NetdoctorGuiApp

    class _Var:
        def __init__(self, val: str = "") -> None:
            self.val = val

        def get(self) -> str:
            return self.val

        def set(self, val: str) -> None:
            self.val = val

    class _Widget:
        def __init__(self) -> None:
            self.cfg: dict[str, Any] = {}

        def configure(self, **kw: Any) -> None:
            self.cfg.update(kw)

    app = NetdoctorGuiApp.__new__(NetdoctorGuiApp)
    app.override_layer_var = _Var("dpi")
    app.override_strategy_var = _Var("vpn-select")
    app._override_layer_hint_lbl = _Widget()
    app.override_strategy_cb = _Widget()
    app.dns_catalog = []
    app.catalog = [
        {"id": "tls_first", "protocol": "tls"},
        {"id": "tls_best", "protocol": "tls"},
        {"id": "tls_cluster", "protocol": "tls"},
    ]
    app.selected_row = {"domain": "googlevideo.com", "protocol": "tls"}
    app.all_rows = [{"domain": "youtube.com", "layer": "dpi", "strategy_id": "tls_cluster"}]
    app.rows_by_iid = {}
    app.last_snapshot = {"best_tls_strategy": "tls_best"}

    # 1) Cluster DPI strategy wins over vpn-select.
    app._on_override_layer_changed()
    assert app.override_strategy_var.get() == "tls_cluster"

    # 2) Without cluster DPI peer and empty strategy -> best_tls_strategy.
    app.all_rows = []
    app.override_strategy_var.set("")
    app._on_override_layer_changed()
    assert app.override_strategy_var.get() == "tls_best"

    # 3) Without best_tls_strategy -> first valid catalog DPI strategy.
    app.last_snapshot = {}
    app.override_strategy_var.set("vpn-select")
    app._on_override_layer_changed()
    assert app.override_strategy_var.get() == "tls_first"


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
    st = Storage(tmp_path / "proven.db")
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))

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
                "tls_alt9_youtube_video": 26,
                "tls_multidisorder_seqovl": 33,
            }

        mgr = VpnToDpiOffloadManager()
        target = resolve_offload_target("youtube.com")
        cands = mgr.collect_candidate_strategies(target, None, _PaletteBackend(), st, nk, max_candidates=8)
        assert len(cands) == 8
        for expected in (
            "tls_alt12_1104_sferum_seqovl",
            "tls_fake_tls_auto_alt2_1103",
            "tls_alt9_youtube_video",
            "tls_multidisorder_seqovl",
        ):
            assert expected in cands
    finally:
        st.close()
