"""Regression tests for Stage 2: PQ TLS probe, two-phase YouTube GGC check, and per-family ranking."""

from __future__ import annotations

import struct
from pathlib import Path
from unittest.mock import AsyncMock, patch

from netdoctor.core.demotion import AdaptiveDemotionManager
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import get_domains_for_strategy_family, get_strategy_family
from netdoctor.core.strategy_ranker import StrategyRanker
from netdoctor.models import Decision, NetworkFingerprint, Protocol
from netdoctor.probes import build_padded_tls13_client_hello, parse_tls_server_hello, resolve_connectivity_probe_url
from netdoctor.selector import DEFAULT_STRATEGIES, build_parallel_dpi_waves
from netdoctor.storage import Storage


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    return NetdoctorEngine(
        db_path=str(tmp_path / "s2.db"),
        configs_dir=tmp_path / "configs",
        logs_dir=tmp_path / "logs",
        lists_dir=tmp_path / "lists",
        bin_dir=tmp_path / "bin",
    )


def test_padded_tls13_client_hello_and_server_hello_parser() -> None:
    host = "rr3---sn-test.googlevideo.com"
    hello = build_padded_tls13_client_hello(host, min_len=1650)
    assert len(hello) >= 1650
    assert hello[0] == 0x16 and hello[1:3] == b"\x03\x01"
    rec_len = struct.unpack("!H", hello[3:5])[0]
    assert rec_len == len(hello) - 5
    assert hello[5] == 0x01  # ClientHello
    assert host.encode("ascii") in hello
    # RFC 7685 padding extension (type 0x0015) must be present
    assert b"\x00\x15" in hello

    # Valid ServerHello record (0x16 0x03 0x03 len 0x02 ...)
    ok_sh, stage_sh = parse_tls_server_hello(b"\x16\x03\x03\x00\x30\x02" + b"\x00" * 47)
    assert ok_sh is True and stage_sh == "tls_pq"
    # TLS Alert (0x15) rejected
    ok_al, stage_al = parse_tls_server_hello(b"\x15\x03\x03\x00\x02\x02\x28")
    assert ok_al is False and stage_al == "tls_alert_40"
    # Empty/garbage rejected
    assert parse_tls_server_hello(b"")[0] is False
    assert parse_tls_server_hello(b"HTTP/1.1 400")[0] is False


def test_googlevideo_not_rewritten_to_youtube() -> None:
    url, host = resolve_connectivity_probe_url("googlevideo.com")
    assert "youtube.com" not in url
    assert host == "googlevideo.com"


def test_run_connectivity_tests_youtube_no_false_green_when_ggc_throttled(tmp_path: Path) -> None:
    eng = _make_engine(tmp_path)
    try:
        async def _fake_control(*args, **kwargs):
            return {
                "domain": "youtube.com",
                "service_group": "youtube",
                "url": "https://www.youtube.com/generate_204",
                "ok": True,
                "status_code": 204,
                "latency_ms": 551.0,
                "stage": "https",
                "error": "",
            }

        async def _fake_pq(*args, **kwargs):
            return {"ok": True, "hello_bytes": 1650, "latency_ms": 120.0, "stage": "tls_pq", "error": ""}

        async def _fake_disc(*args, **kwargs):
            return ("rr3---sn-demo.googlevideo.com", "/videoplayback?id=abc")

        async def _fake_shard(*args, **kwargs):
            return {
                "ok": False,
                "host": "rr3---sn-demo.googlevideo.com",
                "bytes_read": 65536,
                "sustained_kbps": 12.0,
                "stage": "throttle_ggc",
                "error": "GGC throttled (65536B, 12 KB/s)",
            }

        with (
            patch("netdoctor.core.engine.probe_domain_connectivity", side_effect=_fake_control),
            patch("netdoctor.core.engine.probe_pq_tls_handshake", side_effect=_fake_pq),
            patch("netdoctor.core.engine.discover_stream_media_target", side_effect=_fake_disc),
            patch("netdoctor.core.engine.probe_stream_shard", side_effect=_fake_shard),
        ):
            res = eng.run_connectivity_tests(domains=["youtube.com"], include_key_services=False, timeout=3.0)

        yt = next(r for r in res["results"] if r["domain"] == "youtube.com")
        assert yt["ok"] is False
        assert yt["degraded"] is True
        assert yt["stage"] == "throttle_ggc"
        assert yt["stream_shard"] == "rr3---sn-demo.googlevideo.com"
    finally:
        eng.close_storage()


def test_calibrate_dpi_only_saves_independent_per_family_winners(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)

        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs):
            fam = get_strategy_family(domain)
            pick = {
                "video": "tls_fakedsplit_vk_kyber",
                "cloudflare": "tls_hostfakesplit_ozon",
                "general": "tls_multisplit_sni",
            }[fam]
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=pick,
                ttfb_ms=55.0,
            )

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves),
            patch.object(eng, "trigger_apply_configs", return_value={}),
        ):
            res = eng.calibrate_dpi_only(force=True, timeout_sec=10.0)

        assert res["ok"] is True
        assert res["best_tls_by_family"] == {
            "video": "tls_fakedsplit_vk_kyber",
            "cloudflare": "tls_hostfakesplit_ozon",
            "general": "tls_multisplit_sni",
        }
        prof = st.get_network_profile(res["network_key"])
        assert prof["best_tls_by_family"] == res["best_tls_by_family"]
        assert st.get_best_tls_for_family(res["network_key"], "video") == "tls_fakedsplit_vk_kyber"
        assert st.get_best_tls_for_family(res["network_key"], "cloudflare") == "tls_hostfakesplit_ozon"

        decs = {
            d.domain: d.strategy_id
            for d in st.get_decisions(res["network_key"], active_only=True)
            if d.protocol == Protocol.TLS
        }
        for d in get_domains_for_strategy_family("video"):
            assert decs.get(d) == "tls_fakedsplit_vk_kyber"
        for d in get_domains_for_strategy_family("cloudflare"):
            assert decs.get(d) == "tls_hostfakesplit_ozon"
    finally:
        eng.close_storage()


def test_real_strategy_family_passed_to_ranker(tmp_path: Path) -> None:
    st = Storage(tmp_path / "fam.db")
    nk = st.upsert_network(NetworkFingerprint(asn=42, kind="home", isp="ISP"))
    st.upsert_strategies(DEFAULT_STRATEGIES)
    try:
        ranker = StrategyRanker(st)
        # Train different winners in video vs cloudflare buckets
        for _ in range(4):
            ranker.record_outcome(nk, "video", "tls_alt12_1104_sferum_seqovl", True, ttfb_ms=40.0)
            ranker.record_outcome(nk, "cloudflare", "tls_hostfakesplit_ozon", True, ttfb_ms=40.0)

        yt_wave1 = [s.id for s in build_parallel_dpi_waves(DEFAULT_STRATEGIES, network_key=nk, storage=st, domain="googlevideo.com")[0]]
        dc_wave1 = [s.id for s in build_parallel_dpi_waves(DEFAULT_STRATEGIES, network_key=nk, storage=st, domain="discord.com")[0]]
        assert yt_wave1[0] == "tls_alt12_1104_sferum_seqovl"
        assert dc_wave1[0] == "tls_hostfakesplit_ozon"

        mgr = AdaptiveDemotionManager()
        assert mgr._get_top_dpi_strategies(st, nk, domain="googlevideo.com", limit=1) == ["tls_alt12_1104_sferum_seqovl"]
        assert mgr._get_top_dpi_strategies(st, nk, domain="discord.com", limit=1) == ["tls_hostfakesplit_ozon"]
    finally:
        st.close()


def test_probe_stall_require_min_bytes_rejects_short_eof() -> None:
    import asyncio
    from netdoctor.probes import probe_stall

    class _FakeReader:
        def __init__(self, payload: bytes) -> None:
            self._buf = payload
            self._sent = False

        async def read(self, _n: int = 4096) -> bytes:
            if self._sent:
                return b""
            self._sent = True
            return self._buf

    class _FakeWriter:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    short_resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

    async def _fake_open(*_args, **_kwargs):
        return _FakeReader(short_resp), _FakeWriter()

    with patch("netdoctor.probes._open_physical_connection", side_effect=_fake_open):
        res_default = asyncio.run(
            probe_stall("198.51.100.1", "googlevideo.com", expected_min_bytes=16384, require_min_bytes=False)
        )
        res_strict = asyncio.run(
            probe_stall("198.51.100.1", "googlevideo.com", expected_min_bytes=16384, require_min_bytes=True)
        )
    assert res_default.result == "ok"
    assert res_strict.result == "stall"
    assert res_strict.bytes_read < 16384


def test_calibrate_dpi_only_preserves_working_video_strategy_without_ggc_proof(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)
        nk = eng._resolve_network_info(st)[0]
        st.save_network_profile(
            nk,
            best_tls_strategy="tls_rostelecom_multidisorder",
            best_tls_by_family={"video": "tls_rostelecom_multidisorder"},
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="googlevideo.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_rostelecom_multidisorder",
                status="active",
                consecutive_fails=0,
            )
        )

        async def _fake_disc(*_args, **_kwargs):
            # No signed /videoplayback stream discovered -> cannot verify real GGC bytes.
            return ("", "")

        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs):
            fam = get_strategy_family(domain)
            pick = "tls_alt12_1104_sferum_seqovl" if fam == "video" else "tls_multisplit_sni"
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=pick,
                ttfb_ms=30.0,
            )

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.core.engine.discover_stream_media_target", side_effect=_fake_disc),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves),
            patch.object(eng, "_verify_existing_video_strategy_alive", return_value=True),
            patch.object(eng, "trigger_apply_configs", return_value={}),
        ):
            res = eng.calibrate_dpi_only(force=True, timeout_sec=10.0)

        assert res["best_tls_by_family"]["video"] == "tls_rostelecom_multidisorder"
        gv_dec = next(
            d
            for d in st.get_decisions(nk, active_only=True)
            if d.protocol == Protocol.TLS and d.domain == "googlevideo.com"
        )
        assert gv_dec.strategy_id == "tls_rostelecom_multidisorder"
    finally:
        eng.close_storage()


def test_calibrate_dpi_only_overwrites_dead_video_strategy(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)
        nk = eng._resolve_network_info(st)[0]
        st.save_network_profile(
            nk,
            best_tls_strategy="tls_alt12_1104_sferum_seqovl",
            best_tls_by_family={"video": "tls_alt12_1104_sferum_seqovl"},
        )
        st.save_decision(
            Decision(
                network_key=nk,
                domain="googlevideo.com",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_alt12_1104_sferum_seqovl",
                status="active",
                consecutive_fails=0,
            )
        )

        async def _fake_disc(*_args, **_kwargs):
            return ("", "")

        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs):
            fam = get_strategy_family(domain)
            pick = "tls_rostelecom_multidisorder" if fam == "video" else "tls_multisplit_sni"
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=pick,
                ttfb_ms=25.0,
            )

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.core.engine.discover_stream_media_target", side_effect=_fake_disc),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves),
            patch.object(eng, "_verify_existing_video_strategy_alive", return_value=False),
            patch.object(eng, "trigger_apply_configs", return_value={}),
        ):
            res = eng.calibrate_dpi_only(force=True, timeout_sec=10.0)

        assert res["best_tls_by_family"]["video"] == "tls_rostelecom_multidisorder"
        gv_dec = next(
            d
            for d in st.get_decisions(nk, active_only=True)
            if d.protocol == Protocol.TLS and d.domain == "googlevideo.com"
        )
        assert gv_dec.strategy_id == "tls_rostelecom_multidisorder"
    finally:
        eng.close_storage()


def test_verify_existing_video_strategy_rejects_failing_stats_without_ggc(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "winws2.exe").write_bytes(b"stub")
    eng = _make_engine(tmp_path)
    try:
        st = eng._get_storage()
        st.set_setting("stack_mode", "dpi_only")
        eng._seed_default_strategies(st)
        nk = eng._resolve_network_info(st)[0]

        with st._lock, st.conn:
            st.conn.execute(
                """
                INSERT INTO strategy_stats (network_key, strategy_family, strategy_id, ewma_wins, ewma_fails, updated_at)
                VALUES (?, 'video', ?, 0.5, 0.85, '2026-12-29T00:00:00+00:00'),
                       (?, 'video', ?, 4.85, 0.0, '2026-12-29T00:00:00+00:00')
                """,
                (nk, "tls_alt12_1104_sferum_seqovl", nk, "tls_fake_tls_auto_alt2_1103"),
            )

        assert (
            eng._verify_existing_video_strategy_alive(
                "tls_alt12_1104_sferum_seqovl",
                shard_host="",
                storage=st,
                net_key=nk,
                candidate_strategy_id="tls_fake_tls_auto_alt2_1103",
            )
            is False
        )

        st.save_network_profile(
            nk,
            best_tls_strategy="tls_alt12_1104_sferum_seqovl",
            best_tls_by_family={"video": "tls_alt12_1104_sferum_seqovl"},
        )
        for dom in ("youtube.com", "googlevideo.com"):
            st.save_decision(
                Decision(
                    network_key=nk,
                    domain=dom,
                    protocol=Protocol.TLS,
                    layer="dpi",
                    strategy_id="tls_alt12_1104_sferum_seqovl",
                    status="active",
                    consecutive_fails=0,
                )
            )

        async def _fake_disc(*_args, **_kwargs):
            return ("", "")

        seen_first_video: list[str] = []

        async def _fake_waves(domain: str, ip: str, network_key: str, **kwargs):
            fam = get_strategy_family(domain)
            cands = kwargs.get("candidates") or []
            if fam == "video" and cands:
                seen_first_video.append(str(cands[0].id))
            pick = "tls_fake_tls_auto_alt2_1103" if fam == "video" else "tls_multisplit_sni"
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id=pick,
                ttfb_ms=25.0,
            )

        async def _ok_pq(_host: str, **_kwargs):
            return {"ok": True, "latency_ms": 20.0}

        with (
            patch("netdoctor.core.engine._is_admin", return_value=True),
            patch("netdoctor.core.engine.discover_stream_media_target", side_effect=_fake_disc),
            patch("netdoctor.selector.evaluate_domain_parallel_waves", side_effect=_fake_waves),
            patch("netdoctor.core.engine.probe_pq_tls_handshake", side_effect=_ok_pq),
            patch.object(eng, "trigger_apply_configs", return_value={}),
        ):
            res = eng.calibrate_dpi_only(force=True, timeout_sec=10.0)

        assert seen_first_video == ["tls_fake_tls_auto_alt2_1103"]
        assert res["best_tls_by_family"]["video"] == "tls_fake_tls_auto_alt2_1103"
        decs = {
            d.domain: d.strategy_id
            for d in st.get_decisions(nk, active_only=True)
            if d.protocol == Protocol.TLS
        }
        assert decs.get("youtube.com") == "tls_fake_tls_auto_alt2_1103"
        assert decs.get("googlevideo.com") == "tls_fake_tls_auto_alt2_1103"
    finally:
        eng.close_storage()
