"""Wave 1 audit remediation regression tests (items 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 15, 17-mini)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from netdoctor.classifier import is_geoblock_or_ai_domain
from netdoctor.config_gen import (
    KNOWN_BLOBS,
    build_second_layer_windivert_filter,
    build_singbox_rulesets_payload,
    generate_singbox_config,
    generate_winws2_tcp_config,
    generate_winws2_udp_config,
    sanitize_second_layer_args,
)
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.services import (
    get_companion_domains,
    get_geo_sensitive_domains,
    load_service_catalog,
)
from netdoctor.gui import NetdoctorGuiApp
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    Strategy,
    TcpProbeResult,
    TlsProbeResult,
    VerdictClass,
)
from netdoctor.orchestrators import (
    ANTIGRAVITY_CRITICAL_DOMAINS,
    RealtimeConnectionMonitor,
)
from netdoctor.probes import SrcPortAllocator
from netdoctor.self_exclusion import PROTECTED_UNLOCKER_PROCESSES, TG_WS_PROXY_PROCESSES
from netdoctor.selector import (
    DEFAULT_STRATEGIES,
    _build_second_layer_plan_b_cmds,
    _build_second_layer_probe_cmd,
    evaluate_domain_parallel_waves,
)
from netdoctor.storage import Storage, normalize_domain_etld1, resolve_probe_host
from netdoctor.vpn import _parse_clash_yaml_proxies


def _make_engine(tmp_path: Path) -> tuple[NetdoctorEngine, str]:
    db_path = tmp_path / "wave1.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=12389, kind=NetworkKind.HOME, isp="Wave1ISP"))
        st.upsert_strategies(DEFAULT_STRATEGIES)
    finally:
        st.close()
    eng = NetdoctorEngine(
        db_path=db_path,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    return eng, nk


def test_gui_bundle_dispatch_uses_real_engine_spec_and_empty_app_fails_closed(tmp_path: Path) -> None:
    called: list[tuple[str, str]] = []
    mock_backend = MagicMock(spec=NetdoctorEngine)
    mock_backend.get_bundles_status.return_value = {"bundles": [{"id": "discord", "name": "Discord"}]}
    mock_backend.find_best_bypass_for_app.side_effect = (
        lambda target, allow_downshift=True: called.append(("app", target)) or {"ok": True, "route_mode": "auto"}
    )
    mock_backend.find_best_bypass_for_bundle.side_effect = (
        lambda target, allow_downshift=True: called.append(("bundle", target)) or {"ok": True, "mode": "direct_dpi"}
    )
    fake_gui = SimpleNamespace(
        backend=mock_backend,
        run_bg=lambda _title, fn, cb: cb(fn()),
        set_status=lambda *_a: None,
        log_console=lambda *_a: None,
        _after_change=lambda: None,
    )
    NetdoctorGuiApp.on_find_best_bypass_bundle(fake_gui, "discord")
    NetdoctorGuiApp.on_find_best_bypass_bundle(fake_gui, r"C:\Apps\Unknown\tool.exe")
    assert called == [("bundle", "discord"), ("app", r"C:\Apps\Unknown\tool.exe")]

    eng, _nk = _make_engine(tmp_path)
    res_empty = eng.find_best_bypass_for_app(r"C:\Apps\EmptyApp\empty.exe")
    assert res_empty["ok"] is False
    assert res_empty["winner"] is None
    assert res_empty["reason"] == "no_observed_targets"


def test_shared_cloud_host_not_collapsed_and_probe_host_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Multi-tenant shared cloud suffixes preserve full subdomain key
    assert normalize_domain_etld1("storage.googleapis.com") == "storage.googleapis.com"
    assert normalize_domain_etld1("d111111abcdef8.cloudfront.net") == "d111111abcdef8.cloudfront.net"
    assert normalize_domain_etld1("bucket-1.s3.amazonaws.com") == "bucket-1.s3.amazonaws.com"
    # Non-cloud domain collapses normally while keeping default probe_host separate
    assert normalize_domain_etld1("media.discordapp.net") == "discordapp.net"
    assert resolve_probe_host("discordapp.net") == "media.discordapp.net"

    db_path = tmp_path / "probe_host.db"
    st = Storage(db_path)
    try:
        nk = st.upsert_network(NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="ISP"))
        st.save_decision(
            Decision(
                network_key=nk,
                domain="discordapp.net",
                probe_host="media.discordapp.net",
                protocol=Protocol.TLS,
                layer="dpi",
                strategy_id="tls_alt1_199_fake_fakedsplit",
            )
        )
        saved = st.get_decisions(nk)
        assert len(saved) == 1
        assert saved[0].domain == "discordapp.net"
        assert saved[0].probe_host == "media.discordapp.net"
        assert resolve_probe_host("discordapp.net", decision=saved[0], storage=st, net_key=nk) == "media.discordapp.net"

        # Monitor keeps concrete failing subdomain visible (never masks media.discordapp.net -> discordapp.net)
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        mon = RealtimeConnectionMonitor()
        clash_conns = [
            {
                "id": "c1",
                "metadata": {
                    "network": "tcp",
                    "type": "tun",
                    "host": "media.discordapp.net",
                    "destinationIP": "162.159.135.232",
                    "destinationPort": "443",
                    "processPath": r"C:\Apps\Discord\Discord.exe",
                    "sourcePort": "54321",
                },
                "upload": 100,
                "download": 0,
            }
        ]

        class _FakeClash:
            def get_connections_sync(self) -> dict[str, Any]:
                return {"connections": clash_conns}

        monkeypatch.setattr("netdoctor.orchestrators.psutil.net_connections", lambda kind="inet": [])
        rows = mon.scan_active_connections(st, logs_dir, net_key=nk, clash_client=_FakeClash())
        assert any(r["domain"] == "media.discordapp.net" for r in rows)
    finally:
        st.close()


@pytest.mark.asyncio
async def test_second_layer_windivert_blobs_syndata_plan_b_and_grace_window(tmp_path: Path) -> None:
    wf = build_second_layer_windivert_filter("203.0.113.5", 62000, 62007)
    assert "outbound and tcp and tcp.SrcPort >= 62000 and tcp.SrcPort <= 62007 and ip.DstAddr == 203.0.113.5" in wf
    assert "inbound and tcp and tcp.DstPort >= 62000 and tcp.DstPort <= 62007 and ip.SrcAddr == 203.0.113.5" in wf

    # KNOWN_BLOBS file verification
    bin_dir = tmp_path / "bin"
    files_dir = bin_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    winws2_exe = bin_dir / "winws2.exe"
    winws2_exe.write_bytes(b"MZ")
    (files_dir / "tls_clienthello_www_sferum_ru.bin").write_bytes(b"\x16\x03")

    assert "tls_sferum" in KNOWN_BLOBS
    kept = sanitize_second_layer_args(["--lua-desync=fake:blob=tls_sferum:repeats=2"], bin_dir=bin_dir)
    assert "blob=tls_sferum" in kept[0]
    fallback = sanitize_second_layer_args(["--lua-desync=fake:blob=nonexistent_blob_xyz:repeats=2"], bin_dir=bin_dir)
    assert "blob=fake_default_tls" in fallback[0]

    # --payload=tls_client_hello without syndata vs --payload=empty,tls_client_hello + :syn_only=1 with syndata
    s_plain = Strategy(id="s_plain", family="multisplit", protocol=Protocol.TLS, tier=2, args_template=["--lua-desync=multisplit:pos=1,midsld"])
    s_syn = Strategy(
        id="s_syn",
        family="syndata",
        protocol=Protocol.TLS,
        tier=1,
        args_template=["--lua-desync=send:repeats=2", "--lua-desync=syndata", "--lua-desync=multisplit:pos=2"],
    )
    cfg_dir = tmp_path / "configs"
    cmd_plain = _build_second_layer_probe_cmd(winws2_exe, [s_plain], [62010], "1.2.3.4", configs_dir=cfg_dir)
    assert "--payload=tls_client_hello" in cmd_plain
    assert "--payload=empty,tls_client_hello" not in cmd_plain

    cmd_syn = _build_second_layer_probe_cmd(winws2_exe, [s_plain, s_syn], [62011, 62012], "1.2.3.4", configs_dir=cfg_dir)
    assert "--payload=empty,tls_client_hello" in cmd_syn
    assert any(":strategy=2:syn_only=1" in tok for tok in cmd_syn)
    assert all(":syn_only=1" not in tok for tok in cmd_syn if "multisplit" in tok)

    plan_b_cmds = _build_second_layer_plan_b_cmds(winws2_exe, [s_syn], [62013], "1.2.3.4", configs_dir=cfg_dir)
    assert "--new" in plan_b_cmds[0] and "--out-range=-n1" in plan_b_cmds[0]

    # Grace window (~150ms): tier=3 finishes immediately, tier=1 finishes in 50ms -> picks tier=1!
    c_heavy = Strategy(id="s_heavy", family="f1", protocol=Protocol.TLS, tier=3, args_template=["--lua-desync=multisplit:pos=2"])
    c_light = Strategy(id="s_light", family="f2", protocol=Protocol.TLS, tier=1, args_template=["--lua-desync=fake:blob=fake_default_tls"])

    async def fake_probe(dom: str, ip: str, strat: Strategy, **_kw: Any) -> dict[str, Any]:
        if strat.id == "s_heavy":
            await asyncio.sleep(0.01)
            return {"ok": True, "ttfb_ms": 10.0, "throughput_kbps": 2000.0}
        await asyncio.sleep(0.05)
        return {"ok": True, "ttfb_ms": 20.0, "throughput_kbps": 1500.0}

    alloc = SrcPortAllocator(62100, 62120)
    win = await evaluate_domain_parallel_waves(
        "discord.com",
        "162.159.135.232",
        "AS1:home:isp",
        candidates=[c_heavy, c_light],
        bin_dir=bin_dir,
        configs_dir=cfg_dir,
        wave_timeout=1.0,
        allocator=alloc,
        probe_fn=fake_probe,
        launcher_fn=lambda *_a: None,
    )
    assert win is not None and win.strategy_id == "s_light"

    # Plan B alive process slice check: 1 process exits immediately, 2nd stays alive -> slot completes
    class _DeadProc:
        def poll(self) -> int:
            return 1

    class _AliveProc:
        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            return None

        def wait(self, timeout: float = 1.0) -> int:
            return 0

    spawn_idx = {"n": 0}

    def plan_b_launcher(_cmd: list[str], _cwd: Path) -> Any:
        spawn_idx["n"] += 1
        return _DeadProc() if spawn_idx["n"] == 1 else _AliveProc()

    win_b = await evaluate_domain_parallel_waves(
        "discord.com",
        "162.159.135.232",
        "AS1:home:isp",
        candidates=[c_heavy, c_light],
        bin_dir=bin_dir,
        configs_dir=cfg_dir,
        wave_timeout=0.5,
        allocator=SrcPortAllocator(62200, 62220),
        probe_fn=lambda _d, _ip, s, **_kw: asyncio.sleep(0, result={"ok": True, "ttfb_ms": 15.0, "throughput_kbps": 1000.0}),
        launcher_fn=plan_b_launcher,
        use_plan_b=True,
    )
    assert win_b is not None


def test_unlocker_guard_process_scoped_dns_ipv4_only_and_no_controld_free(tmp_path: Path) -> None:
    # Consumer AI services must not be permanently bypassed by IDE Unlocker Guard
    for consumer_dom in ("gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev"):
        assert consumer_dom not in ANTIGRAVITY_CRITICAL_DOMAINS
    assert is_geoblock_or_ai_domain("chatgpt.com")
    assert "chatgpt.com" in get_geo_sensitive_domains()

    decs = [
        Decision(network_key="AS1:home", domain="gemini.google.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns"),
        Decision(network_key="AS1:home", domain="claude.ai", protocol=Protocol.TLS, layer="dns", strategy_id="dns:dns4eu"),
    ]
    rs = build_singbox_rulesets_payload(decs, smartdns_domains=["chatgpt.com"])
    assert "gemini.google.com" in rs["rs-quic-reject"][0]["domain_suffix"]
    assert "claude.ai" in rs["rs-quic-reject"][0]["domain_suffix"]

    cfg = generate_singbox_config(
        decisions=decs,
        extra_bypass_processes=list(PROTECTED_UNLOCKER_PROCESSES[:3]),
        output_path=tmp_path / "sb_w1.json",
    )
    dns_tags = {s["tag"] for s in cfg["dns"]["servers"]}
    assert "dns-controld_free" not in dns_tags

    proc_dns_rule = next(
        (r for r in cfg["dns"]["rules"] if r.get("server") == "dns-local" and r.get("process_name")),
        None,
    )
    assert proc_dns_rule is not None
    assert "Antigravity.exe" in proc_dns_rule["process_name"]

    smart_dns_rules = [r for r in cfg["dns"]["rules"] if r.get("server") in ("dns-smartdns", "dns-dns4eu")]
    assert smart_dns_rules
    assert all(r.get("strategy") == "ipv4_only" for r in smart_dns_rules)


def test_auto_heal_no_nameerror_and_probe_host_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng, nk = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        st.save_decision(
            Decision(
                network_key=nk,
                domain="broken.example",
                protocol=Protocol.TLS,
                layer="vpn",
                strategy_id="vpn-select",
            )
        )
    finally:
        st.close()

    mon = RealtimeConnectionMonitor()
    mon._last_stalled_vpn_flows = 2
    monkeypatch.setattr("netdoctor.orchestrators._is_admin", lambda: True)
    monkeypatch.setattr(
        mon,
        "scan_active_connections",
        lambda *_a, **_kw: [
            {
                "process": "app.exe",
                "domain": "broken.example",
                "ip": "198.51.100.99",
                "port": 443,
                "layer": "vpn",
                "health": "needs_fix",
                "socket_status": "STALLED",
                "active_healthy": False,
                "has_decision": True,
                "is_unlocker": False,
            }
        ],
    )
    called_notify: list[Any] = []
    eng.notify_active_vpn_stalls = lambda *a, **kw: called_notify.append((a, kw))  # type: ignore[method-assign]
    monkeypatch.setattr("netdoctor.orchestrators.psutil.net_connections", lambda kind="inet": [])
    res = asyncio.run(mon.auto_heal_connections(eng, max_domains_per_tick=1, timeout=0.5))
    assert "connections" in res
    assert len(called_notify) == 1


def test_clash_yaml_mtu_auto_and_cygwin_ipset_and_direct_dpi_compilation(tmp_path: Path) -> None:
    nodes = _parse_clash_yaml_proxies(
        {
            "proxies": [
                {
                    "name": "WG-AutoMtu",
                    "type": "wireguard",
                    "server": "198.51.100.77",
                    "port": 51820,
                    "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "public-key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                    "mtu": "auto",
                }
            ]
        }
    )
    assert len(nodes) == 1 and nodes[0].tag == "WG-AutoMtu"

    lists_dir = tmp_path / "lists"
    z2 = lists_dir / "zapret2"
    z2.mkdir(parents=True, exist_ok=True)
    for fname in ("ipset-cloudflare.txt", "ipset-exclude.txt", "ipset-telegram.txt"):
        (z2 / fname).write_text("1.1.1.0/24\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    args, _pal, _routes = generate_winws2_tcp_config(
        decisions=[],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=lists_dir,
        configs_dir=tmp_path / "configs",
        bin_dir=bin_dir,
    )
    ipset_args = [a for a in args if a.startswith(("--ipset=", "--ipset-exclude="))]
    assert ipset_args and all("\\" not in a for a in ipset_args)

    eng, nk = _make_engine(tmp_path)
    st = Storage(eng.db_path)
    try:
        # Built-in discord bundle uses direct_dpi and expands auth_domains without process rules
        compiled = eng._compile_dynamic_routing_rules(st, nk)
        assert "discord.com" in compiled["dpi_auth_domains"]
        assert "discordapp.net" in compiled["dpi_auth_domains"]

        # Shared guard exclusion respects pinned/SmartDNS in sync_rulesets_live
        decs = [
            Decision(network_key=nk, domain="cloudcode-pa.googleapis.com", protocol=Protocol.TLS, layer="dns", strategy_id="smartdns", status="active")
        ]
        st.save_decision(decs[0])
    finally:
        st.close()
    res_sync = eng.sync_rulesets_live()
    assert res_sync["ok"] is True


def test_progressive_remaining_failing_and_domain_finally_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, nk = _make_engine(tmp_path)
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": False}, "sing-box": {"running": False}})

    # Mixed failure: one DNS_POISON/GEO_BLOCK domain + one SNI_DPI domain -> both healed without VPN escalation!
    st = Storage(eng.db_path)
    try:
        st.upsert_app(r"c:\apps\mixed\mixed.exe", install_root=r"c:\apps\mixed", route_mode="auto")
        st.upsert_app_domain(r"c:\apps\mixed\mixed.exe", "geo.example")
        st.upsert_app_domain(r"c:\apps\mixed\mixed.exe", "dpi.example")
    finally:
        st.close()

    def mixed_probe(dom: str, *, proxy_url: str | None = None, timeout: float = 2.0) -> dict[str, Any]:
        if dom == "geo.example":
            return {"ok": False, "geo_block": True, "http_status": 403, "ip": "198.51.100.1"}
        return {"ok": False, "ip": "198.51.100.2"}

    res = eng.find_best_bypass_for_app(
        r"c:\apps\mixed\mixed.exe",
        probe_fn=mixed_probe,
        dns_roll_fn=lambda d, n: Decision(network_key=n, domain=d, protocol=Protocol.TLS, layer="dns", strategy_id="dns:dns4eu", ttfb_ms=20.0),
        dpi_wave_fn=lambda d, _ip, n, **_kw: Decision(network_key=n, domain=d, protocol=Protocol.TLS, layer="dpi", strategy_id=DEFAULT_STRATEGIES[0].id),
    )
    assert res["ok"] is True
    assert res["route_mode"] == "auto"
    assert res["winner"]["layer"] == "dpi"

    # find_best_bypass_for_domain finally rollback removes unverified temp DB row and never calls reload_winws2
    restarts: list[bool] = []
    eng.reload_winws2 = lambda *_a, **_kw: restarts.append(True) or {"ok": True}  # type: ignore[method-assign]
    monkeypatch.setattr(eng, "_collect_processes_state", lambda: {"winws2": {"running": True}, "sing-box": {"running": False}})
    res_fail = eng.find_best_bypass_for_domain(
        "broken-roll.example",
        probe_fn=lambda _d, *, proxy_url=None, timeout=2.0: {"ok": False, "error": "blocked"},
        dns_roll_fn=lambda d, n: Decision(network_key=n, domain=d, protocol=Protocol.TLS, layer="dns", strategy_id="smartdns", ttfb_ms=10.0),
    )
    assert res_fail["ok"] is False
    assert restarts == []
    st_chk = Storage(eng.db_path)
    try:
        assert not [d for d in st_chk.get_decisions(nk, active_only=False) if d.domain == "broken-roll.example"]
    finally:
        st_chk.close()


def test_wave1_mini_fixes_discord_images_and_udp_filter_l7(tmp_path: Path) -> None:
    cat = load_service_catalog()
    assert "discord" in {c["id"] for c in cat["clusters"]}
    assert "discordapp.net" in get_companion_domains("discord.com")
    assert resolve_probe_host("discordapp.net") == "media.discordapp.net"
    disc_list = Path("lists/zapret2/discord-images.txt").read_text(encoding="utf-8").splitlines()
    assert "images-ext-2.discordapp.net" in disc_list
    assert "mages-ext-2.discordapp.net" not in disc_list

    udp_args = generate_winws2_udp_config(
        decisions=[],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=tmp_path / "lists",
    )
    assert "--filter-l7=discord,stun" in udp_args
    assert TG_WS_PROXY_PROCESSES


def test_smartdns_never_degrades_to_dns_doh_and_falls_back_to_vpn_ai(tmp_path: Path) -> None:
    from netdoctor.models import VpnNode
    from netdoctor.orchestrators import DnsLayerOrchestrator

    vpn_nodes = [
        VpnNode(
            tag="FI-1",
            protocol="vless",
            server="198.51.100.11",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "FI-1", "server": "198.51.100.11", "server_port": 443},
        )
    ]
    cat_map = {s["id"]: dict(s) for s in DnsLayerOrchestrator().get_all_dns_servers()}

    # 1. Even when primary_is_smartdns=True, rs-smartdns MUST point to dns-smartdns (never dns-doh)
    cfg_primary = generate_singbox_config(
        decisions=[],
        vpn_nodes=vpn_nodes,
        doh_server="91.107.124.176",
        dns_catalog=cat_map,
        primary_is_smartdns=True,
        smartdns_domains=["chatgpt.com", "deepl.com"],
        ruleset_base_url="http://127.0.0.1:19091/tok",
    )
    dns_srv_tags = {s["tag"]: s for s in cfg_primary["dns"]["servers"]}
    assert "dns-smartdns" in dns_srv_tags
    assert {"rule_set": ["rs-smartdns"], "server": "dns-smartdns", "strategy": "ipv4_only"} in cfg_primary["dns"]["rules"]
    assert not any(
        r.get("rule_set") == ["rs-smartdns"] and r.get("server") == "dns-doh"
        for r in cfg_primary["dns"]["rules"]
    )
    assert any(
        r.get("rule_set") == ["rs-quic-reject"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
        for r in cfg_primary["route"]["rules"]
    )

    # 2. When no working SmartDNS is available, rs-smartdns routes via dns-vpn + vpn-ai (never dns-doh or direct)
    dead_cat = {
        k: ({**v, "alive": False} if v.get("category") == "ai_bypass" else dict(v))
        for k, v in cat_map.items()
    }
    cfg_dead = generate_singbox_config(
        decisions=[],
        vpn_nodes=vpn_nodes,
        doh_server="1.1.1.2",
        dns_catalog=dead_cat,
        primary_is_smartdns=False,
        smartdns_domains=["chatgpt.com", "deepl.com"],
        ruleset_base_url="http://127.0.0.1:19091/tok",
        smartdns_available=False,
    )
    assert not any(s["tag"] == "dns-smartdns" for s in cfg_dead["dns"]["servers"])
    assert not any(
        r.get("rule_set") == ["rs-smartdns"] and r.get("server") == "dns-doh"
        for r in cfg_dead["dns"]["rules"]
    )
    assert {"rule_set": ["rs-smartdns"], "server": "dns-vpn", "strategy": "ipv4_only"} in cfg_dead["dns"]["rules"]
    assert {"rule_set": ["rs-smartdns"], "outbound": "vpn-ai"} in cfg_dead["route"]["rules"]


def test_discord_probe_clean_eof_short_200_and_404_pass_while_403_and_truncated_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    import netdoctor.probes as probes_mod

    class _FakeResp:
        def __init__(self, status_code: int, content_length: str | None, body: bytes) -> None:
            self.status_code = status_code
            self.headers = {"content-type": "image/png"}
            if content_length is not None:
                self.headers["content-length"] = content_length
            self._body = body

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def aiter_bytes(self):
            yield self._body

    def _mock_client(status_code: int, content_length: str | None, body: bytes) -> None:
        class _Client:
            def __init__(self, **_kw: Any) -> None:
                pass

            async def __aenter__(self) -> "_Client":
                return self

            async def __aexit__(self, *_args: Any) -> bool:
                return False

            def stream(self, _m: str, _u: str, **_kw: Any) -> _FakeResp:
                return _FakeResp(status_code, content_length, body)

        monkeypatch.setattr(httpx, "AsyncClient", _Client)

    _mock_client(200, "1268", b"x" * 1268)
    r200 = asyncio.run(
        probes_mod.probe_domain_connectivity(
            "cdn.discordapp.com",
            url="https://cdn.discordapp.com/embed/avatars/0.png",
            min_bytes=16384,
        )
    )
    assert r200["ok"] is True

    _mock_client(404, "36", b"x" * 36)
    r404 = asyncio.run(
        probes_mod.probe_domain_connectivity(
            "media.discordapp.net",
            url="https://media.discordapp.net/attachments/0/0/test.png",
            min_bytes=16384,
        )
    )
    assert r404["ok"] is True

    _mock_client(200, "65536", b"x" * 1268)
    r_trunc = asyncio.run(
        probes_mod.probe_domain_connectivity(
            "cdn.discordapp.com",
            url="https://cdn.discordapp.com/embed/avatars/0.png",
            min_bytes=16384,
        )
    )
    assert r_trunc["ok"] is False and r_trunc["stage"] == "throttle_16kb"

    _mock_client(403, "120", b"x" * 120)
    r403 = asyncio.run(
        probes_mod.probe_domain_connectivity(
            "cdn.discordapp.com",
            url="https://cdn.discordapp.com/embed/avatars/0.png",
            min_bytes=16384,
        )
    )
    assert r403["ok"] is False and r403["stage"] == "throttle_16kb"


def test_tcp_vpn_udp_direct_mode_storage_singbox_and_direct_dpi_hot_reload(tmp_path: Path) -> None:
    import sqlite3
    import subprocess
    from netdoctor.models import VpnNode
    from netdoctor.core.ruleset_server import RuleSetServer
    from netdoctor.storage import CURRENT_DB_VERSION

    # 1. Verify v6->v7 migration upgrades apps CHECK constraint and persists tcp_vpn_udp_direct
    db_file = tmp_path / "mig7.db"
    st = Storage(db_file)
    nk = st.upsert_network(NetworkFingerprint(asn=8402, kind=NetworkKind.HOME, isp="Beeline"))
    st.upsert_app(r"c:\games\r6s\rainbowsix.exe", install_root=r"c:\games\r6s", route_mode="vpn")
    st.close()

    conn = sqlite3.connect(db_file)
    with conn:
        conn.execute("PRAGMA user_version = 6")
    conn.close()

    st2 = Storage(db_file)
    try:
        assert st2.get_schema_version() == CURRENT_DB_VERSION == 8
        assert st2.set_app_route_mode(r"c:\games\r6s\rainbowsix.exe", "tcp_vpn_udp_direct") is True
        assert [a["exe_path"] for a in st2.get_tcp_vpn_apps()] == [r"c:\games\r6s\rainbowsix.exe"]
        st2.set_bundle_mode(nk, "ubisoft", "tcp_vpn_udp_direct")
        assert st2.get_bundle_modes(nk)["ubisoft"]["mode"] == "tcp_vpn_udp_direct"
    finally:
        st2.close()

    # 2. Verify _compile_dynamic_routing_rules + sing-box config + sing-box check
    eng = NetdoctorEngine(
        db_path=db_file,
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    st3 = Storage(db_file)
    try:
        compiled = eng._compile_dynamic_routing_rules(st3, nk)
    finally:
        st3.close()
    assert "RainbowSix.exe" in compiled["tcp_vpn_processes"]
    assert "ubi.com" in compiled["tcp_vpn_domains"]

    vpn_nodes = [
        VpnNode(
            tag="FI-1",
            protocol="vless",
            server="198.51.100.11",
            server_port=443,
            raw_outbound={"type": "vless", "tag": "FI-1", "server": "198.51.100.11", "server_port": 443},
        )
    ]
    payload = build_singbox_rulesets_payload([], bundle_rules=compiled)
    assert any("RainbowSix.exe" in (r.get("process_name") or []) for r in payload["rs-bundles-tcp-vpn"])
    assert any("RainbowSix.exe" in (r.get("process_name") or []) for r in payload["rs-bundles-dns-vpn"])

    srv = RuleSetServer(preferred_port=0)
    base_url = srv.start()
    try:
        srv.update_rulesets(payload)
        sb_out = tmp_path / "sb_tcp_vpn.json"
        cfg = generate_singbox_config(
            [],
            vpn_nodes,
            output_path=sb_out,
            bundle_rules=compiled,
            ruleset_base_url=base_url,
        )
        rules = cfg["route"]["rules"]
        assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "tcp" and r.get("outbound") == "vpn-select" for r in rules)
        assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject" for r in rules)
        assert any(r.get("rule_set") == ["rs-bundles-tcp-vpn"] and r.get("network") == "udp" and r.get("outbound") == "direct" for r in rules)
        sb_exe = Path("bin/sing-box.exe")
        if sb_exe.is_file():
            proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_out)], capture_output=True, text=True, timeout=15)
            assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"
    finally:
        srv.stop()

    # 3. Verify apply_dpi_route_hot_reload preserves direct_dpi bundle auth_domains in dpi_routes.tsv
    st4 = Storage(db_file)
    try:
        st4.set_bundle_mode(nk, "ubisoft", "direct_dpi")
        res_hr = eng.apply_dpi_route_hot_reload(
            "example-dpi.test",
            "tls_alt1_199_fake_fakedsplit",
            layer="dpi",
            storage=st4,
            net_key=nk,
        )
        assert res_hr["ok"] is True
    finally:
        st4.close()
    tsv_lines = (tmp_path / "configs" / "dpi_routes.tsv").read_text(encoding="utf-8").splitlines()
    tsv_map = dict(line.split("\t", 1) for line in tsv_lines if "\t" in line)
    assert int(tsv_map.get("ubi.com", "0")) > 0
