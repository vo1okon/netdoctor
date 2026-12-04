"""Regression and portability tests for Stage 1 (P0) fixes."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest

from netdoctor.clash_api import ClashApiClient
from netdoctor.config_gen import (
    _VIRTUAL_IFACE_KEYWORDS,
    KNOWN_BLOBS,
    generate_singbox_config,
    generate_winws2_config,
)
from netdoctor.core import calibration as cal_mod
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.core.ruleset_server import RuleSetServer
from netdoctor.models import (
    Decision,
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    Protocol,
    QuicProbeResult,
    StallProbeResult,
    TcpProbeResult,
    TlsProbeResult,
    VpnNode,
)
from netdoctor.presets import compile_zapret_preset
from netdoctor.selector import DEFAULT_STRATEGIES
from netdoctor.storage import Storage
from netdoctor.supervisor import (
    ProcessSupervisor,
    cleanup_foreign_windivert_service,
    pick_free_local_port,
    read_supervisor_meta,
)
import netdoctor.updater as updater_mod


_STANDARD_BOLVAN_LUA = (
    "zapret-lib.lua",
    "zapret-antidpi.lua",
    "zapret-auto.lua",
    "zapret-obfs.lua",
    "zapret-pcap.lua",
    "zapret-tests.lua",
    "zapret-wgobfs.lua",
)

_FLOWSEAL_ZDY_BINS = (
    "ACTIVE_DISCORD_UDP.bin",
    "ACTIVE_GAME_UDP.bin",
    "quic_initial_4pda_to.bin",
    "quic_initial_www_google_com.bin",
    "stun.bin",
    "stun2.bin",
    "tls_clienthello_4pda_to.bin",
    "tls_clienthello_sochi_park.bin",
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_www_sferum_ru.bin",
)

_BUILTIN_WINWS_BLOBS = frozenset({"fake_default_tls", "fake_default_http", "fake_default_quic"})
_LUA_FUNC_DEF_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _prepare_clean_fetch_bins_tree(root: Path) -> tuple[Path, Path, set[str]]:
    """Simulate a fresh `fetch-bins` directory (bol-van/zapret-win-bundle + Flowseal 1.10.4 only)."""
    bin_dir = root / "bin"
    lua_dir = bin_dir / "lua"
    files_dir = bin_dir / "files"
    wf_dir = bin_dir / "windivert.filter"
    lists_dir = root / "lists"
    z2_lists = lists_dir / "zapret2"

    lua_dir.mkdir(parents=True, exist_ok=True)
    files_dir.mkdir(parents=True, exist_ok=True)
    wf_dir.mkdir(parents=True, exist_ok=True)
    z2_lists.mkdir(parents=True, exist_ok=True)

    defined_funcs: set[str] = set()
    repo_lua = Path("bin/lua")
    for name in _STANDARD_BOLVAN_LUA:
        src = repo_lua / name
        dst = lua_dir / name
        if src.is_file():
            shutil.copy2(src, dst)
        else:
            # Minimal fallback stub if test runs in an environment without downloaded bin/lua
            dst.write_text(
                "function pass(ctx) end\nfunction fake(ctx) end\nfunction multisplit(ctx) end\n"
                "function multidisorder(ctx) end\nfunction multidisorder_legacy(ctx) end\n"
                "function hostfakesplit(ctx) end\nfunction fakedsplit(ctx) end\n"
                "function syndata(ctx) end\nfunction send(ctx) end\nfunction pktmod(ctx) end\n"
                "function circular(ctx) end\nfunction udplen(ctx) end\n",
                encoding="utf-8",
            )
        defined_funcs.update(_LUA_FUNC_DEF_RE.findall(dst.read_text(encoding="utf-8", errors="replace")))

    repo_bc = Path("bin/blockcheck")
    if repo_bc.is_dir():
        for p in repo_bc.rglob("*.bin"):
            if p.is_file() and p.stat().st_size > 0:
                shutil.copy2(p, files_dir / p.name)
    else:
        for fn in (
            "dtls_clienthello_w3_org.bin",
            "http_iana_org.bin",
            "quic_initial_vk_com.bin",
            "tls_clienthello_gosuslugi_ru.bin",
            "tls_clienthello_iana_org.bin",
            "tls_clienthello_sberbank_ru.bin",
            "tls_clienthello_vk_com.bin",
            "tls_clienthello_vk_com_kyber.bin",
            "zero_256.bin",
        ):
            (files_dir / fn).write_bytes(b"\x16\x03\x01\x00\x20" + b"\x00" * 32)

    repo_files = Path("bin/files")
    for name in _FLOWSEAL_ZDY_BINS:
        src = repo_files / name
        dst = files_dir / name
        if src.is_file() and src.stat().st_size > 0:
            shutil.copy2(src, dst)
        elif not dst.exists():
            dst.write_bytes(b"\x16\x03\x01\x00\x20" + b"\x00" * 32)

    repo_wf = Path("bin/windivert.filter")
    if repo_wf.is_dir():
        for wf_file in repo_wf.glob("*.txt"):
            shutil.copy2(wf_file, wf_dir / wf_file.name)

    repo_z2_lists = Path("lists/zapret2")
    if repo_z2_lists.is_dir():
        for lst in repo_z2_lists.glob("*.txt"):
            if lst.is_file() and lst.stat().st_size > 0:
                shutil.copy2(lst, z2_lists / lst.name)

    return bin_dir, lists_dir, defined_funcs


def test_all_builtin_zapret2_presets_compile_against_clean_fetch_bins(tmp_path: Path) -> None:
    clean_bin, clean_lists, std_lua_funcs = _prepare_clean_fetch_bins_tree(tmp_path)
    preset_files = sorted(Path("presets/zapret2").glob("*.txt"))
    assert len(preset_files) >= 30

    for preset_path in preset_files:
        text = preset_path.read_text(encoding="utf-8")
        for gf in (True, False):
            args = compile_zapret_preset(
                text,
                bin_dir=clean_bin,
                lists_dir=clean_lists,
                game_filter=gf,
            )
            assert args, f"{preset_path.name} (game_filter={gf}) produced empty args"

            declared_blobs: dict[str, str] = {}
            for tok in args:
                if tok.startswith("--lua-init="):
                    rel = tok[len("--lua-init=") :].lstrip("@")
                    assert not Path(rel).is_absolute(), f"{preset_path.name}: absolute lua-init {tok}"
                    assert (clean_bin / rel).is_file(), f"{preset_path.name}: missing lua {tok}"
                elif tok.startswith("--blob="):
                    bname, bval = tok[len("--blob=") :].split(":", 1)
                    declared_blobs[bname] = bval
                    if bval.startswith("@"):
                        rel = bval[1:]
                        assert not Path(rel).is_absolute(), (
                            f"{preset_path.name}: blob {bname} leaked outside clean_bin: {bval}"
                        )
                        assert (clean_bin / rel).is_file(), f"{preset_path.name}: missing blob file {bval}"
                elif tok.startswith("--lua-desync="):
                    fn_name = tok[len("--lua-desync=") :].split(":", 1)[0].strip()
                    if fn_name and fn_name != "pass":
                        assert fn_name in std_lua_funcs, (
                            f"{preset_path.name}: non-standard lua function {fn_name}"
                        )
                    for ref in re.findall(r"(?:blob|seqovl_pattern)=([A-Za-z0-9_]+)", tok):
                        if ref in _BUILTIN_WINWS_BLOBS or ref.startswith("0x"):
                            continue
                        assert ref in declared_blobs, (
                            f"{preset_path.name} (game_filter={gf}): undeclared blob {ref}"
                        )


def test_cloud_game_udp_fooling_dns_vpn_and_ipv6_tun(tmp_path: Path) -> None:
    lists_dir = tmp_path / "lists"
    (lists_dir / "zapret2").mkdir(parents=True, exist_ok=True)
    (lists_dir / "zapret2" / "ipset-amazon.txt").write_text("18.0.0.0/8\n", encoding="utf-8")

    winws_args, _ = generate_winws2_config(
        decisions=[],
        strategies={s.id: s for s in DEFAULT_STRATEGIES},
        lists_dir=lists_dir,
        enable_game_udp_dpi=True,
    )
    joined_winws = "\n".join(winws_args)
    assert "--filter-udp=1024-65535" not in winws_args
    assert "1024-65535" not in next(a for a in winws_args if a.startswith("--wf-udp-out="))
    assert "ip_ttl=6" not in joined_winws
    assert "badsum" not in joined_winws

    node = VpnNode(
        tag="FI-VLESS",
        protocol="vless",
        server="198.51.100.10",
        server_port=443,
        raw_outbound={
            "type": "vless",
            "tag": "FI-VLESS",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
        },
    )
    sb_path = tmp_path / "sing-box.json"
    sb_cfg = generate_singbox_config(
        decisions=[
            Decision(network_key="AS1:home:d", domain="blocked.example", protocol=Protocol.TLS, layer="vpn", strategy_id="vpn-select"),
        ],
        vpn_nodes=[node],
        output_path=sb_path,
        base_dns={
            "id": "quad9",
            "name": "Quad9",
            "ip": "9.9.9.9",
            "category": "security",
            "badges": ["DoH"],
            "doh_url": "https://dns.quad9.net/dns-query",
        },
        vpn_processes=["RainbowSix.exe", "upc.exe"],
        mixed_port=2280,
        vpn_probe_port=2281,
    )
    servers_by_tag = {s["tag"]: s for s in sb_cfg["dns"]["servers"]}
    assert "dns-base" in servers_by_tag
    assert "dns-vpn" in servers_by_tag
    assert servers_by_tag["dns-vpn"]["detour"] == "vpn-select"
    assert any(r.get("server") == "dns-vpn" and r.get("strategy") == "ipv4_only" for r in sb_cfg["dns"]["rules"])

    tun_in = next(ib for ib in sb_cfg["inbounds"] if ib["tag"] == "tun-in")
    assert "fdfe:dcba:9876::1/126" in tun_in["address"]
    assert "::1/128" in tun_in["route_exclude_address"]
    assert "fc00::/7" in tun_in["route_exclude_address"]
    assert "fe80::/10" in tun_in["route_exclude_address"]
    assert any(ib["tag"] == "mixed-in" and ib["listen_port"] == 2280 for ib in sb_cfg["inbounds"])
    assert any(ib["tag"] == "vpn-probe-in" and ib["listen_port"] == 2281 for ib in sb_cfg["inbounds"])

    sb_exe = Path("bin/sing-box.exe")
    if sb_exe.is_file():
        proc = subprocess.run([str(sb_exe), "check", "-c", str(sb_path)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, f"sing-box check failed: {proc.stderr}\n{proc.stdout}"


def test_calibration_probes_ubisoft_and_avoids_blind_direct_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert any(b["domain"] == "ubisoft.com" for b in cal_mod.CALIBRATION_BEACONS)

    async def _fake_net(timeout: float = 2.5) -> NetworkFingerprint:
        return NetworkFingerprint(asn=1, kind=NetworkKind.HOME, isp="TestISP")

    monkeypatch.setattr(cal_mod, "detect_network_fingerprint", _fake_net)

    # Case 1: ubisoft.com is throttled/blocked while cloudflare.com is clean -> ubisoft must be direct_dpi
    st1 = Storage(tmp_path / "cal1.db")
    try:
        async def _probe_ubisoft_blocked(dom: str, _timeout: float = 2.5) -> ProbesSummary:
            tls_res = "reset" if dom == "ubisoft.com" else "ok"
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["1.1.1.1"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=12.0, target_ip="1.1.1.1"),
                tls=TlsProbeResult(real_sni=tls_res, neutral_sni="ok", ttfb_ms=15.0),
                stall=StallProbeResult(result="ok", bytes_read=4096, throughput_kbps=5000.0),
                quic=QuicProbeResult(result="ok", rtt_ms=10.0),
            )

        res1 = asyncio.run(
            cal_mod.calibrate_network(
                st1,
                probe_fn=_probe_ubisoft_blocked,
                base_dns_probe_fn=lambda s: asyncio.sleep(0, result={"ok": True, "latency_ms": 10.0, "ip": s["ip"]}),
            )
        )
        modes1 = st1.get_bundle_modes(res1["network_key"])
        assert "ubisoft" not in modes1
    finally:
        st1.close()

    # Case 2: ubisoft.com is genuinely clean even when cloudflare.com has SNI DPI -> direct_clean
    st2 = Storage(tmp_path / "cal2.db")
    try:
        async def _probe_ubisoft_clean(dom: str, _timeout: float = 2.5) -> ProbesSummary:
            tls_res = "reset" if dom == "cloudflare.com" else "ok"
            return ProbesSummary(
                dns=DnsProbeResult(system="ok", doh="ok", doh_ips=["1.1.1.1"]),
                tcp=TcpProbeResult(result="ok", rtt_ms=12.0, target_ip="1.1.1.1"),
                tls=TlsProbeResult(real_sni=tls_res, neutral_sni="ok", ttfb_ms=15.0),
                stall=StallProbeResult(result="ok", bytes_read=4096, throughput_kbps=5000.0),
                quic=QuicProbeResult(result="ok", rtt_ms=10.0),
            )

        res2 = asyncio.run(
            cal_mod.calibrate_network(
                st2,
                probe_fn=_probe_ubisoft_clean,
                base_dns_probe_fn=lambda s: asyncio.sleep(0, result={"ok": True, "latency_ms": 10.0, "ip": s["ip"]}),
            )
        )
        modes2 = st2.get_bundle_modes(res2["network_key"])
        assert "ubisoft" not in modes2
    finally:
        st2.close()


def test_wintun_ru_locale_and_windivert_foreign_service_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    eng.logs_dir.mkdir(parents=True, exist_ok=True)
    (eng.logs_dir / "sing-box.log").write_text(
        "FATAL[0000] configure tun interface: Невозможно создать файл, так как он уже существует.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("netdoctor.core.engine.psutil.net_if_addrs", lambda: {"Ethernet": []})
    assert eng._is_wintun_exists_error() is True

    (eng.logs_dir / "sing-box.log").write_text("unrelated error\n", encoding="utf-8")
    monkeypatch.setattr("netdoctor.core.engine.psutil.net_if_addrs", lambda: {"netdoctor-tun": []})
    assert eng._is_wintun_exists_error() is True

    # Foreign WinDivert SCM cleanup
    expected_bin = tmp_path / "app" / "bin"
    expected_bin.mkdir(parents=True)
    foreign_sys = tmp_path / "other_tool" / "WinDivert64.sys"
    own_sys = expected_bin / "WinDivert64.sys"

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw):
        calls.append(cmd)
        svc = cmd[2]
        if cmd[1] == "qc":
            if svc == "WinDivert":
                return SimpleNamespace(returncode=0, stdout=f"        BINARY_PATH_NAME   : \\??\\{foreign_sys}\n", stderr="")
            return SimpleNamespace(returncode=0, stdout=f"        BINARY_PATH_NAME   : \\??\\{own_sys}\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("netdoctor.supervisor.os.name", "nt")
    monkeypatch.setattr("netdoctor.supervisor._is_admin", lambda: True)
    monkeypatch.setattr("netdoctor.supervisor.subprocess.run", _fake_run)

    cleaned = cleanup_foreign_windivert_service(expected_bin)
    assert cleaned == ["WinDivert"]
    assert ["sc.exe", "stop", "WinDivert"] in calls
    assert ["sc.exe", "delete", "WinDivert"] in calls
    assert ["sc.exe", "delete", "WinDivert14"] not in calls

    for kw in ("hyper-v", "vethernet", "wsl", "vmware", "virtualbox", "warp", "kaspersky", "adguard"):
        assert kw in _VIRTUAL_IFACE_KEYWORDS


def test_httpx_trust_env_false_and_supervisor_meta_adoption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api = ClashApiClient()
    sync_client = api._get_sync_client()
    try:
        assert sync_client._trust_env is False
    finally:
        api.close()

    logs_dir = tmp_path / "logs"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    sup = ProcessSupervisor(bin_dir=bin_dir, logs_dir=logs_dir)
    sup.set_runtime_meta(
        {
            "clash_api_addr": "127.0.0.1:19123",
            "clash_api_secret": "persisted-clash-secret",
            "ruleset_token": "persisted-rs-token",
            "ruleset_port": 19199,
            "mixed_port": 2180,
            "vpn_probe_port": 2181,
            "byedpi_port": 10909,
        }
    )
    meta = read_supervisor_meta(logs_dir=logs_dir)
    assert meta["clash_api_secret"] == "persisted-clash-secret"
    assert meta["ruleset_token"] == "persisted-rs-token"

    monkeypatch.setattr(
        "netdoctor.core.engine.inspect_supervisor_state",
        lambda logs_dir=None: {"sing-box": {"pid": 12345, "running": True}},
    )
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=logs_dir,
        bin_dir=bin_dir,
    )
    assert eng.clash_api.secret == "persisted-clash-secret"
    assert eng.clash_api.controller_addr == "127.0.0.1:19123"
    assert eng.ruleset_server.token == "persisted-rs-token"
    assert eng.ruleset_server.preferred_port == 19199
    assert eng._mixed_port == 2180
    assert eng._vpn_probe_port == 2181
    assert eng._byedpi_port == 10909


def test_reload_requires_admin_and_dynamic_ports_with_fixed_tg_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
        ruleset_port=0,
    )
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: False)
    monkeypatch.setattr(
        eng,
        "_collect_processes_state",
        lambda: {"winws2": {"running": True}, "sing-box": {"running": True}},
    )
    res = eng.set_game_filter(True)
    assert res["requires_admin"] is True
    assert res["reload"]["requires_admin"] is True
    assert "прав" in res["reload_warning"].lower()

    # Dynamic port skips busy socket
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        busy_port = int(srv_sock.getsockname()[1])
        free_port = pick_free_local_port(busy_port)
        assert free_port != busy_port
        assert free_port > 0
    finally:
        srv_sock.close()

    # Fixed tg-ws-proxy port stays 10808 when free, switches with warning only when busy
    monkeypatch.setattr("netdoctor.core.engine.pick_free_local_port", lambda pref, **_kw: pref)
    monkeypatch.setattr("netdoctor.core.engine.is_local_port_busy", lambda _p, **_kw: False)
    eng._allocate_internal_ports(stack_mode="hybrid")
    assert eng.get_tg_ws_port() == 10808
    assert eng._tg_port_warning == ""

    monkeypatch.setattr("netdoctor.core.engine.is_local_port_busy", lambda p, **_kw: p == 10808)
    eng._allocate_internal_ports(stack_mode="hybrid")
    assert eng.get_tg_ws_port() == 10809
    assert "10808" in eng.get_telegram_proxy_info()["port_changed_warning"]


def test_install_bat_and_updater_utf8(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    raw = Path("install.bat").read_bytes()
    assert b"\n" not in raw.replace(b"\r\n", b""), "install.bat must keep CRLF line endings"
    text = raw.decode("utf-8")
    assert "--system-site-packages" not in text
    assert "sys.maxsize > 2**32" in text

    captured: dict[str, object] = {}

    def _fake_sub_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(updater_mod.subprocess, "run", _fake_sub_run)
    updater_mod._run_cmd(["echo", "hi"], cwd=tmp_path)
    kw = captured["kwargs"]
    assert isinstance(kw, dict)
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"
    assert kw["env"]["PYTHONUTF8"] == "1"
    assert kw["env"]["PYTHONIOENCODING"] == "utf-8"
