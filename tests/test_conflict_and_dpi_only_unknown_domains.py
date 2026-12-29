"""Targeted tests for conflict detector false positives and dpi_only unknown/RU domain handling."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from netdoctor.config_gen import generate_singbox_config
from netdoctor.core.engine import NetdoctorEngine
from netdoctor.probes import detect_external_bypass_active

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SINGBOX_EXE = _REPO_ROOT / "bin" / "sing-box.exe"


def _make_engine(tmp_path: Path) -> NetdoctorEngine:
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    (eng.bin_dir / "lua").mkdir(parents=True, exist_ok=True)
    for fn in ("winws2.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll", "sing-box.exe"):
        (eng.bin_dir / fn).write_bytes(b"MZ")
    for lua in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"):
        (eng.bin_dir / "lua" / lua).write_text("", encoding="utf-8")
    return eng


def _fake_proc(pid: int, name: str, exe: str) -> SimpleNamespace:
    return SimpleNamespace(
        pid=pid,
        info={"pid": pid, "name": name, "exe": exe},
        exe=lambda: exe,
    )


def test_detect_external_bypass_ignores_own_bin_and_tako_tun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    # Own winws2.exe / sing-box.exe / xray.exe under bin_dir must be ignored even with no supervisor_state.json
    own_procs = [
        _fake_proc(101, "winws2.exe", str(bin_dir / "winws2.exe")),
        _fake_proc(102, "sing-box.exe", str(bin_dir / "sing-box.exe")),
        _fake_proc(103, "xray.exe", str(bin_dir / "xray.exe")),
    ]
    monkeypatch.setattr("netdoctor.probes.psutil.process_iter", lambda _attrs=None: own_procs)
    monkeypatch.setattr(
        "netdoctor.probes.psutil.net_if_stats",
        lambda: {
            "tako-tun": SimpleNamespace(isup=True),
            "netdoctor-tun": SimpleNamespace(isup=True),
            "Ethernet": SimpleNamespace(isup=True),
        },
    )
    assert detect_external_bypass_active(logs_dir, bin_dir=bin_dir) is False

    # Fallback bin_dir derivation (logs_dir.parent / "bin") also ignores own binaries
    assert detect_external_bypass_active(logs_dir) is False

    # Foreign winws2.exe outside bin_dir MUST still trigger True
    foreign_procs = [_fake_proc(202, "winws2.exe", r"C:\OtherZapret\winws2.exe")]
    monkeypatch.setattr("netdoctor.probes.psutil.process_iter", lambda _attrs=None: foreign_procs)
    assert detect_external_bypass_active(logs_dir, bin_dir=bin_dir) is True

    # Foreign VPN adapter (e.g. WireGuard / AmneziaWG) MUST still trigger True
    monkeypatch.setattr("netdoctor.probes.psutil.process_iter", lambda _attrs=None: [])
    monkeypatch.setattr(
        "netdoctor.probes.psutil.net_if_stats",
        lambda: {
            "tako-tun": SimpleNamespace(isup=True),
            "AmneziaWG": SimpleNamespace(isup=True),
        },
    )
    assert detect_external_bypass_active(logs_dir, bin_dir=bin_dir) is True


def test_preflight_suppresses_external_bypass_during_transitions_and_grace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    eng._conflict_grace_sec = 0.2
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: True)
    monkeypatch.setattr("netdoctor.core.engine.detect_conflicting_nrpt_rules", lambda: [])
    monkeypatch.setattr(
        "netdoctor.core.engine.detect_external_bypass_active",
        lambda *args, **kwargs: True,
    )

    def _has_ext_bypass() -> bool:
        return any(i["id"] == "external_bypass" for i in eng.run_preflight_checks(stack_mode="dpi_only")["issues"])

    # Steady state reports real external conflict
    assert _has_ext_bypass() is True

    # Suppressed during active transition flags
    for flag in ("_starting", "_stopping", "_mode_switching"):
        setattr(eng, flag, True)
        assert _has_ext_bypass() is False
        setattr(eng, flag, False)

    # Suppressed during grace window right after transition, then resumes
    eng._last_stack_transition_ts = time.monotonic()
    assert _has_ext_bypass() is False
    time.sleep(0.25)
    assert _has_ext_bypass() is True

    # stop_services() invalidates _preflight_cache and starts grace window
    eng._preflight_cache = ("dpi_only", time.monotonic(), {"ok": True, "issues": [{"id": "external_bypass"}]})
    eng.stop_services()
    assert eng._preflight_cache is None
    assert eng._is_external_bypass_check_suppressed() is True


def test_set_stack_mode_invalidates_preflight_cache_and_sets_grace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: False)
    monkeypatch.setattr(eng, "trigger_apply_configs", lambda: {"ok": True})
    monkeypatch.setattr(eng, "flush_windows_dns_cache", lambda: None)
    eng._preflight_cache = ("hybrid", time.monotonic(), {"ok": True, "issues": [{"id": "external_bypass"}]})

    res = eng.set_stack_mode("dpi_only")
    assert res["stack_mode"] == "dpi_only"
    assert eng._preflight_cache is None
    assert eng._mode_switching is False
    assert eng._last_stack_transition_ts > 0.0


def test_dpi_only_unknown_non_ru_dns_doh_and_quic_reject_with_ru_local(tmp_path: Path) -> None:
    cfg_path = tmp_path / "sing-box-dpi-only.json"
    rs_dir = tmp_path / "rules"
    cfg = generate_singbox_config(
        decisions=[],
        vpn_nodes=[],
        output_path=cfg_path,
        ruleset_dir=rs_dir,
        routing_mode="no_vpn",
        quic_policy="reject",
        tun_interface_name="tako-tun-test",
    )

    # DNS: unknown non-RU domains fall through to dns-doh; RU & local zones stay on dns-local
    assert cfg["dns"]["final"] == "dns-doh"
    dns_rules = cfg["dns"]["rules"]
    assert any(r.get("server") == "dns-local" and r.get("rule_set") == ["geosite-ru", "rs-direct"] for r in dns_rules)
    assert any(
        r.get("server") == "dns-local"
        and "localhost" in (r.get("domain") or [])
        and ".local" in (r.get("domain_suffix") or [])
        and ".lan" in (r.get("domain_suffix") or [])
        for r in dns_rules
    )

    # Route: RU/direct rule comes strictly BEFORE catch-all QUIC/UDP-443 reject
    route_rules = cfg["route"]["rules"]
    ru_idx = next(
        i for i, r in enumerate(route_rules)
        if r.get("outbound") == "direct" and r.get("rule_set") == ["geosite-ru", "rs-direct"]
    )
    quic_proto_idx = next(
        i for i, r in enumerate(route_rules)
        if r.get("protocol") == "quic" and r.get("action") == "reject"
    )
    udp443_idx = next(
        i for i, r in enumerate(route_rules)
        if "rule_set" not in r and r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"
    )
    assert ru_idx < quic_proto_idx < udp443_idx

    if _SINGBOX_EXE.is_file():
        chk = subprocess.run([str(_SINGBOX_EXE), "check", "-c", str(cfg_path)], capture_output=True, text=True)
        assert chk.returncode == 0, f"sing-box check failed: {chk.stderr}\n{chk.stdout}"
        assert "WARN" not in (chk.stdout + chk.stderr).upper()


def test_dpi_only_clean_db_slot1_uses_general_best_and_ru_gets_slot0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = _make_engine(tmp_path)
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: False)
    monkeypatch.setattr("netdoctor.core.engine.detect_physical_egress_iface", lambda: 1)

    st = eng._get_storage()
    st.set_setting("stack_mode", "dpi_only")
    eng._seed_default_strategies(st)
    all_tls = [s.id for s in st.get_strategies() if s.protocol.value == "tls" and s.args_template]
    # Pick a strategy that is NOT alphabetically first in tier order to prove general overrides default sort
    chosen_general = sorted(all_tls)[-1]

    nk = eng._resolve_network_info(st)[0]
    st.save_network_profile(
        nk,
        best_tls_strategy=sorted(all_tls)[0],
        best_tls_by_family={"general": chosen_general},
    )
    # Emulate clean DB state where PolicyEngine defaults dpi_only to "direct"
    from netdoctor.core.policy_engine import PolicyEngine

    PolicyEngine(st).set_default_policy("direct", auto_escalate=True)

    applied = eng.trigger_apply_configs(iface=1)
    from netdoctor.config_gen import is_cdn_safe_default_strategy

    strats_by_id = {s.id: s for s in st.get_strategies()}
    slot1_sid = next(sid for sid, slot in eng._dpi_palette_index.items() if slot == 1)
    if is_cdn_safe_default_strategy(strats_by_id[chosen_general]):
        assert slot1_sid == chosen_general
    else:
        assert is_cdn_safe_default_strategy(strats_by_id[slot1_sid])
        assert eng._dpi_palette_index[chosen_general] == 2
    tcp_args = applied["winws2_tcp_args"]
    assert not any("pass:strategy=1" in a for a in tcp_args)

    # When dpi_only_default_route="direct", default_on_dpi flips False (pass:strategy=1 present)
    st.set_setting("dpi_only_default_route", "direct")
    applied_direct = eng.trigger_apply_configs(iface=1)
    assert any("pass:strategy=1" in a for a in applied_direct["winws2_tcp_args"])
    st.set_setting("dpi_only_default_route", "dpi")
    applied = eng.trigger_apply_configs(iface=1)

    # RU domains must be mapped to VERDICT_PASS (slot 0) in dpi_routes.tsv on clean DB
    tsv_lines = (eng.configs_dir / "dpi_routes.tsv").read_text(encoding="utf-8").splitlines()
    routes = {line.split("\t")[0]: int(line.split("\t")[1]) for line in tsv_lines if "\t" in line}
    for ru_dom in ("ru", "xn--p1ai", "gosuslugi.ru", "sberbank.ru", "tbank.ru"):
        assert routes.get(ru_dom) == 0, f"Expected {ru_dom} -> 0 in dpi_routes.tsv, got {routes.get(ru_dom)}"

    # sing-box.json generated in dpi_only must have dns.final == dns-doh and pass check with 0 WARN
    sb_cfg_path = Path(applied["singbox_config"])
    sb_obj = json.loads(sb_cfg_path.read_text(encoding="utf-8"))
    assert sb_obj["dns"]["final"] == "dns-doh"
    if _SINGBOX_EXE.is_file():
        chk = subprocess.run([str(_SINGBOX_EXE), "check", "-c", str(sb_cfg_path)], capture_output=True, text=True)
        assert chk.returncode == 0, f"sing-box check failed: {chk.stderr}\n{chk.stdout}"
        assert "WARN" not in (chk.stdout + chk.stderr).upper()
