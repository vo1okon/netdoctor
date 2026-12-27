"""Tests for Stage 2 portability fixes: AppPaths, Cygwin ASCII staging, slugify collisions, and preflight."""

from __future__ import annotations

import ctypes
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import netdoctor.cli as cli_mod
from netdoctor.cli import _resolve_winws2_live_args, build_winws2_launch_cmd
from netdoctor.config_gen import to_cygwin_safe_path
from netdoctor.core.engine import NetdoctorEngine, _format_process_launch_error
from netdoctor.orchestrators import parse_windows_hosts_file
from netdoctor.paths import resolve_app_paths, resolve_workspace_root
from netdoctor.presets import slugify_preset_id


def test_app_paths_and_cli_gui_ignore_system32_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app_root = tmp_path / "Мой Netdoctor"
    (app_root / "bin").mkdir(parents=True)
    (app_root / "configs").mkdir(parents=True)
    (app_root / "configs" / "targets.yaml").write_text("targets:\n  - domain: discord.com\n", encoding="utf-8")
    (app_root / "pyproject.toml").write_text("[project]\nname='netdoctor'\n", encoding="utf-8")

    fake_sys32 = tmp_path / "System32"
    fake_sys32.mkdir()
    monkeypatch.chdir(fake_sys32)

    assert resolve_workspace_root(app_root / "netdoctor.db") == app_root.resolve()
    paths = resolve_app_paths(root=app_root)
    assert paths.db_path == (app_root / "netdoctor.db").resolve()
    assert paths.bin_dir == (app_root / "bin").resolve()
    assert paths.configs_dir == (app_root / "configs").resolve()

    # cli.cmd_gui from System32 CWD passes resolved workspace paths when --db is under app_root
    captured: dict[str, object] = {}
    monkeypatch.setattr(cli_mod.sys, "platform", "win32")
    monkeypatch.setattr(cli_mod, "_is_admin", lambda: False)
    monkeypatch.setattr(cli_mod, "is_single_instance_running", lambda: False)

    def _fake_elevate(**kwargs):
        captured.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(cli_mod, "elevate_gui", _fake_elevate)
    runner = CliRunner()
    res = runner.invoke(cli_mod.app, ["gui", "--db", str(app_root / "netdoctor.db")])
    assert res.exit_code == 0
    assert captured["working_dir"] == app_root.resolve()
    assert Path(str(captured["configs_dir"])) == (app_root / "configs").resolve()
    assert Path(str(captured["bin_dir"])) == (app_root / "bin").resolve()

    # parse_windows_hosts_file honors %SystemRoot% and finds targets.yaml via workspace fallback
    fake_win = tmp_path / "CustomWin"
    etc_dir = fake_win / "System32" / "drivers" / "etc"
    etc_dir.mkdir(parents=True)
    (etc_dir / "hosts").write_text("45.10.20.30 custom-unlocker.example\n45.10.20.30 discord.com\n0.0.0.0 ad.adobestats.io\n", encoding="utf-8")
    monkeypatch.setenv("SystemRoot", str(fake_win))
    parsed_hosts = parse_windows_hosts_file()
    assert Path(parsed_hosts["path"]) == etc_dir / "hosts"
    assert "custom-unlocker.example" in parsed_hosts["domains"]
    assert "discord.com" not in parsed_hosts["domains"]
    assert "ad.adobestats.io" not in parsed_hosts["domains"]


def test_cygwin_ascii_staging_when_8dot3_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from netdoctor.config_gen import _default_ascii_stage_dir

    # Simulate Cyrillic + spaces directory on a drive with 8.3 short names disabled
    app_root = tmp_path / "Папка Проекта"
    bin_dir = app_root / "bin"
    lists_dir = tmp_path / "Внешние Списки"
    configs_dir = tmp_path / "Внешние Конфиги"
    stage_dir = _default_ascii_stage_dir()
    assert stage_dir is not None and str(stage_dir).isascii() and " " not in str(stage_dir)
    bin_dir.mkdir(parents=True)
    lists_dir.mkdir(parents=True)
    configs_dir.mkdir(parents=True)

    hostlist = lists_dir / "мой список.txt"
    hostlist.write_text("discord.com\nyoutube.com\n", encoding="utf-8")
    wf_part = lists_dir / "мой фильтр.txt"
    wf_part.write_text("udp.DstPort == 443\n", encoding="utf-8")

    # Force GetShortPathNameW to return 0 (no 8.3 names available)
    fake_k32 = SimpleNamespace(GetShortPathNameW=lambda *_a: 0)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(kernel32=fake_k32), raising=False)

    created_staged: list[Path] = []
    try:
        safe_list = to_cygwin_safe_path(hostlist, base_dir=bin_dir, stage_dir=stage_dir)
        assert safe_list.isascii() and " " not in safe_list
        assert Path(safe_list).is_file()
        created_staged.append(Path(safe_list))
        assert Path(safe_list).read_text(encoding="utf-8") == hostlist.read_text(encoding="utf-8")

        # Second call reuses existing staged file idempotently
        mtime_before = Path(safe_list).stat().st_mtime_ns
        safe_list_2 = to_cygwin_safe_path(hostlist, base_dir=bin_dir, stage_dir=stage_dir)
        assert safe_list_2 == safe_list
        assert Path(safe_list_2).stat().st_mtime_ns == mtime_before

        # _resolve_winws2_live_args handles --wf-raw-part=@ and build_winws2_launch_cmd produces ASCII @-file path
        live = _resolve_winws2_live_args(
            [f"--hostlist={hostlist}", f"--wf-raw-part=@{wf_part}"] + ["--lua-desync=pass"] * 10,
            lists_dir,
            bin_path=bin_dir,
        )
        for tok in live:
            if tok.startswith("--wf-raw-part=@"):
                created_staged.append(Path(tok[len("--wf-raw-part=@") :]))
        assert all(tok.isascii() and " " not in tok for tok in live if tok.startswith(("--hostlist=", "--wf-raw-part=")))
        cmd = build_winws2_launch_cmd(
            bin_dir / "winws2.exe",
            live,
            configs_dir=configs_dir,
            bin_path=bin_dir,
            at_file_threshold=50,
        )
        assert len(cmd) == 2 and cmd[1].startswith("@")
        at_path_str = cmd[1][1:]
        created_staged.append(Path(at_path_str))
        assert at_path_str.isascii() and " " not in at_path_str
        assert Path(at_path_str).is_file()
    finally:
        for p in created_staged:
            p.unlink(missing_ok=True)


def test_slugify_preset_id_avoids_mixed_cyrillic_collisions() -> None:
    id_a = slugify_preset_id("Мой пресет 1", prefix="z2")
    id_b = slugify_preset_id("Другой пресет 1", prefix="z2")
    assert id_a != id_b
    assert id_a.startswith("z2_1_") and id_b.startswith("z2_1_")
    assert slugify_preset_id("Мой пресет 1", prefix="z2") == id_a
    # Pure ASCII and pure Cyrillic preserve stable format
    assert slugify_preset_id("My Preset 1", prefix="z2") == "z2_my_preset_1"
    pure_cyr = slugify_preset_id("Ростелеком", prefix="z2")
    assert pure_cyr.startswith("z2_") and len(pure_cyr) == len("z2_") + 10


def test_preflight_checks_and_av_error_formatting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng = NetdoctorEngine(
        db_path=tmp_path / "net.db",
        configs_dir=tmp_path / "configs",
        lists_dir=tmp_path / "lists",
        logs_dir=tmp_path / "logs",
        bin_dir=tmp_path / "bin",
    )
    (eng.bin_dir / "lua").mkdir(parents=True)
    for fn in ("winws2.exe", "WinDivert.dll", "cygwin1.dll", "sing-box.exe"):
        (eng.bin_dir / fn).write_bytes(b"MZ")
    for lua in ("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"):
        (eng.bin_dir / "lua" / lua).write_text("", encoding="utf-8")

    # Missing WinDivert64.sys is surfaced as preflight error
    monkeypatch.setattr("netdoctor.core.engine._is_admin", lambda: True)
    monkeypatch.setattr("netdoctor.core.engine.detect_external_bypass_active", lambda _d: False)
    pf_missing = eng.run_preflight_checks(stack_mode="hybrid")
    assert pf_missing["ok"] is False
    miss_issue = next(i for i in pf_missing["issues"] if i["id"] == "missing_binaries")
    assert "WinDivert64.sys" in miss_issue["detail"]

    # Adding WinDivert64.sys clears the error; BEService.exe does NOT block preflight
    (eng.bin_dir / "WinDivert64.sys").write_bytes(b"MZ")
    pf_ok = eng.run_preflight_checks(stack_mode="hybrid")
    assert pf_ok["ok"] is True
    assert not any(i["severity"] == "error" for i in pf_ok["issues"])

    # tg_port_warning surfaces as preflight issue
    eng._tg_port_warning = "Порт 10808 занят"
    pf_tg = eng.run_preflight_checks(stack_mode="hybrid")
    assert any(i["id"] == "tg_port_changed" for i in pf_tg["issues"])

    # WinError 225 maps to Defender/antivirus guidance
    av_exc = OSError("Virus")
    av_exc.winerror = 225  # type: ignore[attr-defined]
    msg = _format_process_launch_error(av_exc, eng.bin_dir)
    assert "225" in msg and "Defender" in msg
