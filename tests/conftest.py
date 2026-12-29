"""Global pytest safety guards preventing tests from stopping live host Tako/sing-box/winws2 processes."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import psutil
import pytest

import netdoctor.cli as cli_mod
import netdoctor.core.engine as engine_mod
import netdoctor.diagnostics_bundle as diag_bundle_mod
import netdoctor.supervisor as sup_mod
import netdoctor.tray as tray_mod
import netdoctor.updater as upd_mod

_REPO_ROOT = Path(__file__).resolve().parents[1]
_REPO_BIN = (_REPO_ROOT / "bin").resolve()
_REPO_LOGS = (_REPO_ROOT / "logs").resolve()
_REAL_PROCESS_ITER = psutil.process_iter
_REAL_PSUTIL_PROCESS = psutil.Process
_REAL_SUBPROCESS_RUN = subprocess.run


def _is_inside(candidate: str | Path | None, base: Path) -> bool:
    if candidate is None:
        return False
    try:
        cand_norm = Path(os.path.normcase(str(Path(candidate).resolve())))
        base_norm = Path(os.path.normcase(str(base.resolve())))
        return cand_norm == base_norm or cand_norm.is_relative_to(base_norm)
    except (OSError, ValueError):
        return False


def _is_live_repo_process(pid: int) -> bool:
    try:
        proc = _REAL_PSUTIL_PROCESS(int(pid))
        exe = proc.exe() or ""
        if _is_inside(exe, _REPO_BIN):
            return True
        if _is_inside(exe, _REPO_ROOT) and Path(exe).name.lower() in {
            "tako.exe",
            "sing-box.exe",
            "winws2.exe",
            "xray.exe",
        }:
            return True
        args = proc.cmdline() or ()
        args_low = " ".join(args[1:]).lower()
        repo_norm = os.path.normcase(str(_REPO_ROOT)).lower()
        full_norm = os.path.normcase(" ".join(args)).lower()
        if repo_norm in full_norm:
            return any(
                tok in args_low
                for tok in ("tako.exe", "sing-box.exe", "winws2.exe", "xray.exe", "tg_ws_proxy.py", "netdoctor")
            )
    except (psutil.Error, OSError, ValueError):
        return False
    return False


def pytest_runtest_setup(item: pytest.Item) -> None:
    try:
        _REPO_LOGS.mkdir(parents=True, exist_ok=True)
        (_REPO_LOGS / "pytest_last_test.txt").write_text(item.nodeid + "\n", encoding="utf-8")
    except OSError:
        pass


@pytest.fixture(autouse=True)
def _guard_live_host_processes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real_cleanup_orphans = sup_mod.cleanup_orphaned_service_processes
    real_stop_persisted = sup_mod.stop_persisted_supervisor
    real_cleanup_windivert = sup_mod.cleanup_foreign_windivert_service
    real_terminate_pid = tray_mod.terminate_pid_gracefully
    real_terminate_tree = sup_mod.terminate_process_tree
    real_setup_logging = diag_bundle_mod.setup_netdoctor_logging

    def _safe_setup_logging(logs_dir: str | Path | None = None, *, level: int = 20) -> Any:
        if logs_dir is None or _is_inside(logs_dir, _REPO_LOGS):
            return real_setup_logging(tmp_path / "_test_logs", level=level)
        return real_setup_logging(logs_dir, level=level)

    def _safe_cleanup_orphans(bin_dir: str | Path, *args: Any, **kwargs: Any) -> list[str]:
        if _is_inside(bin_dir, _REPO_BIN) and sup_mod.psutil.process_iter is _REAL_PROCESS_ITER:
            return []
        return real_cleanup_orphans(bin_dir, *args, **kwargs)

    def _safe_stop_persisted(
        state_path: str | Path | None = None,
        logs_dir: str | Path = Path("logs"),
        bin_dir: str | Path | None = None,
    ) -> list[str]:
        if (
            _is_inside(state_path, _REPO_LOGS)
            or (state_path is None and _is_inside(logs_dir, _REPO_LOGS))
            or _is_inside(bin_dir, _REPO_BIN)
        ):
            return []
        return real_stop_persisted(state_path=state_path, logs_dir=logs_dir, bin_dir=bin_dir)

    def _safe_cleanup_windivert(expected_bin_dir: str | Path) -> list[str]:
        if sup_mod.subprocess.run is _REAL_SUBPROCESS_RUN:
            return []
        return real_cleanup_windivert(expected_bin_dir)

    def _safe_terminate_pid(pid: int, *args: Any, **kwargs: Any) -> bool:
        if tray_mod.psutil.Process is _REAL_PSUTIL_PROCESS and _is_live_repo_process(pid):
            return False
        return real_terminate_pid(pid, *args, **kwargs)

    def _safe_terminate_tree(pid: int, *args: Any, **kwargs: Any) -> bool:
        if sup_mod.psutil.Process is _REAL_PSUTIL_PROCESS and _is_live_repo_process(pid):
            return False
        return real_terminate_tree(pid, *args, **kwargs)

    monkeypatch.setattr(sup_mod, "cleanup_orphaned_service_processes", _safe_cleanup_orphans)
    monkeypatch.setattr(sup_mod, "stop_persisted_supervisor", _safe_stop_persisted)
    monkeypatch.setattr(engine_mod, "stop_persisted_supervisor", _safe_stop_persisted)
    monkeypatch.setattr(cli_mod, "stop_persisted_supervisor", _safe_stop_persisted)
    monkeypatch.setattr(cli_mod, "terminate_pid_gracefully", _safe_terminate_pid)
    monkeypatch.setattr(upd_mod, "stop_persisted_supervisor", _safe_stop_persisted)
    monkeypatch.setattr(upd_mod, "cleanup_orphaned_service_processes", _safe_cleanup_orphans)
    monkeypatch.setattr(sup_mod, "cleanup_foreign_windivert_service", _safe_cleanup_windivert)
    monkeypatch.setattr(tray_mod, "terminate_pid_gracefully", _safe_terminate_pid)
    monkeypatch.setattr(sup_mod, "terminate_process_tree", _safe_terminate_tree)
    monkeypatch.setattr(diag_bundle_mod, "setup_netdoctor_logging", _safe_setup_logging)
    monkeypatch.setattr(engine_mod, "setup_netdoctor_logging", _safe_setup_logging)
