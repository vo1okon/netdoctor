from __future__ import annotations

import os
import subprocess
from pathlib import Path

from netdoctor import updater


def test_sync_bins_subprocess_sets_cwd_pythonpath_and_no_window(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "app"
    src_dir = root / "src"
    src_dir.mkdir(parents=True)
    bin_dir = root / "bin"
    captured: list[dict] = []

    def fake_run(cmd, **kwargs):
        captured.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(updater.subprocess, "run", fake_run)
    monkeypatch.delenv("PYTHONPATH", raising=False)

    ok, err = updater._sync_bins_subprocess(root, bin_dir, None, 30.0)
    assert (ok, err) == (True, "")
    call = captured[-1]
    assert call["cwd"] == str(root.resolve())
    assert call["env"]["PYTHONPATH"] == str(src_dir.resolve())
    assert call["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0)

    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "other"))
    ok, err = updater._sync_bins_subprocess(root, bin_dir, None, 30.0)
    assert (ok, err) == (True, "")
    assert captured[-1]["env"]["PYTHONPATH"] == os.pathsep.join(
        [str(src_dir.resolve()), str(tmp_path / "other")]
    )


def test_ensure_src_site_packages_writes_pth_and_removes_stale_copy(tmp_path: Path) -> None:
    root = tmp_path / "app"
    src_pkg = root / "src" / "netdoctor"
    src_pkg.mkdir(parents=True)
    (src_pkg / "__init__.py").write_text('__version__ = "2.0.0"\n', encoding="utf-8")

    sp = root / ".venv" / "Lib" / "site-packages"
    stale_pkg = sp / "netdoctor"
    stale_pkg.mkdir(parents=True)
    (stale_pkg / "__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")

    updater._ensure_src_site_packages(root)

    assert (sp / "netdoctor.pth").read_text(encoding="utf-8").strip() == str((root / "src").resolve())
    assert not stale_pkg.exists()
    assert src_pkg.is_dir()


def test_ensure_src_site_packages_tolerates_locked_dir_and_keeps_src_pkg(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "app"
    src_pkg = root / "src" / "netdoctor"
    src_pkg.mkdir(parents=True)
    (src_pkg / "__init__.py").write_text('__version__ = "2.0.0"\n', encoding="utf-8")

    sp = root / ".venv" / "Lib" / "site-packages"
    stale_pkg = sp / "netdoctor"
    stale_pkg.mkdir(parents=True)

    monkeypatch.setattr(updater.shutil, "rmtree", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("locked")))
    updater._ensure_src_site_packages(root)

    assert (sp / "netdoctor.pth").read_text(encoding="utf-8").strip() == str((root / "src").resolve())
    assert stale_pkg.is_dir()

    updater._ensure_src_site_packages(root, site_packages=root / "src")
    assert src_pkg.is_dir()
