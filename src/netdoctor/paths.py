"""Centralized CWD-independent workspace and Windows system path resolution."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple


def hidden_subprocess_kwargs(*, new_process_group: bool = False) -> dict[str, Any]:
    """Return Windows subprocess kwargs that suppress console/conhost popup windows."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if new_process_group:
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    kwargs: dict[str, Any] = {"creationflags": flags}
    if sys.platform == "win32":
        si_cls = getattr(subprocess, "STARTUPINFO", None)
        if si_cls is not None:
            si = si_cls()
            si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
            si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            kwargs["startupinfo"] = si
    return kwargs


class AppPaths(NamedTuple):
    """Resolved runtime paths anchored to the Netdoctor application root."""

    root: Path
    db_path: Path
    configs_dir: Path
    lists_dir: Path
    logs_dir: Path
    bin_dir: Path


def _looks_like_app_root(p: Path) -> bool:
    return (
        (p / "pyproject.toml").is_file()
        or ((p / "bin").is_dir() and (p / "configs").is_dir())
        or ((p / "presets").is_dir() and (p / "configs").is_dir())
    )


def resolve_workspace_root(db_path: str | Path | None = None, *, cwd: Path | None = None) -> Path:
    """Locate the Netdoctor application root even when launched from System32, Explorer, or site-packages."""
    env_root = os.environ.get("NETDOCTOR_WORKSPACE_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()

    if db_path is not None:
        db_cand = Path(db_path).expanduser()
        if db_cand.is_absolute():
            parent = db_cand.resolve().parent
            if _looks_like_app_root(parent) or (parent / "bin").is_dir() or (parent / "presets").is_dir():
                return parent

    cur = (cwd or Path.cwd()).resolve()
    if _looks_like_app_root(cur):
        return cur

    parents = Path(__file__).resolve().parents
    if len(parents) > 2:
        repo_root = parents[2]
        if _looks_like_app_root(repo_root) or (repo_root / "presets").is_dir():
            return repo_root

    exe = Path(sys.executable).resolve()
    if exe.parent.name.lower() == "scripts" and len(exe.parents) > 2:
        venv_root = exe.parents[2]
        if _looks_like_app_root(venv_root):
            return venv_root

    return cur


def resolve_app_paths(
    db_path: str | Path = "netdoctor.db",
    configs_dir: str | Path = "configs",
    lists_dir: str | Path = "lists",
    logs_dir: str | Path = "logs",
    bin_dir: str | Path = "bin",
    *,
    root: Path | None = None,
) -> AppPaths:
    """Resolve core Netdoctor paths against `root` (or `resolve_workspace_root(db_path)`)."""
    base = root.resolve() if root is not None else resolve_workspace_root(db_path)

    def _res(raw: str | Path) -> Path:
        p = Path(raw).expanduser()
        return p.resolve() if p.is_absolute() else (base / p).resolve()

    return AppPaths(
        root=base,
        db_path=_res(db_path),
        configs_dir=_res(configs_dir),
        lists_dir=_res(lists_dir),
        logs_dir=_res(logs_dir),
        bin_dir=_res(bin_dir),
    )


def get_windows_hosts_path() -> Path:
    """Return the active Windows hosts file path honoring %SystemRoot%."""
    sys_root = (os.environ.get("SystemRoot") or r"C:\Windows").strip() or r"C:\Windows"
    return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"
