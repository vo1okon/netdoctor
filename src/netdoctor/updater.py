"""Application version comparison, GitHub Release update checks, and 1-click self-updater."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tomllib
import zipfile
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, distribution as importlib_distribution, version as importlib_version
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from netdoctor import __version__
from netdoctor.paths import resolve_workspace_root
from netdoctor.storage import Storage
from netdoctor.supervisor import _download_bytes, _safe_extract_file, _safe_rel_path

GITHUB_REPO = "vo1okon/netdoctor"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_PAGE = f"https://github.com/{GITHUB_REPO}/releases"
DEFAULT_CHECK_TTL_SEC = 12 * 3600
UPDATE_CACHE_SETTING_KEY = "update_check_cache"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_SEMVER_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.](.+))?$")
_PROJECT_TOP_DIRS: frozenset[str] = frozenset({"src", "presets", "lists", "configs", "tests"})
_ALLOWED_PORTABLE_ROOT_FILES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "install.bat",
        "run.bat",
        "README.md",
        "LICENSES.md",
        ".gitattributes",
        ".gitignore",
    }
)
_ALLOWED_PORTABLE_CONFIG_FILES: frozenset[str] = frozenset(
    {
        "configs/strategies.yaml",
        "configs/targets.yaml",
        "configs/bundles.yaml",
    }
)


def resolve_repo_root(repo_root: Path | None = None) -> Path:
    """Return explicit repo_root or the netdoctor repository/project root."""
    if repo_root is not None:
        return Path(repo_root).resolve()
    cand = Path(__file__).resolve().parents[2]
    if (cand / "pyproject.toml").is_file() or (cand / "configs").is_dir():
        return cand
    return resolve_workspace_root()


def parse_semver(raw: str) -> tuple[int, int, int, int, str]:
    """Parse a SemVer-like string into a comparable tuple (pre-release sorts below final)."""
    cleaned = str(raw or "").strip()
    if cleaned[:1].lower() == "v":
        cleaned = cleaned[1:].strip()
    # Ignore SemVer +build metadata when comparing versions
    cleaned = cleaned.split("+", 1)[0].strip()
    match = _SEMVER_RE.match(cleaned)
    if not match:
        return (0, 0, 0, 0, "")
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    fourth = int(match.group(4) or 0)
    pre = (match.group(5) or "").strip()
    # Pack 4th numeric segment and pre-release flag into slot 3 while keeping 3-part finals as (M, m, p, 1, "")
    release_rank = fourth * 2 + (0 if pre else 1)
    # Zero-pad digit runs so numeric pre-release identifiers compare numerically (e.g. rc10 > rc2)
    pre_key = re.sub(r"\d+", lambda m: str(int(m.group(0))).zfill(20), pre.lower()) if pre else ""
    return (major, minor, patch, release_rank, pre_key)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if `latest` parses as a valid version strictly greater than `current`."""
    latest_tuple = parse_semver(latest)
    if latest_tuple == (0, 0, 0, 0, ""):
        return False
    return latest_tuple > parse_semver(current)


def detect_install_mode(repo_root: Path | None = None) -> str:
    """Detect whether netdoctor runs from a git checkout (`git`) or extracted ZIP (`portable`)."""
    root = resolve_repo_root(repo_root)
    if (root / ".git").exists() and shutil.which("git"):
        return "git"
    return "portable"


def _is_trusted_release_url(url: str) -> bool:
    clean = str(url or "").strip()
    return clean.startswith(
        (
            f"https://github.com/{GITHUB_REPO}/",
            f"https://api.github.com/repos/{GITHUB_REPO}/",
        )
    )


def _is_allowed_portable_relpath(rel: PurePosixPath) -> bool:
    posix = rel.as_posix()
    if posix.startswith(("src/", "presets/", "lists/zapret2/")):
        return True
    if posix in _ALLOWED_PORTABLE_CONFIG_FILES:
        return True
    return posix in _ALLOWED_PORTABLE_ROOT_FILES


def _pick_release_zip_url(release: dict[str, Any], tag_name: str) -> str:
    assets = release.get("assets") or []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").lower()
        dl = str(asset.get("browser_download_url") or "").strip()
        if name.endswith(".zip") and dl:
            return dl
    if tag_name:
        return f"https://github.com/{GITHUB_REPO}/archive/refs/tags/{tag_name}.zip"
    return ""


async def check_for_updates(
    *,
    current_version: str = __version__,
    storage: Storage | None = None,
    force: bool = False,
    ttl_sec: int = DEFAULT_CHECK_TTL_SEC,
    timeout: float = 8.0,
    client: httpx.AsyncClient | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Check GitHub Releases for a newer version of netdoctor with optional SQLite TTL caching."""
    install_mode = detect_install_mode(repo_root)
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="seconds")

    if not force and storage is not None:
        raw_cache = storage.get_setting(UPDATE_CACHE_SETTING_KEY, "")
        if raw_cache:
            try:
                cached = json.loads(raw_cache)
            except (json.JSONDecodeError, TypeError):
                cached = None
            if (
                isinstance(cached, dict)
                and cached.get("ok") is True
                and cached.get("current_version") == current_version
                and cached.get("checked_at")
            ):
                try:
                    checked_dt = datetime.fromisoformat(str(cached["checked_at"]))
                    if checked_dt.tzinfo is None:
                        checked_dt = checked_dt.replace(tzinfo=timezone.utc)
                    if (now_dt - checked_dt).total_seconds() < ttl_sec:
                        return {**cached, "cached": True, "install_mode": install_mode}
                except ValueError:
                    pass

    base_result: dict[str, Any] = {
        "ok": False,
        "update_available": False,
        "current_version": current_version,
        "latest_version": current_version,
        "release_tag": "",
        "release_url": GITHUB_RELEASES_PAGE,
        "download_url": "",
        "published_at": "",
        "release_notes": "",
        "install_mode": install_mode,
        "cached": False,
        "checked_at": now_iso,
        "error": "",
    }

    async def _fetch(active_client: httpx.AsyncClient) -> dict[str, Any]:
        resp = await active_client.get(
            GITHUB_RELEASES_API,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"netdoctor/{current_version}",
            },
        )
        if resp.status_code == 404:
            return {**base_result, "ok": True}
        if not resp.is_success:
            return {**base_result, "error": f"GitHub API HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {**base_result, "error": "Unexpected GitHub Releases API payload"}

        tag_name = str(data.get("tag_name") or "").strip()
        latest_version = tag_name[1:].strip() if tag_name[:1].lower() == "v" else tag_name
        if not latest_version:
            latest_version = current_version

        result = {
            **base_result,
            "ok": True,
            "update_available": is_newer_version(latest_version, current_version),
            "latest_version": latest_version,
            "release_tag": tag_name,
            "release_url": str(data.get("html_url") or GITHUB_RELEASES_PAGE).strip(),
            "download_url": _pick_release_zip_url(data, tag_name),
            "published_at": str(data.get("published_at") or "").strip(),
            "release_notes": str(data.get("body") or "").strip()[:600],
        }
        if storage is not None:
            storage.set_setting(UPDATE_CACHE_SETTING_KEY, json.dumps(result, ensure_ascii=False))
        return result

    try:
        if client is not None:
            return await _fetch(client)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, trust_env=False) as own_client:
            return await _fetch(own_client)
    except Exception as exc:  # noqa: BLE001
        return {**base_result, "error": str(exc)}


def _run_cmd(cmd: list[str], *, cwd: Path, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        creationflags=_NO_WINDOW,
    )


def _cmd_err(proc: subprocess.CompletedProcess[str]) -> str:
    return (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()


def _has_build_setuptools(min_major: int = 68) -> bool:
    try:
        raw_ver = importlib_version("setuptools")
        return int(raw_ver.split(".", 1)[0]) >= min_major
    except (PackageNotFoundError, ValueError, IndexError):
        return False


def _build_pip_install_cmd(*, no_deps: bool = False) -> list[str]:
    cmd = [sys.executable, "-m", "pip", "install", "-e", "."]
    if no_deps:
        cmd.append("--no-deps")
    if _has_build_setuptools():
        cmd.append("--no-build-isolation")
    return cmd


def _is_locked_exe_pip_error(err_text: str) -> bool:
    low = (err_text or "").lower()
    is_lock_err = "winerror 32" in low or "winerror 5" in low or "access is denied" in low
    return is_lock_err and ("netdoctor-gui.exe" in low or "netdoctor.exe" in low)


_EXTRAS_PACKAGES: dict[str, tuple[str, ...]] = {
    "http2": ("h2",),
    "socks": ("socksio",),
}


def _parse_pyproject_meta(root: Path) -> tuple[str, list[str]]:
    pyproject_file = root / "pyproject.toml"
    if not pyproject_file.is_file():
        return "", []
    data = tomllib.loads(pyproject_file.read_text(encoding="utf-8"))
    project = data.get("project") if isinstance(data, dict) else {}
    if not isinstance(project, dict):
        return "", []
    ver = str(project.get("version") or "").strip()
    deps = [d for d in (project.get("dependencies") or []) if isinstance(d, str) and d.strip()]
    return ver, deps


def find_missing_python_deps(root: Path | None = None) -> list[str]:
    """Return dependency specs from pyproject.toml whose distribution or extras are not installed."""
    resolved = resolve_repo_root(root)
    try:
        _, deps = _parse_pyproject_meta(resolved)
    except (OSError, tomllib.TOMLDecodeError):
        return []

    missing: list[str] = []
    for dep in deps:
        pkg_name = re.split(r"[<>=!~;\[\s]", dep, 1)[0].strip()
        if not pkg_name:
            continue
        pkgs_to_check = [pkg_name]
        extras_m = re.search(r"\[([^\]]+)\]", dep)
        if extras_m:
            for extra in extras_m.group(1).split(","):
                pkgs_to_check.extend(_EXTRAS_PACKAGES.get(extra.strip().lower(), ()))
        for check_pkg in pkgs_to_check:
            try:
                importlib_version(check_pkg)
            except PackageNotFoundError:
                missing.append(dep)
                break
    return missing


def ensure_python_deps(
    root: Path | None = None,
    *,
    timeout: float = 120.0,
) -> tuple[bool, list[str], str]:
    """Install any missing Python runtime dependencies declared in pyproject.toml."""
    resolved = resolve_repo_root(root)
    missing = find_missing_python_deps(resolved)
    if not missing:
        return True, [], ""
    proc = _run_cmd([sys.executable, "-m", "pip", "install", *missing], cwd=resolved, timeout=timeout)
    if proc.returncode != 0:
        return False, [], _cmd_err(proc)
    return True, missing, ""


def _sync_editable_metadata_fallback(
    root: Path,
    *,
    timeout: float = 120.0,
    dist_path_override: Path | None = None,
    site_packages_override: Path | None = None,
) -> tuple[bool, str]:
    """Install any missing dependencies directly and sync/recreate editable .dist-info when GUI exe is locked."""
    try:
        new_version, _ = _parse_pyproject_meta(root)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return False, f"Failed to read pyproject.toml: {exc}"

    deps_ok, _installed, deps_err = ensure_python_deps(root, timeout=timeout)
    if not deps_ok:
        return False, deps_err

    dist_dir = dist_path_override
    if dist_dir is None:
        try:
            raw_path = getattr(importlib_distribution("netdoctor"), "_path", None)
            if raw_path is not None:
                dist_dir = Path(raw_path)
        except PackageNotFoundError:
            dist_dir = None

    if dist_dir is not None and dist_dir.is_dir() and new_version:
        meta_file = dist_dir / "METADATA"
        if meta_file.is_file():
            meta_text = meta_file.read_text(encoding="utf-8", errors="replace")
            updated_meta = re.sub(
                r"^Version:\s*.*$",
                f"Version: {new_version}",
                meta_text,
                count=1,
                flags=re.MULTILINE,
            )
            if updated_meta != meta_text:
                meta_file.write_text(updated_meta, encoding="utf-8")
        if dist_dir.name.endswith(".dist-info"):
            target_dir = dist_dir.with_name(f"netdoctor-{new_version}.dist-info")
            if target_dir != dist_dir and not target_dir.exists():
                dist_dir.rename(target_dir)
    elif new_version:
        sp = site_packages_override or Path(sysconfig.get_path("purelib"))
        if sp.is_dir():
            for stale in list(sp.glob("netdoctor-*.dist-info")) + list(sp.glob("__editable__*netdoctor*")):
                if stale.is_dir():
                    shutil.rmtree(stale, ignore_errors=True)
                else:
                    stale.unlink(missing_ok=True)
            src_dir = (root / "src").resolve()
            (sp / f"__editable__.netdoctor-{new_version}.pth").write_text(f"{src_dir}\n", encoding="utf-8")
            recreated_dist = sp / f"netdoctor-{new_version}.dist-info"
            recreated_dist.mkdir(parents=True, exist_ok=True)
            (recreated_dist / "METADATA").write_text(
                f"Metadata-Version: 2.1\nName: netdoctor\nVersion: {new_version}\n",
                encoding="utf-8",
            )
            (recreated_dist / "WHEEL").write_text(
                "Wheel-Version: 1.0\nGenerator: netdoctor-updater\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                encoding="utf-8",
            )

    return True, f"synced editable metadata to {new_version or 'current'}"


def _run_pip_install(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    """Run pip install and recover cleanly when Windows locks running netdoctor-gui.exe (WinError 32)."""
    proc = _run_cmd(cmd, cwd=cwd, timeout=timeout)
    if proc.returncode != 0 and _is_locked_exe_pip_error(_cmd_err(proc)):
        ok, detail = _sync_editable_metadata_fallback(cwd, timeout=timeout)
        if ok:
            return subprocess.CompletedProcess(cmd, 0, stdout=detail, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=detail)
    return proc


def _sync_bins_subprocess(root: Path, bin_dir: Path | None, lists_dir: Path | None, timeout: float) -> tuple[bool, str]:
    if bin_dir is None:
        return True, ""
    cmd = [sys.executable, "-m", "netdoctor.cli", "fetch-bins", "--bin-dir", str(Path(bin_dir).resolve())]
    if lists_dir is not None:
        cmd.extend(["--lists-dir", str(Path(lists_dir).resolve())])
    try:
        proc = _run_cmd(cmd, cwd=root, timeout=max(timeout, 120.0))
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, _cmd_err(proc)
    return True, ""


async def apply_app_update(
    *,
    repo_root: Path | None = None,
    bin_dir: Path | None = None,
    lists_dir: Path | None = None,
    storage: Storage | None = None,
    download_url: str | None = None,
    target_version: str | None = None,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Update netdoctor via `git pull` (git mode) or safe ZIP overlay (portable mode) and sync bins."""
    root = resolve_repo_root(repo_root)
    mode = detect_install_mode(root)

    if mode == "git":
        old_sha = ""
        old_commit = ""
        pulled = False

        def _rollback_git() -> None:
            target = old_sha or old_commit
            if not target:
                return
            try:
                _run_cmd(["git", "reset", "--hard", target], cwd=root, timeout=30.0)
            except (OSError, subprocess.SubprocessError):
                pass

        try:
            status_proc = _run_cmd(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root, timeout=15.0)
            if status_proc.returncode != 0:
                return {"ok": False, "mode": "git", "error": _cmd_err(status_proc)}
            if status_proc.stdout.strip():
                return {
                    "ok": False,
                    "mode": "git",
                    "error": "В репозитории есть незакоммиченные изменения. Сохраните или отмените их перед автообновлением.",
                }

            head_full = _run_cmd(["git", "rev-parse", "HEAD"], cwd=root, timeout=15.0)
            old_sha = head_full.stdout.strip() if head_full.returncode == 0 else ""
            head_before = _run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=root, timeout=15.0)
            old_commit = head_before.stdout.strip() if head_before.returncode == 0 else ""

            fetch_proc = _run_cmd(["git", "fetch", "--tags", "origin"], cwd=root, timeout=60.0)
            if fetch_proc.returncode != 0:
                return {"ok": False, "mode": "git", "error": f"git fetch failed: {_cmd_err(fetch_proc)}"}

            pull_proc = _run_cmd(["git", "pull", "--ff-only"], cwd=root, timeout=60.0)
            if pull_proc.returncode != 0:
                return {"ok": False, "mode": "git", "error": f"git pull failed: {_cmd_err(pull_proc)}"}
            pulled = True

            head_after = _run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=root, timeout=15.0)
            new_commit = head_after.stdout.strip() if head_after.returncode == 0 else ""

            pyproject_changed = True
            if old_commit and new_commit and old_commit != new_commit:
                diff_proc = _run_cmd(["git", "diff", "--name-only", old_commit, new_commit], cwd=root, timeout=15.0)
                if diff_proc.returncode == 0:
                    changed_files = {line.strip() for line in diff_proc.stdout.splitlines() if line.strip()}
                    pyproject_changed = "pyproject.toml" in changed_files
            elif old_commit and new_commit and old_commit == new_commit:
                pyproject_changed = False

            pip_cmd = _build_pip_install_cmd(no_deps=not pyproject_changed)
            pip_proc = _run_pip_install(pip_cmd, cwd=root, timeout=max(timeout, 120.0))
            if pip_proc.returncode != 0:
                _rollback_git()
                return {"ok": False, "mode": "git", "error": f"pip install failed: {_cmd_err(pip_proc)}"}
            deps_ok, py_installed, deps_err = ensure_python_deps(root, timeout=max(timeout, 120.0))
            if not deps_ok:
                _rollback_git()
                return {"ok": False, "mode": "git", "error": f"pip deps failed: {deps_err}"}
        except (OSError, subprocess.SubprocessError) as exc:
            if pulled:
                _rollback_git()
            return {"ok": False, "mode": "git", "error": str(exc)}

        bins_ok, bins_err = _sync_bins_subprocess(root, bin_dir, lists_dir, timeout)
        if not bins_ok:
            return {
                "ok": False,
                "mode": "git",
                "old_commit": old_commit,
                "new_commit": new_commit,
                "error": f"Код обновлён, но не удалось синхронизировать компоненты bin/: {bins_err}",
            }

        if storage is not None:
            storage.set_setting(UPDATE_CACHE_SETTING_KEY, "")
        return {
            "ok": True,
            "mode": "git",
            "old_commit": old_commit,
            "new_commit": new_commit,
            "updated_bins": bool(bin_dir),
            "installed_python_deps": py_installed,
            "restart_required": True,
            "detail": (
                f"Обновлено через git ({old_commit} -> {new_commit})"
                if old_commit and new_commit and old_commit != new_commit
                else f"Код синхронизирован ({new_commit or 'HEAD'})"
            ),
        }

    # Portable (ZIP) mode
    url = str(download_url or "").strip()
    if not _is_trusted_release_url(url):
        return {
            "ok": False,
            "mode": "portable",
            "error": "Не указана доверенная ссылка на ZIP-архив релиза.",
        }

    backups: dict[Path, bytes | None] = {}

    def _restore_backups() -> None:
        for target, old_bytes in backups.items():
            try:
                if old_bytes is None:
                    target.unlink(missing_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(old_bytes)
            except OSError:
                pass

    try:
        archive_bytes = await _download_bytes(url, timeout=timeout, client=client, max_bytes=100 * 1024 * 1024)
        staged: list[tuple[PurePosixPath, bytes]] = []
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            file_infos = [info for info in zf.infolist() if not info.is_dir()]
            # Auto-detect whether archive wraps project files in a single non-project root folder
            top_dirs: set[str] = set()
            all_in_subdir = bool(file_infos)
            for info in file_infos:
                parts = [p for p in info.filename.replace("\\", "/").split("/") if p]
                if len(parts) < 2:
                    all_in_subdir = False
                    break
                top_dirs.add(parts[0])
            strip_root = all_in_subdir and len(top_dirs) == 1 and next(iter(top_dirs)) not in _PROJECT_TOP_DIRS

            for info in file_infos:
                if info.file_size > 50 * 1024 * 1024:
                    raise ValueError(f"Archive entry exceeds 50 MB limit: {info.filename}")
                rel = _safe_rel_path(info.filename, strip_root=strip_root)
                if rel is None or not _is_allowed_portable_relpath(rel):
                    continue
                staged.append((rel, zf.read(info.filename)))
        updated_files = 0
        root_resolved = root.resolve()
        for rel, data in staged:
            target = (root_resolved / rel.as_posix()).resolve()
            if target.is_relative_to(root_resolved) and target not in backups:
                backups[target] = target.read_bytes() if target.is_file() else None
            _safe_extract_file(root, rel, data)
            updated_files += 1
        if updated_files == 0:
            return {
                "ok": False,
                "mode": "portable",
                "error": "В архиве релиза не найдены файлы проекта netdoctor.",
            }
        pip_proc = _run_pip_install(_build_pip_install_cmd(), cwd=root, timeout=max(timeout, 120.0))
        if pip_proc.returncode != 0:
            _restore_backups()
            return {"ok": False, "mode": "portable", "error": f"pip install failed: {_cmd_err(pip_proc)}"}
        deps_ok, py_installed, deps_err = ensure_python_deps(root, timeout=max(timeout, 120.0))
        if not deps_ok:
            _restore_backups()
            return {"ok": False, "mode": "portable", "error": f"pip deps failed: {deps_err}"}
    except Exception as exc:  # noqa: BLE001
        _restore_backups()
        return {"ok": False, "mode": "portable", "error": str(exc)}

    bins_ok, bins_err = _sync_bins_subprocess(root, bin_dir, lists_dir, timeout)
    if not bins_ok:
        return {
            "ok": False,
            "mode": "portable",
            "target_version": target_version or "",
            "updated_files": updated_files,
            "error": f"Файлы обновлены, но не удалось синхронизировать компоненты bin/: {bins_err}",
        }

    if storage is not None:
        storage.set_setting(UPDATE_CACHE_SETTING_KEY, "")
    return {
        "ok": True,
        "mode": "portable",
        "target_version": target_version or "",
        "updated_files": updated_files,
        "updated_bins": bool(bin_dir),
        "installed_python_deps": py_installed,
        "restart_required": True,
        "detail": f"Обновлено {updated_files} файлов из архива релиза",
    }
