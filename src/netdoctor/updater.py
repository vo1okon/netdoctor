"""Application version comparison, GitHub Release update checks, and 1-click self-updater."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time
import tomllib
import urllib.parse
import zipfile
from collections.abc import Callable
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, distribution as importlib_distribution, version as importlib_version
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from netdoctor import __version__
from netdoctor.paths import resolve_workspace_root
from netdoctor.storage import Storage
from netdoctor.supervisor import (
    MANAGED_SERVICE_NAMES,
    SERVICE_PORTS,
    _download_bytes,
    _safe_extract_file,
    _safe_rel_path,
    cleanup_orphaned_service_processes,
    stop_persisted_supervisor,
    wait_file_handles_released,
    wait_ports_released,
)

GITHUB_REPO = "vo1okon/netdoctor"
GITHUB_REPO_URL = f"https://github.com/{GITHUB_REPO}"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_PAGE = f"https://github.com/{GITHUB_REPO}/releases"
GITHUB_RELEASES_LATEST_PAGE = f"https://github.com/{GITHUB_REPO}/releases/latest"
DEFAULT_CHECK_TTL_SEC = 12 * 3600
UPDATE_CACHE_SETTING_KEY = "update_check_cache"
from netdoctor.paths import hidden_subprocess_kwargs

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
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        ".gitattributes",
        ".gitignore",
    }
)
_ALLOWED_PORTABLE_CONFIG_FILES: frozenset[str] = frozenset(
    {
        "configs/strategies.yaml",
        "configs/targets.yaml",
        "configs/bundles.yaml",
        "configs/services.yaml",
        "configs/rules/geoip-ru.srs",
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


_TRUSTED_RELEASE_MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024


def _is_trusted_release_url(url: str, *, allow_github_cdn: bool = False) -> bool:
    clean = str(url or "").strip()
    if not clean or any(ch.isspace() or ord(ch) < 32 for ch in clean):
        return False
    try:
        parsed = urllib.parse.urlsplit(clean)
        if parsed.scheme.lower() != "https":
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if parsed.port not in (None, 443):
            return False
    except ValueError:
        return False

    raw_path = parsed.path or ""
    if not raw_path or "\\" in raw_path or "\x00" in raw_path:
        return False
    low_raw_path = raw_path.lower()
    if any(tok in low_raw_path for tok in ("%2e", "%2f", "%5c")):
        return False
    unquoted_path = urllib.parse.unquote(raw_path)
    if "\\" in unquoted_path or "\x00" in unquoted_path:
        return False
    if any(seg in (".", "..") for seg in unquoted_path.split("/")):
        return False

    host = (parsed.hostname or "").strip().lower()
    if host == "github.com":
        return raw_path.startswith(
            (
                f"/{GITHUB_REPO}/releases/",
                f"/{GITHUB_REPO}/archive/",
            )
        )
    if host == "api.github.com":
        return raw_path.startswith(f"/repos/{GITHUB_REPO}/")
    if allow_github_cdn:
        if host == "codeload.github.com":
            return raw_path.startswith(f"/{GITHUB_REPO}/")
        if host.endswith(".githubusercontent.com") and len(host) > len(".githubusercontent.com"):
            return True
    return False


async def _guard_release_request(request: httpx.Request) -> None:
    if not _is_trusted_release_url(str(request.url), allow_github_cdn=True):
        raise ValueError(f"Blocked untrusted release redirect URL: {request.url}")


def _derive_release_checksum_urls(download_url: str, target_version: str | None = None) -> list[str]:
    clean = str(download_url or "").strip()
    m_dl = re.match(
        rf"^https://github\.com/{re.escape(GITHUB_REPO)}/releases/download/([^/?#]+)/[^/?#]+$",
        clean,
    )
    if m_dl:
        tag = m_dl.group(1)
        return [f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/SHA256SUMS.txt"]
    m_arch = re.match(
        rf"^https://github\.com/{re.escape(GITHUB_REPO)}/archive/refs/tags/([^/?#]+)\.zip$",
        clean,
    )
    if m_arch:
        tag = m_arch.group(1)
        return [f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/SHA256SUMS.txt"]
    return []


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


def _pick_release_checksum_url(release: dict[str, Any], download_url: str) -> str:
    assets = release.get("assets") or []
    zip_name = PurePosixPath(download_url.split("?", 1)[0]).name.lower() if download_url else ""
    sha256sums_url = ""
    fallback_sum = ""
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").lower()
        dl = str(asset.get("browser_download_url") or "").strip()
        if not dl or not _is_trusted_release_url(dl):
            continue
        if zip_name and name in (f"{zip_name}.sha256", f"{zip_name}.sha256sum"):
            return dl
        if name == "sha256sums.txt":
            sha256sums_url = dl
            continue
        if name.endswith((".sha256", ".sha256sum")) or "checksum" in name or "sha256" in name:
            fallback_sum = fallback_sum or dl
    return sha256sums_url or fallback_sum


def _parse_expected_sha256(checksum_text: str, filename_hint: str = "") -> str:
    hint = PurePosixPath(filename_hint.split("?", 1)[0]).name.lower() if filename_hint else ""
    lines = [line.strip() for line in (checksum_text or "").splitlines() if line.strip() and not line.strip().startswith("#")]
    for line in lines:
        m = re.match(r"^([a-fA-F0-9]{64})(?:\s+\*?(.+))?$", line)
        if not m:
            continue
        digest = m.group(1).lower()
        raw_fname = (m.group(2) or "").strip().replace("\\", "/")
        if raw_fname.startswith("./"):
            raw_fname = raw_fname[2:]
        fname = PurePosixPath(raw_fname).name.lower() if raw_fname else ""
        if hint and fname == hint:
            return digest
        if not fname and len(lines) == 1:
            return digest
    return ""


def _extract_tag_from_release_url(url: str) -> str:
    """Extract a release tag from a GitHub `/releases/tag/<tag>` URL."""
    clean = str(url or "").strip()
    match = re.search(r"/releases/tag/([^/?#]+)", clean)
    return match.group(1).strip() if match else ""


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
                and cached.get("checked_at")
            ):
                cached_cur = str(cached.get("current_version") or "").strip()
                cached_latest = str(cached.get("latest_version") or "").strip()
                still_newer = bool(cached_latest and is_newer_version(cached_latest, current_version))
                if cached_cur != current_version or (bool(cached.get("update_available")) and not still_newer):
                    storage.set_setting(UPDATE_CACHE_SETTING_KEY, "")
                else:
                    try:
                        checked_dt = datetime.fromisoformat(str(cached["checked_at"]))
                        if checked_dt.tzinfo is None:
                            checked_dt = checked_dt.replace(tzinfo=timezone.utc)
                        if (now_dt - checked_dt).total_seconds() < ttl_sec:
                            return {
                                **cached,
                                "current_version": current_version,
                                "update_available": still_newer,
                                "cached": True,
                                "install_mode": install_mode,
                            }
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
        "checksum_url": "",
        "expected_sha256": "",
        "published_at": "",
        "release_notes": "",
        "install_mode": install_mode,
        "cached": False,
        "checked_at": now_iso,
        "error": "",
    }

    async def _fetch_latest_redirect_fallback(active_client: httpx.AsyncClient) -> dict[str, Any] | None:
        try:
            fb_resp = await active_client.get(
                GITHUB_RELEASES_LATEST_PAGE,
                headers={"User-Agent": f"netdoctor/{current_version}"},
                follow_redirects=False,
            )
        except Exception:  # noqa: BLE001
            return None
        loc = str(fb_resp.headers.get("location") or "").strip()
        tag_name = _extract_tag_from_release_url(loc) or _extract_tag_from_release_url(str(fb_resp.url))
        if not tag_name:
            return None
        latest_version = tag_name[1:].strip() if tag_name[:1].lower() == "v" else tag_name
        if not latest_version:
            return None
        asset_url = f"https://github.com/{GITHUB_REPO}/releases/download/{tag_name}/tako-{tag_name}.zip"
        download_url = f"https://github.com/{GITHUB_REPO}/archive/refs/tags/{tag_name}.zip"
        try:
            head_resp = await active_client.head(
                asset_url,
                headers={"User-Agent": f"netdoctor/{current_version}"},
                follow_redirects=False,
            )
            if head_resp.status_code in (200, 301, 302, 303, 307, 308):
                download_url = asset_url
        except Exception:  # noqa: BLE001
            pass
        result = {
            **base_result,
            "ok": True,
            "update_available": is_newer_version(latest_version, current_version),
            "latest_version": latest_version,
            "release_tag": tag_name,
            "release_url": f"https://github.com/{GITHUB_REPO}/releases/tag/{tag_name}",
            "download_url": download_url,
        }
        if storage is not None:
            storage.set_setting(UPDATE_CACHE_SETTING_KEY, json.dumps(result, ensure_ascii=False))
        return result

    async def _fetch(active_client: httpx.AsyncClient) -> dict[str, Any]:
        try:
            resp = await active_client.get(
                GITHUB_RELEASES_API,
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": f"netdoctor/{current_version}",
                },
            )
        except Exception as api_exc:  # noqa: BLE001
            fb = await _fetch_latest_redirect_fallback(active_client)
            if fb is not None:
                return fb
            return {**base_result, "error": str(api_exc)}
        if resp.status_code == 404:
            return {**base_result, "ok": True}
        if resp.status_code in (403, 429) or resp.status_code >= 500:
            fb = await _fetch_latest_redirect_fallback(active_client)
            if fb is not None:
                return fb
            return {**base_result, "error": f"GitHub API HTTP {resp.status_code}"}
        if not resp.is_success:
            return {**base_result, "error": f"GitHub API HTTP {resp.status_code}"}

        data = resp.json()
        if not isinstance(data, dict):
            return {**base_result, "error": "Unexpected GitHub Releases API payload"}

        tag_name = str(data.get("tag_name") or "").strip()
        latest_version = tag_name[1:].strip() if tag_name[:1].lower() == "v" else tag_name
        if not latest_version:
            latest_version = current_version

        dl_url = _pick_release_zip_url(data, tag_name)
        checksum_url = _pick_release_checksum_url(data, dl_url)
        expected_sha256 = ""
        if checksum_url:
            try:
                cs_resp = await active_client.get(checksum_url, headers={"User-Agent": f"netdoctor/{current_version}"})
                if cs_resp.is_success and len(cs_resp.content) <= 262_144:
                    expected_sha256 = _parse_expected_sha256(cs_resp.text, dl_url)
            except Exception:  # noqa: BLE001
                expected_sha256 = ""

        result = {
            **base_result,
            "ok": True,
            "update_available": is_newer_version(latest_version, current_version),
            "latest_version": latest_version,
            "release_tag": tag_name,
            "release_url": str(data.get("html_url") or GITHUB_RELEASES_PAGE).strip(),
            "download_url": dl_url,
            "checksum_url": checksum_url,
            "expected_sha256": expected_sha256,
            "published_at": str(data.get("published_at") or "").strip(),
            "release_notes": str(data.get("body") or "").strip()[:600],
        }
        if storage is not None:
            storage.set_setting(UPDATE_CACHE_SETTING_KEY, json.dumps(result, ensure_ascii=False))
        return result

    try:
        if client is not None:
            return await _fetch(client)
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            trust_env=False,
            event_hooks={"request": [_guard_release_request]},
        ) as own_client:
            return await _fetch(own_client)
    except Exception as exc:  # noqa: BLE001
        return {**base_result, "error": str(exc)}


def _is_netdoctor_module_cmd(cmd: list[str]) -> bool:
    for idx, arg in enumerate(cmd[:-1]):
        if arg == "-m":
            mod = cmd[idx + 1]
            return mod == "netdoctor" or mod.startswith("netdoctor.")
    return False


def _build_python_env(project_root: Path, *, prepend_src: bool = False) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if prepend_src:
        src_path = str(project_root / "src")
        norm_src = os.path.normcase(os.path.normpath(src_path))
        existing = [
            part
            for part in env.get("PYTHONPATH", "").split(os.pathsep)
            if part and os.path.normcase(os.path.normpath(part)) != norm_src
        ]
        env["PYTHONPATH"] = os.pathsep.join([src_path, *existing])
    return env


def _run_cmd(cmd: list[str], *, cwd: Path, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    project_root = Path(cwd)
    env = _build_python_env(project_root, prepend_src=_is_netdoctor_module_cmd(cmd))
    return subprocess.run(
        cmd,
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        **hidden_subprocess_kwargs(),
    )


def _cmd_err(proc: subprocess.CompletedProcess[str]) -> str:
    return (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()


def _has_build_setuptools(min_major: int = 68) -> bool:
    try:
        raw_ver = importlib_version("setuptools")
        return int(raw_ver.split(".", 1)[0]) >= min_major
    except (PackageNotFoundError, ValueError, IndexError):
        return False


def _resolve_console_python(executable: str | Path | None = None) -> str:
    """Return an existing console python.exe path, avoiding pythonw.exe/pythonww.exe in pip/CLI calls."""
    exe = Path(executable or sys.executable)
    name_low = exe.name.lower()
    if re.fullmatch(r"pythonw+\d*(?:\.\d+)*\.exe", name_low):
        candidate = exe.with_name("python.exe")
        if os.path.exists(candidate):
            return str(candidate)
    if os.path.exists(exe):
        return str(exe)
    candidate = exe.with_name("python.exe")
    if os.path.exists(candidate):
        return str(candidate)
    return str(exe)


def _build_pip_install_cmd(*, no_deps: bool = False) -> list[str]:
    cmd = [_resolve_console_python(), "-m", "pip", "install", "--disable-pip-version-check", "-e", "."]
    if no_deps:
        cmd.append("--no-deps")
    if _has_build_setuptools():
        cmd.append("--no-build-isolation")
    return cmd


def _is_locked_exe_pip_error(err_text: str) -> bool:
    low = (err_text or "").lower()
    is_lock_err = "winerror 32" in low or "winerror 5" in low or "access is denied" in low
    return is_lock_err and ("netdoctor-gui.exe" in low or "netdoctor.exe" in low)


def _is_no_record_pip_error(err_text: str) -> bool:
    low = (err_text or "").lower()
    return "uninstall-no-record-file" in low or "no record file was found" in low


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
        pkg_name = re.split(r"[<>=!~;\[\s]", dep, maxsplit=1)[0].strip()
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
    proc = _run_cmd(
        [_resolve_console_python(), "-m", "pip", "install", "--disable-pip-version-check", *missing],
        cwd=resolved,
        timeout=timeout,
    )
    if proc.returncode != 0:
        return False, [], _cmd_err(proc)
    return True, missing, ""


def _resolve_site_packages_dir(root: Path, site_packages: Path | None = None) -> Path | None:
    if site_packages is not None:
        return Path(site_packages)
    win_sp = root / ".venv" / "Lib" / "site-packages"
    if win_sp.is_dir():
        return win_sp
    for posix_sp in (root / ".venv" / "lib").glob("python*/site-packages"):
        if posix_sp.is_dir():
            return posix_sp
    purelib = Path(sysconfig.get_path("purelib")).resolve()
    if purelib.is_dir() and purelib.is_relative_to(root.resolve()):
        return purelib
    return None


def _clean_broken_netdoctor_metadata(root: Path, *, site_packages: Path | None = None) -> list[Path]:
    """Remove netdoctor dist-info/egg-info directories lacking a RECORD file so pip can upgrade cleanly."""
    sp = _resolve_site_packages_dir(root, site_packages)
    if sp is None and site_packages is None:
        purelib = sysconfig.get_path("purelib")
        if purelib:
            sp = Path(purelib).resolve()
    if sp is None or not sp.is_dir():
        return []
    patterns = (
        "netdoctor-*.dist-info",
        "~etdoctor-*.dist-info",
        "netdoctor-*.egg-info",
        "~etdoctor-*.egg-info",
    )
    seen: set[Path] = set()
    removed: list[Path] = []
    for pat in patterns:
        for entry in sp.glob(pat):
            if entry in seen or not entry.is_dir():
                continue
            seen.add(entry)
            if not (entry / "RECORD").is_file():
                shutil.rmtree(entry, ignore_errors=True)
                removed.append(entry)
    return removed


def _remove_stale_netdoctor_metadata(sp: Path, root: Path) -> None:
    if sp.is_dir():
        patterns = (
            "netdoctor-*.dist-info",
            "~etdoctor-*.dist-info",
            "netdoctor-*.egg-info",
            "~etdoctor-*.egg-info",
            "__editable__*netdoctor*",
        )
        seen: set[Path] = set()
        for pat in patterns:
            for stale in sp.glob(pat):
                if stale in seen:
                    continue
                seen.add(stale)
                if stale.is_dir():
                    shutil.rmtree(stale, ignore_errors=True)
                else:
                    stale.unlink(missing_ok=True)
    src_egg = root / "src" / "netdoctor.egg-info"
    if src_egg.is_dir():
        shutil.rmtree(src_egg, ignore_errors=True)


def _generate_missing_entrypoints(root: Path, console_scripts: dict[str, str], gui_scripts: dict[str, str]) -> None:
    scripts_dir = root / ".venv" / "Scripts"
    if not scripts_dir.is_dir():
        return
    missing_console = [f"{name} = {target}" for name, target in console_scripts.items() if not (scripts_dir / f"{name}.exe").is_file()]
    missing_gui = [f"{name} = {target}" for name, target in gui_scripts.items() if not (scripts_dir / f"{name}.exe").is_file()]
    if not missing_console and not missing_gui:
        return
    try:
        from pip._vendor.distlib.scripts import ScriptMaker
    except Exception:  # noqa: BLE001
        return
    maker = ScriptMaker(None, str(scripts_dir))
    maker.clobber = False
    maker.set_mode = False
    maker.variants = {""}
    maker.executable = str(scripts_dir / "python.exe")
    if missing_console:
        maker.make_multiple(missing_console)
    if missing_gui:
        pyw = scripts_dir / "pythonw.exe"
        maker.executable = str(pyw if pyw.is_file() else (scripts_dir / "python.exe"))
        maker.make_multiple(missing_gui, options={"gui": True})


def sync_editable_metadata(
    root: Path | None = None,
    *,
    site_packages: Path | None = None,
    create_entrypoints: bool = False,
) -> tuple[bool, str]:
    """Clean stale/duplicate netdoctor metadata and write fresh editable .pth/.dist-info without setuptools."""
    resolved = resolve_repo_root(root)
    pyproject_file = resolved / "pyproject.toml"
    if not pyproject_file.is_file():
        return False, "pyproject.toml not found"
    try:
        data = tomllib.loads(pyproject_file.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return False, f"Failed to read pyproject.toml: {exc}"
    project = data.get("project") if isinstance(data, dict) else {}
    if not isinstance(project, dict):
        return False, "Invalid pyproject.toml [project]"
    new_version = str(project.get("version") or "").strip()
    if not new_version:
        return False, "Missing project.version in pyproject.toml"
    console_scripts = {
        str(k): str(v) for k, v in (project.get("scripts") or {}).items() if k and v
    } if isinstance(project.get("scripts"), dict) else {}
    gui_scripts = {
        str(k): str(v) for k, v in (project.get("gui-scripts") or {}).items() if k and v
    } if isinstance(project.get("gui-scripts"), dict) else {}

    sp = _resolve_site_packages_dir(resolved, site_packages)
    if sp is not None and sp.is_dir():
        _remove_stale_netdoctor_metadata(sp, resolved)
        src_dir = (resolved / "src").resolve()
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
        ep_lines: list[str] = []
        if console_scripts:
            ep_lines.append("[console_scripts]")
            ep_lines.extend(f"{k} = {v}" for k, v in console_scripts.items())
            ep_lines.append("")
        if gui_scripts:
            ep_lines.append("[gui_scripts]")
            ep_lines.extend(f"{k} = {v}" for k, v in gui_scripts.items())
            ep_lines.append("")
        if ep_lines:
            (recreated_dist / "entry_points.txt").write_text("\n".join(ep_lines), encoding="utf-8")
        record_lines = [
            f"__editable__.netdoctor-{new_version}.pth,,",
            f"netdoctor-{new_version}.dist-info/METADATA,,",
            f"netdoctor-{new_version}.dist-info/WHEEL,,",
        ]
        if ep_lines:
            record_lines.append(f"netdoctor-{new_version}.dist-info/entry_points.txt,,")
        record_lines.append(f"netdoctor-{new_version}.dist-info/RECORD,,")
        (recreated_dist / "RECORD").write_text("\n".join(record_lines) + "\n", encoding="utf-8")
    if create_entrypoints:
        _generate_missing_entrypoints(resolved, console_scripts, gui_scripts)
    return True, f"synced editable metadata to {new_version}"


def _is_setuptools_build_error(err_text: str) -> bool:
    low = (err_text or "").lower()
    return (
        "setuptools" in low
        or "build dependencies" in low
        or "no matching distribution found for setuptools" in low
    )


def _sync_editable_metadata_fallback(
    root: Path,
    *,
    timeout: float = 120.0,
    dist_path_override: Path | None = None,
    site_packages_override: Path | None = None,
) -> tuple[bool, str]:
    """Install any missing dependencies directly and sync/recreate editable .dist-info when GUI exe is locked or setuptools is missing."""
    try:
        new_version, _ = _parse_pyproject_meta(root)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return False, f"Failed to read pyproject.toml: {exc}"

    deps_ok, _installed, deps_err = ensure_python_deps(root, timeout=timeout)
    if not deps_ok:
        return False, deps_err

    dist_dir = dist_path_override
    if dist_dir is None and site_packages_override is None:
        try:
            raw_path = getattr(importlib_distribution("netdoctor"), "_path", None)
            if raw_path is not None:
                cand_dir = Path(raw_path)
                real_sp = _resolve_site_packages_dir(root, None)
                running_purelib = Path(sysconfig.get_path("purelib")).resolve()
                # Never mutate the live .venv when running against a temp/external repo root.
                if cand_dir.parent.resolve() != running_purelib or (
                    real_sp is not None and real_sp.resolve() == running_purelib
                ):
                    if real_sp is None or cand_dir.parent.resolve() != real_sp.resolve():
                        dist_dir = cand_dir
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
            if target_dir != dist_dir:
                if target_dir.exists():
                    shutil.rmtree(target_dir, ignore_errors=True)
                dist_dir.rename(target_dir)
                dist_dir = target_dir
            record_file = dist_dir / "RECORD"
            if not record_file.is_file():
                record_file.write_text(f"{dist_dir.name}/RECORD,,\n", encoding="utf-8")
        return True, f"synced editable metadata to {new_version or 'current'}"

    return sync_editable_metadata(
        root,
        site_packages=site_packages_override,
        create_entrypoints=(site_packages_override is None),
    )


def _run_pip_install(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    """Run pip install and recover cleanly from missing RECORD metadata, locked netdoctor-gui.exe (WinError 32), or missing setuptools."""
    _clean_broken_netdoctor_metadata(cwd)
    proc = _run_cmd(cmd, cwd=cwd, timeout=timeout)
    if proc.returncode != 0:
        err_text = _cmd_err(proc)
        if _is_no_record_pip_error(err_text):
            _clean_broken_netdoctor_metadata(cwd)
            retry_cmd = list(cmd)
            for flag in ("--ignore-installed", "--no-deps"):
                if flag not in retry_cmd:
                    retry_cmd.append(flag)
            proc = _run_cmd(retry_cmd, cwd=cwd, timeout=timeout)
            if proc.returncode == 0:
                return proc
            err_text = _cmd_err(proc)
        if (
            _is_locked_exe_pip_error(err_text)
            or _is_setuptools_build_error(err_text)
            or _is_no_record_pip_error(err_text)
        ):
            ok, detail = _sync_editable_metadata_fallback(cwd, timeout=timeout)
            if ok:
                return subprocess.CompletedProcess(cmd, 0, stdout=detail, stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=detail)
    return proc


def _ensure_src_site_packages(project_root: Path, *, site_packages: Path | None = None) -> None:
    """Ensure .pth points to project_root/src and remove any shadowing site-packages/netdoctor copy."""
    root = Path(project_root).resolve()
    src_dir = root / "src"
    src_pkg = src_dir / "netdoctor"
    if not src_pkg.is_dir():
        return

    candidates: list[Path] = []
    if site_packages is not None:
        candidates.append(Path(site_packages))
    else:
        win_sp = root / ".venv" / "Lib" / "site-packages"
        if win_sp.is_dir():
            candidates.append(win_sp)
        candidates.extend(p for p in (root / ".venv" / "lib").glob("python*/site-packages") if p.is_dir())
        if not candidates:
            purelib = Path(sysconfig.get_path("purelib")).resolve()
            if purelib.is_dir() and purelib.is_relative_to(root):
                candidates.append(purelib)

    seen: set[Path] = set()
    src_pkg_resolved = src_pkg.resolve()
    src_line = str(src_dir)
    for sp in candidates:
        sp_resolved = sp.resolve()
        if not sp_resolved.is_dir() or sp_resolved in seen:
            continue
        seen.add(sp_resolved)
        pth_file = sp_resolved / "netdoctor.pth"
        try:
            current = pth_file.read_text(encoding="utf-8").strip() if pth_file.is_file() else ""
            if current != src_line:
                pth_file.write_text(f"{src_line}\n", encoding="utf-8")
        except OSError:
            pass

        stale_pkg = sp_resolved / "netdoctor"
        if stale_pkg.exists() or stale_pkg.is_symlink():
            try:
                if stale_pkg.resolve() != src_pkg_resolved:
                    if stale_pkg.is_symlink() or not stale_pkg.is_dir():
                        stale_pkg.unlink(missing_ok=True)
                    else:
                        shutil.rmtree(stale_pkg)
            except OSError:
                pass
        if (root / "pyproject.toml").is_file():
            try:
                sync_editable_metadata(root, site_packages=sp_resolved, create_entrypoints=False)
            except OSError:
                pass


def _sync_bins_subprocess(root: Path, bin_dir: Path | None, lists_dir: Path | None, timeout: float) -> tuple[bool, str]:
    if bin_dir is None:
        return True, ""
    project_root = Path(root).resolve()
    cmd = [_resolve_console_python(), "-m", "netdoctor.cli", "fetch-bins", "--bin-dir", str(Path(bin_dir).resolve())]
    if lists_dir is not None:
        cmd.extend(["--lists-dir", str(Path(lists_dir).resolve())])
    try:
        proc = _run_cmd(cmd, cwd=project_root, timeout=max(timeout, 120.0))
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, _cmd_err(proc)
    return True, ""


_UPDATE_LOCKED_BIN_NAMES: tuple[str, ...] = (
    "sing-box.exe",
    "xray.exe",
    "winws2.exe",
    "tg-ws-proxy.exe",
)


def _copy_file_with_retry(src: Path, dst: Path, *, attempts: int = 8, base_delay: float = 0.15) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    max_tries = max(1, int(attempts))
    for attempt in range(1, max_tries + 1):
        try:
            shutil.copy2(src, dst)
            return
        except OSError as exc:
            is_lock = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32)
            if not is_lock or attempt >= max_tries:
                raise
            time.sleep(min(0.6, base_delay * attempt))


def _stop_services_before_update(
    bin_dir: Path | None,
    logs_dir: Path | None = None,
    *,
    pre_stop_fn: Callable[[], Any] | None = None,
    handle_timeout: float = 4.0,
) -> None:
    """Stop all managed child processes and wait for ports/file handles to release before updating."""
    if pre_stop_fn is not None:
        try:
            pre_stop_fn()
        except Exception:  # noqa: BLE001
            pass
    if logs_dir is not None or bin_dir is not None:
        try:
            stop_persisted_supervisor(
                logs_dir=Path(logs_dir) if logs_dir is not None else Path("logs"),
                bin_dir=Path(bin_dir).resolve() if bin_dir is not None else None,
            )
        except Exception:  # noqa: BLE001
            pass
    if bin_dir is not None:
        resolved_bin = Path(bin_dir).resolve()
        try:
            cleanup_orphaned_service_processes(resolved_bin, names=MANAGED_SERVICE_NAMES)
        except Exception:  # noqa: BLE001
            pass
        all_ports = [p for plist in SERVICE_PORTS.values() for p in plist]
        try:
            wait_ports_released(all_ports, timeout=min(3.0, handle_timeout))
        except Exception:  # noqa: BLE001
            pass
        exe_paths = [resolved_bin / name for name in _UPDATE_LOCKED_BIN_NAMES]
        try:
            wait_file_handles_released(exe_paths, timeout=handle_timeout)
        except Exception:  # noqa: BLE001
            pass


async def apply_app_update(
    *,
    repo_root: Path | None = None,
    bin_dir: Path | None = None,
    lists_dir: Path | None = None,
    logs_dir: Path | None = None,
    storage: Storage | None = None,
    download_url: str | None = None,
    expected_sha256: str | None = None,
    target_version: str | None = None,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
    pre_stop_fn: Callable[[], Any] | None = None,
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

            _stop_services_before_update(bin_dir, logs_dir, pre_stop_fn=pre_stop_fn)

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

        _ensure_src_site_packages(root)
        bins_ok, bins_err = _sync_bins_subprocess(root, bin_dir, lists_dir, timeout)
        if not bins_ok:
            _rollback_git()
            try:
                _run_pip_install(_build_pip_install_cmd(no_deps=True), cwd=root, timeout=max(timeout, 60.0))
            except Exception:  # noqa: BLE001
                pass
            return {
                "ok": False,
                "mode": "git",
                "rolled_back": True,
                "old_commit": old_commit,
                "new_commit": new_commit,
                "error": f"Синхронизация bin/ не удалась ({bins_err}), выполнен откат к {old_commit or 'исходному коммиту'}",
            }

        try:
            from netdoctor.tray import ensure_gui_shortcuts

            ensure_gui_shortcuts(root)
        except Exception:  # noqa: BLE001
            pass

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

    backup_dir = Path(tempfile.mkdtemp(prefix="netdoc-upd-bak-"))
    backups: dict[Path, Path | None] = {}
    root_resolved = root.resolve()

    def _restore_backups() -> None:
        for target, bak_file in backups.items():
            try:
                if bak_file is None:
                    target.unlink(missing_ok=True)
                elif bak_file.is_file():
                    _copy_file_with_retry(bak_file, target)
            except OSError:
                pass

    sha256_verified = False
    try:
        own_client: httpx.AsyncClient | None = None
        active_client = client
        if active_client is None:
            own_client = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
                trust_env=False,
                event_hooks={"request": [_guard_release_request]},
            )
            active_client = own_client
        try:
            archive_bytes = await _download_bytes(
                url,
                timeout=timeout,
                client=active_client,
                max_bytes=100 * 1024 * 1024,
            )
            actual_sha = hashlib.sha256(archive_bytes).hexdigest().lower()
            clean_sha = str(expected_sha256 or "").strip().lower()
            if clean_sha:
                if not re.fullmatch(r"[0-9a-f]{64}", clean_sha):
                    return {
                        "ok": False,
                        "mode": "portable",
                        "error": "Некорректный формат контрольной суммы SHA-256 архива обновления.",
                    }
                if not hmac.compare_digest(actual_sha, clean_sha):
                    return {
                        "ok": False,
                        "mode": "portable",
                        "error": f"Не совпала контрольная сумма SHA-256 архива обновления ({actual_sha[:12]} != {clean_sha[:12]}).",
                    }
                sha256_verified = True
            else:
                for cs_url in _derive_release_checksum_urls(url, target_version):
                    try:
                        cs_resp = await active_client.get(
                            cs_url,
                            headers={"User-Agent": f"netdoctor/{__version__}"},
                        )
                    except ValueError:
                        raise
                    except Exception:  # noqa: BLE001
                        continue
                    if cs_resp.status_code == 404:
                        continue
                    if cs_resp.is_success and len(cs_resp.content) <= 262_144:
                        fetched_sha = _parse_expected_sha256(cs_resp.text, url)
                        if fetched_sha:
                            if not hmac.compare_digest(actual_sha, fetched_sha):
                                return {
                                    "ok": False,
                                    "mode": "portable",
                                    "error": f"Не совпала контрольная сумма SHA-256 из SHA256SUMS.txt ({actual_sha[:12]} != {fetched_sha[:12]}).",
                                }
                            sha256_verified = True
                            break
        finally:
            if own_client is not None:
                await own_client.aclose()
        staged: list[tuple[PurePosixPath, bytes]] = []
        total_uncompressed = 0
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
                if stat.S_ISLNK(info.external_attr >> 16):
                    continue
                if info.file_size > 50 * 1024 * 1024:
                    raise ValueError(f"Archive entry exceeds 50 MB limit: {info.filename}")
                total_uncompressed += info.file_size
                if total_uncompressed > _TRUSTED_RELEASE_MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("Archive uncompressed size exceeds 200 MB limit")
                rel = _safe_rel_path(info.filename, strip_root=strip_root)
                if rel is None or not _is_allowed_portable_relpath(rel):
                    continue
                staged.append((rel, zf.read(info.filename)))
        _stop_services_before_update(bin_dir, logs_dir, pre_stop_fn=pre_stop_fn)
        has_ui_dist = any(rel.as_posix() == "src/netdoctor/ui_v2/dist/index.html" for rel, _ in staged)
        if has_ui_dist:
            old_assets_dir = (root_resolved / "src" / "netdoctor" / "ui_v2" / "dist" / "assets").resolve()
            if old_assets_dir.is_relative_to(root_resolved) and old_assets_dir.is_dir():
                for old_file in list(old_assets_dir.iterdir()):
                    if old_file.is_file():
                        bak_path = backup_dir / old_file.relative_to(root_resolved).as_posix()
                        bak_path.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(old_file, bak_path)
                        backups[old_file] = bak_path
                        try:
                            old_file.unlink()
                        except OSError:
                            pass
        updated_files = 0
        for rel, data in staged:
            target = (root_resolved / rel.as_posix()).resolve()
            if not target.is_relative_to(root_resolved):
                raise ValueError(f"Blocked ZipSlip path outside destination: {rel}")
            if target not in backups:
                if target.is_file():
                    bak_path = backup_dir / rel.as_posix()
                    bak_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, bak_path)
                    backups[target] = bak_path
                else:
                    backups[target] = None
            _safe_extract_file(root, rel, data)
            updated_files += 1
        if updated_files == 0:
            return {
                "ok": False,
                "mode": "portable",
                "error": "В архиве релиза не найдены файлы проекта Tako.",
            }
        pip_proc = _run_pip_install(_build_pip_install_cmd(), cwd=root, timeout=max(timeout, 120.0))
        if pip_proc.returncode != 0:
            _restore_backups()
            return {"ok": False, "mode": "portable", "rolled_back": True, "error": f"pip install failed: {_cmd_err(pip_proc)}"}
        deps_ok, py_installed, deps_err = ensure_python_deps(root, timeout=max(timeout, 120.0))
        if not deps_ok:
            _restore_backups()
            return {"ok": False, "mode": "portable", "rolled_back": True, "error": f"pip deps failed: {deps_err}"}

        _ensure_src_site_packages(root)
        bins_ok, bins_err = _sync_bins_subprocess(root, bin_dir, lists_dir, timeout)
        if not bins_ok:
            _restore_backups()
            try:
                _sync_editable_metadata_fallback(root, timeout=max(timeout, 60.0))
            except Exception:  # noqa: BLE001
                pass
            return {
                "ok": False,
                "mode": "portable",
                "rolled_back": True,
                "target_version": target_version or "",
                "updated_files": 0,
                "error": f"Синхронизация bin/ не удалась ({bins_err}), выполнен откат файлов релиза",
            }
    except Exception as exc:  # noqa: BLE001
        _restore_backups()
        return {"ok": False, "mode": "portable", "rolled_back": True, "error": str(exc)}
    finally:
        shutil.rmtree(backup_dir, ignore_errors=True)

    try:
        from netdoctor.tray import ensure_gui_shortcuts

        ensure_gui_shortcuts(root)
    except Exception:  # noqa: BLE001
        pass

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
        "sha256_verified": sha256_verified,
        "detail": f"Обновлено {updated_files} файлов из архива релиза",
    }
