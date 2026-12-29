"""Process supervisor and external binary downloader/verifier for sing-box, winws2, and tg-ws-proxy."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import io
import json
import logging
import logging.handlers
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import deque
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import httpx
import psutil

from netdoctor import __version__
from netdoctor.probes import clear_bypass_active_cache


DEFAULT_BIN_DIR = Path("bin")
DEFAULT_LISTS_DIR = Path("lists")
from netdoctor.paths import hidden_subprocess_kwargs

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LOG_ROTATE_MAX_BYTES = 2 * 1024 * 1024  # 2 MB cap per log file
LOG_ROTATE_BACKUP_COUNT = 2
_WINDIVERT_OPEN_LOCK = threading.Lock()
_WINDIVERT_RETRY_BACKOFFS: tuple[float, ...] = (0.5, 1.0, 1.5)
_WINDIVERT_INIT_WAIT: float = 1.5


def _is_windivert_dev_not_exist(text: str) -> bool:
    low = (text or "").lower()
    return (
        "a device which does not exist was specified" in low
        or "error_dev_not_exist" in low
        or "error opening filter" in low
    )

# Strictly pinned upstream GitHub release metadata tied to this netdoctor release
UPSTREAM_RELEASES: dict[str, dict[str, str]] = {
    "sing-box": {
        "repo": "SagerNet/sing-box",
        "tag": "v1.14.4",
        "asset_keyword": "windows-amd64.zip",
        "direct_archive": "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-windows-amd64.zip",
        "binary_name": "sing-box.exe",
        "license": "GPL-3.0-or-later (external binary only)",
    },
    "zapret-win-bundle": {
        "repo": "bol-van/zapret-win-bundle",
        "tag": "6b4375fa04f6",
        "commit": "6b4375fa04f6bd7017eec379e16e462d3ea8df66",
        "branch_archive": "https://github.com/bol-van/zapret-win-bundle/archive/6b4375fa04f6bd7017eec379e16e462d3ea8df66.zip",
        "binary_name": "winws2.exe",
        "license": "MIT",
    },
    "tg-ws-proxy": {
        "repo": "Flowseal/tg-ws-proxy",
        "tag": "v1.11.4",
        "exe_url": "https://github.com/Flowseal/tg-ws-proxy/releases/download/v1.11.4/TgWsProxy_windows.exe",
        "source_archive": "https://github.com/Flowseal/tg-ws-proxy/archive/refs/tags/v1.11.4.zip",
        "asset_keyword": "TgWsProxy_windows.exe",
        "binary_name": "TgWsProxy_windows.exe",
        "license": "MIT",
    },
    "zapret-discord-youtube": {
        "repo": "Flowseal/zapret-discord-youtube",
        "tag": "1.10.4",
        "release_archive": "https://github.com/Flowseal/zapret-discord-youtube/releases/download/1.10.4/zapret-discord-youtube-1.10.4.zip",
        "license": "MIT",
    },
    # "byedpi" removed in favor of winws2.
    "xray": {
        "repo": "XTLS/Xray-core",
        "tag": "v26.11.9",
        "asset_keyword": "Xray-windows-64.zip",
        "direct_archive": "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
        "binary_name": "xray.exe",
        "license": "MPL-2.0 (external binary only)",
    },
}


def get_pinned_binary_versions() -> dict[str, str]:
    """Return pinned upstream tag/commit versions for all external binaries."""
    return {
        name: str(meta.get("tag") or "").strip()
        for name, meta in UPSTREAM_RELEASES.items()
        if str(meta.get("tag") or "").strip()
    }


def get_outdated_pinned_artifacts(bin_dir: Path = DEFAULT_BIN_DIR) -> dict[str, dict[str, str]]:
    """Compare bin/manifest.json artifact tags against UPSTREAM_RELEASES pinned tags."""
    bin_path = Path(bin_dir)
    manifest_file = bin_path / "manifest.json"
    if not manifest_file.is_file():
        return {}
    try:
        manifest_obj = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(manifest_obj, dict):
        return {}
    try:
        schema_ver = int(manifest_obj.get("schema_version") or 1)
    except (TypeError, ValueError):
        schema_ver = 1
    artifacts = manifest_obj.get("artifacts", {})
    if not isinstance(artifacts, dict):
        return {}

    check_names = ["sing-box", "zapret-win-bundle", "tg-ws-proxy", "zapret-discord-youtube"]
    if "xray" in artifacts or (bin_path / "xray.exe").is_file():
        check_names.append("xray")

    outdated: dict[str, dict[str, str]] = {}
    for art_name in check_names:
        expected_tag = str(UPSTREAM_RELEASES.get(art_name, {}).get("tag") or "").strip()
        if not expected_tag:
            continue
        art_entry = artifacts.get(art_name)
        if not isinstance(art_entry, dict):
            continue
        recorded_tag = str(art_entry.get("tag") or "").strip()
        if recorded_tag:
            if recorded_tag != expected_tag:
                outdated[art_name] = {"installed": recorded_tag, "expected": expected_tag}
        elif schema_ver >= 2:
            outdated[art_name] = {"installed": "", "expected": expected_tag}
    return outdated


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_rel_path(member_name: str, *, strip_root: bool = True) -> PurePosixPath | None:
    """Validate an archive member path against ZipSlip traversal and optionally strip top-level prefix."""
    normalized = member_name.replace("\\", "/").strip()
    if not normalized or normalized.endswith("/"):
        return None
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return None
    raw_parts = [p for p in normalized.split("/") if p]
    if not raw_parts:
        return None
    for part in raw_parts:
        if part in (".", "..") or ":" in part or "\x00" in part:
            return None
    parts = raw_parts[1:] if strip_root else raw_parts
    if not parts:
        return None
    return PurePosixPath(*parts)


def _write_bytes_atomic(target: Path, data: bytes, *, attempts: int = 8, base_delay: float = 0.15) -> Path:
    """Atomically write bytes to target using a temporary file in the same directory with Windows lock retry."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        max_tries = max(1, int(attempts))
        for attempt in range(1, max_tries + 1):
            try:
                os.replace(tmp_path, target)
                break
            except OSError as exc:
                is_lock = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32)
                if not is_lock or attempt >= max_tries:
                    raise
                time.sleep(min(0.6, base_delay * attempt))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


_MAX_DOWNLOAD_BYTES = 250 * 1024 * 1024
_MAX_UNCOMPRESSED_MEMBER_BYTES = 200 * 1024 * 1024
_STATE_LOCK = threading.RLock()


def _redact_cmd(cmd: Sequence[str]) -> list[str]:
    """Redact sensitive CLI flag values (e.g., `--secret`) before writing supervisor_state.json."""
    out: list[str] = []
    redact_next = False
    for tok in cmd:
        if redact_next:
            out.append("***")
            redact_next = False
            continue
        if tok == "--secret":
            out.append(tok)
            redact_next = True
        elif tok.startswith("--secret="):
            out.append("--secret=***")
        else:
            out.append(tok)
    return out


def _safe_extract_file(dest_root: Path, rel_path: PurePosixPath | Path, data: bytes) -> Path:
    """Write extracted archive bytes ensuring final resolved path stays within dest_root and size bounds."""
    if len(data) > _MAX_UNCOMPRESSED_MEMBER_BYTES:
        raise ValueError(f"Blocked oversized archive entry ({len(data)} bytes): {rel_path}")
    root_resolved = dest_root.resolve()
    target = (root_resolved / Path(*rel_path.parts)).resolve()
    if not target.is_relative_to(root_resolved):
        raise ValueError(f"Blocked ZipSlip path outside destination: {rel_path}")
    return _write_bytes_atomic(target, data)


def _is_pe_binary(path: Path) -> bool:
    """Return True if path exists, is non-empty, and starts with DOS/PE 'MZ' magic bytes."""
    if not path.is_file():
        return False
    try:
        if path.stat().st_size < 2:
            return False
        with path.open("rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


def _is_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


async def _download_bytes(
    url: str,
    *,
    timeout: float,
    client: httpx.AsyncClient | None = None,
    expected_sha256: str | None = None,
    max_bytes: int = _MAX_DOWNLOAD_BYTES,
) -> bytes:
    # shortcut: UPSTREAM_RELEASES entries omit hardcoded sha256 until per-tag manifest pinning is added
    if client is not None:
        resp = await client.get(url)
        resp.raise_for_status()
        data = resp.content
    else:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, trust_env=False) as own_client:
            resp = await own_client.get(url)
            resp.raise_for_status()
            data = resp.content
    if len(data) > max_bytes:
        raise ValueError(f"Downloaded payload exceeds {max_bytes} bytes limit ({len(data)} bytes)")
    if expected_sha256:
        actual = hashlib.sha256(data).hexdigest().lower()
        want = expected_sha256.strip().lower()
        if actual != want:
            raise ValueError(f"SHA-256 mismatch for {url}: expected {want}, got {actual}")
    return data


async def _fetch_zip_binary(
    target_exe: Path,
    url: str,
    exe_filename: str,
    *,
    force: bool = False,
    timeout: float = 60.0,
    client: httpx.AsyncClient | None = None,
    expected_sha256: str | None = None,
) -> Path:
    """Download a pinned ZIP archive and extract a single named executable atomically."""
    target_exe.parent.mkdir(parents=True, exist_ok=True)
    if target_exe.is_file() and target_exe.stat().st_size > 0 and not force:
        return target_exe

    archive_bytes = await _download_bytes(url, timeout=timeout, client=client, expected_sha256=expected_sha256)
    expected_lower = exe_filename.lower()
    with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
        for info in zf.infolist():
            if info.file_size > _MAX_UNCOMPRESSED_MEMBER_BYTES:
                raise ValueError(f"Oversized archive member {info.filename}: {info.file_size} bytes")
            rel = _safe_rel_path(info.filename, strip_root=False)
            if rel is not None and rel.name.lower() == expected_lower:
                _write_bytes_atomic(target_exe, zf.read(info.filename))
                return target_exe
    raise RuntimeError(f"{exe_filename} not found inside downloaded archive")


async def fetch_singbox_binary(
    bin_dir: Path = DEFAULT_BIN_DIR,
    timeout: float = 60.0,
    *,
    force: bool = False,
    client: httpx.AsyncClient | None = None,
) -> Path:
    """Download the pinned SagerNet/sing-box Windows amd64 release binary into bin_dir."""
    return await _fetch_zip_binary(
        Path(bin_dir) / "sing-box.exe",
        UPSTREAM_RELEASES["sing-box"]["direct_archive"],
        "sing-box.exe",
        force=force,
        timeout=timeout,
        client=client,
    )


async def fetch_xray_binary(
    bin_dir: Path = DEFAULT_BIN_DIR,
    timeout: float = 60.0,
    *,
    force: bool = False,
    client: httpx.AsyncClient | None = None,
) -> Path:
    """Download the pinned XTLS/Xray-core Windows amd64 release binary into bin_dir."""
    bin_path = Path(bin_dir)
    xray_exe = await _fetch_zip_binary(
        bin_path / "xray.exe",
        UPSTREAM_RELEASES["xray"]["direct_archive"],
        "xray.exe",
        force=force,
        timeout=timeout,
        client=client,
    )
    manifest_file = bin_path / "manifest.json"
    if manifest_file.is_file() and xray_exe.is_file():
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("artifacts"), dict):
                data["artifacts"]["xray"] = {
                    "tag": UPSTREAM_RELEASES["xray"]["tag"],
                    "source": UPSTREAM_RELEASES["xray"]["direct_archive"],
                    "files": _collect_records("bin", bin_path, [xray_exe]),
                }
                _write_bytes_atomic(manifest_file, (json.dumps(data, indent=2) + "\n").encode("utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return xray_exe


def _sync_blockcheck_fake_bins(bin_dir: Path) -> list[Path]:
    """Copy missing or empty .bin fake payloads referenced by KNOWN_BLOBS from bin/blockcheck/** into bin/files/."""
    blockcheck_dir = bin_dir / "blockcheck"
    if not blockcheck_dir.is_dir():
        return []
    from netdoctor.config_gen import KNOWN_BLOBS

    allowed_names = {
        val[len("@files/") :].strip().lower()
        for val in KNOWN_BLOBS.values()
        if isinstance(val, str) and val.startswith("@files/")
    }
    files_dir = bin_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for src in sorted(blockcheck_dir.rglob("*.bin")):
        if not src.is_file() or src.stat().st_size == 0:
            continue
        if src.name.lower() not in allowed_names:
            continue
        dst = files_dir / src.name
        if not dst.exists() or dst.stat().st_size == 0:
            shutil.copy2(src, dst)
            copied.append(dst)
    return copied


async def fetch_zapret_win_bundle(
    bin_dir: Path = DEFAULT_BIN_DIR,
    *,
    force: bool = False,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Path]:
    """Download bol-van/zapret-win-bundle master.zip and extract winws2, blockcheck2, tools, and cygwin."""
    bin_dir = Path(bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)

    sentinels = {
        "winws2": bin_dir / "winws2.exe",
        "windivert_dll": bin_dir / "WinDivert.dll",
        "windivert_sys": bin_dir / "WinDivert64.sys",
        "cygwin1_dll": bin_dir / "cygwin1.dll",
        "zapret_lib_lua": bin_dir / "lua" / "zapret-lib.lua",
        "windivert_filter_readme": bin_dir / "windivert.filter" / "README.txt",
        "files_quic_google": bin_dir / "files" / "quic_initial_www_google_com.bin",
        "blockcheck2_cmd": bin_dir / "blockcheck" / "blockcheck2.cmd",
        "blockcheck2_sh": bin_dir / "blockcheck" / "zapret2" / "blockcheck2.sh",
        "elevator": bin_dir / "tools" / "elevator.exe",
        "cygwin_bash": bin_dir / "cygwin" / "bin" / "bash.exe",
        "cygwin_cygpath": bin_dir / "cygwin" / "bin" / "cygpath.exe",
    }
    if not force and all(p.exists() and p.stat().st_size > 0 for p in sentinels.values()):
        _sync_blockcheck_fake_bins(bin_dir)
        return sentinels

    url = UPSTREAM_RELEASES["zapret-win-bundle"]["branch_archive"]
    archive_bytes = await _download_bytes(url, timeout=timeout, client=client)

    extracted: dict[str, Path] = {}
    with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = _safe_rel_path(info.filename, strip_root=True)
            if rel is None:
                continue
            parts = rel.parts
            top = parts[0]
            if top == "zapret-winws" and len(parts) > 1:
                sub = PurePosixPath(*parts[1:])
                out = _safe_extract_file(bin_dir, sub, zf.read(info.filename))
                extracted[str(sub)] = out
            elif top in ("blockcheck", "tools", "cygwin") and len(parts) > 1:
                out = _safe_extract_file(bin_dir, rel, zf.read(info.filename))
                extracted[str(rel)] = out

    _sync_blockcheck_fake_bins(bin_dir)
    for key, path in sentinels.items():
        if path.exists():
            extracted.setdefault(key, path)
    return extracted


async def fetch_tg_ws_proxy(
    bin_dir: Path = DEFAULT_BIN_DIR,
    *,
    force: bool = False,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Path]:
    """Download Flowseal/tg-ws-proxy v1.11.4 Windows exe and headless Python source into bin/tg-ws-proxy/."""
    bin_dir = Path(bin_dir)
    tg_dir = bin_dir / "tg-ws-proxy"
    tg_dir.mkdir(parents=True, exist_ok=True)

    exe_path = tg_dir / "TgWsProxy_windows.exe"
    headless_entry = tg_dir / "proxy" / "tg_ws_proxy.py"
    pyproject_path = tg_dir / "pyproject.toml"
    license_path = tg_dir / "LICENSE"
    utils_init = tg_dir / "utils" / "__init__.py"

    sentinels = [exe_path, headless_entry, pyproject_path, license_path, utils_init]
    if not force and all(p.exists() and p.stat().st_size > 0 for p in sentinels):
        return {
            "exe": exe_path,
            "headless": headless_entry,
            "pyproject": pyproject_path,
            "license": license_path,
        }

    meta = UPSTREAM_RELEASES["tg-ws-proxy"]
    extracted: dict[str, Path] = {}

    exe_bytes = await _download_bytes(meta["exe_url"], timeout=timeout, client=client)
    extracted["exe"] = _write_bytes_atomic(exe_path, exe_bytes)

    src_bytes = await _download_bytes(meta["source_archive"], timeout=timeout, client=client)
    with zipfile.ZipFile(io.BytesIO(src_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = _safe_rel_path(info.filename, strip_root=True)
            if rel is None:
                continue
            parts = rel.parts
            if (parts[0] in ("proxy", "utils") and len(parts) > 1) or (
                len(parts) == 1 and parts[0] in ("pyproject.toml", "LICENSE")
            ):
                out = _safe_extract_file(tg_dir, rel, zf.read(info.filename))
                extracted[f"tg-ws-proxy/{rel.as_posix()}"] = out

    extracted["exe"] = exe_path
    extracted["headless"] = headless_entry
    return extracted


async def fetch_zapret_discord_youtube(
    bin_dir: Path = DEFAULT_BIN_DIR,
    lists_dir: Path = DEFAULT_LISTS_DIR,
    presets_dir: Path | None = None,
    *,
    force: bool = False,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, list[Path]]:
    """Download Flowseal/zapret-discord-youtube 1.10.4 zip and extract lists, .bin payloads, and presets."""
    bin_dir = Path(bin_dir).resolve()
    lists_dir = Path(lists_dir).resolve()
    presets_path = Path(presets_dir).resolve() if presets_dir is not None else (bin_dir.parent / "presets")
    zdy_presets_dir = presets_path / "zapret-discord-youtube"
    files_dir = bin_dir / "files"

    lists_dir.mkdir(parents=True, exist_ok=True)
    zdy_presets_dir.mkdir(parents=True, exist_ok=True)
    files_dir.mkdir(parents=True, exist_ok=True)

    sentinel_lists = [
        lists_dir / "list-general.txt",
        lists_dir / "list-google.txt",
        lists_dir / "list-exclude.txt",
        lists_dir / "ipset-exclude.txt",
        lists_dir / "ipset-all.txt",
        lists_dir / "ipset-all.txt.backup",
    ]
    sentinel_presets = [
        zdy_presets_dir / "general.bat",
        zdy_presets_dir / "service.bat",
        zdy_presets_dir / "utils" / "targets.txt",
    ]
    sentinel_bin = files_dir / "tls_clienthello_www_google_com.bin"

    if (
        not force
        and all(p.exists() and p.stat().st_size > 0 for p in sentinel_lists + sentinel_presets)
        and sentinel_bin.exists()
        and sentinel_bin.stat().st_size > 0
    ):
        return {
            "lists": [p for p in sorted(lists_dir.iterdir()) if p.is_file()],
            "blobs": [p for p in sorted(files_dir.glob("*.bin")) if p.is_file()],
            "presets": [p for p in sorted(zdy_presets_dir.rglob("*")) if p.is_file()],
        }

    url = UPSTREAM_RELEASES["zapret-discord-youtube"]["release_archive"]
    archive_bytes = await _download_bytes(url, timeout=timeout, client=client)

    extracted_lists: list[Path] = []
    extracted_blobs: list[Path] = []
    extracted_presets: list[Path] = []

    with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = _safe_rel_path(info.filename, strip_root=True)
            if rel is None:
                continue
            parts = rel.parts
            if parts[0] == "lists" and len(parts) > 1:
                if parts[-1].lower() == "exclude_vpn_ips.txt":
                    continue
                sub = PurePosixPath(*parts[1:])
                out = _safe_extract_file(lists_dir, sub, zf.read(info.filename))
                extracted_lists.append(out)
            elif parts[0] == "bin" and len(parts) == 2 and parts[1].lower().endswith(".bin"):
                # Skip winws.exe, WinDivert.dll, WinDivert64.sys, cygwin1.dll to avoid overwriting zapret-win-bundle
                out = _safe_extract_file(files_dir, PurePosixPath(parts[1]), zf.read(info.filename))
                extracted_blobs.append(out)
            elif len(parts) == 1 and (
                parts[0] == "service.bat" or (parts[0].startswith("general") and parts[0].endswith(".bat"))
            ):
                out = _safe_extract_file(zdy_presets_dir, PurePosixPath(parts[0]), zf.read(info.filename))
                extracted_presets.append(out)
            elif parts == ("utils", "targets.txt"):
                out = _safe_extract_file(zdy_presets_dir, rel, zf.read(info.filename))
                extracted_presets.append(out)

    return {
        "lists": extracted_lists,
        "blobs": extracted_blobs,
        "presets": extracted_presets,
    }


def _file_record(root_kind: str, root_dir: Path, path: Path) -> dict[str, Any]:
    rel = path.resolve().relative_to(root_dir.resolve()).as_posix()
    return {
        "root": root_kind,
        "relpath": rel,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def _collect_records(root_kind: str, root_dir: Path, paths: list[Path]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for p in paths:
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                records.append(_file_record(root_kind, root_dir, p))
    return sorted(records, key=lambda r: (r["root"], r["relpath"]))


async def fetch_all_bins(
    bin_dir: Path = DEFAULT_BIN_DIR,
    lists_dir: Path = DEFAULT_LISTS_DIR,
    presets_dir: Path | None = None,
    *,
    force: bool = False,
    timeout: float = 120.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Orchestrate all 5 upstream artifact fetchers, keeping existing sing-box.exe protected, and write manifest.json."""
    bin_dir = Path(bin_dir).resolve()
    lists_dir = Path(lists_dir).resolve()
    presets_path = Path(presets_dir).resolve() if presets_dir is not None else (bin_dir.parent / "presets")
    bin_dir.mkdir(parents=True, exist_ok=True)
    lists_dir.mkdir(parents=True, exist_ok=True)
    presets_path.mkdir(parents=True, exist_ok=True)

    singbox_preexisted = (bin_dir / "sing-box.exe").exists()
    outdated = get_outdated_pinned_artifacts(bin_dir)

    bak_root = Path(tempfile.mkdtemp(prefix="netdoc-bins-bak-"))
    snapshot_roots: list[tuple[str, Path]] = [
        ("bin", bin_dir),
        ("lists", lists_dir),
        ("presets", presets_path / "zapret-discord-youtube"),
    ]
    pre_existing: dict[tuple[str, str], Path] = {}
    for root_name, root_dir in snapshot_roots:
        if root_dir.exists():
            dst_root = bak_root / root_name
            for src_file in root_dir.rglob("*"):
                if src_file.is_file():
                    rel_posix = src_file.relative_to(root_dir).as_posix()
                    dst_file = dst_root / rel_posix
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_file, dst_file)
                    pre_existing[(root_name, rel_posix)] = dst_file

    def _rollback_fetched_trees() -> None:
        for root_name, root_dir in snapshot_roots:
            if root_dir.exists():
                for cur_file in list(root_dir.rglob("*")):
                    if cur_file.is_file():
                        rel_posix = cur_file.relative_to(root_dir).as_posix()
                        if (root_name, rel_posix) not in pre_existing:
                            try:
                                cur_file.unlink(missing_ok=True)
                            except OSError:
                                pass
            for (r_name, rel_posix), bak_file in pre_existing.items():
                if r_name != root_name:
                    continue
                target_file = root_dir / rel_posix
                try:
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(bak_file, target_file)
                except OSError:
                    pass

    async def _run(active_client: httpx.AsyncClient) -> dict[str, Any]:
        # Protect pre-existing sing-box.exe unless missing or its manifest tag changed in this release
        singbox_exe = await fetch_singbox_binary(
            bin_dir, timeout=timeout, force=("sing-box" in outdated), client=active_client
        )
        zapret_files = await fetch_zapret_win_bundle(
            bin_dir, force=force or ("zapret-win-bundle" in outdated), timeout=timeout, client=active_client
        )
        tg_files = await fetch_tg_ws_proxy(
            bin_dir, force=force or ("tg-ws-proxy" in outdated), timeout=timeout, client=active_client
        )
        zdy_files = await fetch_zapret_discord_youtube(
            bin_dir,
            lists_dir,
            presets_path,
            force=force or ("zapret-discord-youtube" in outdated),
            timeout=timeout,
            client=active_client,
        )
        xray_exe = bin_dir / "xray.exe"
        try:
            xray_exe = await fetch_xray_binary(
                bin_dir, force=force or ("xray" in outdated), timeout=timeout, client=active_client
            )
        except Exception:  # noqa: BLE001
            pass

        zapret_tracked = [
            bin_dir / "winws2.exe",
            bin_dir / "WinDivert.dll",
            bin_dir / "WinDivert64.sys",
            bin_dir / "cygwin1.dll",
            *(sorted((bin_dir / "lua").glob("*.lua")) if (bin_dir / "lua").exists() else []),
            *(sorted((bin_dir / "windivert.filter").glob("*")) if (bin_dir / "windivert.filter").exists() else []),
            bin_dir / "blockcheck" / "blockcheck2.cmd",
            bin_dir / "blockcheck" / "blockcheck2-kyber.cmd",
            bin_dir / "blockcheck" / "zapret2" / "blockcheck2.sh",
            bin_dir / "tools" / "elevator.exe",
            bin_dir / "cygwin" / "bin" / "bash.exe",
            bin_dir / "cygwin" / "bin" / "cygpath.exe",
        ]
        tg_tracked = [
            bin_dir / "tg-ws-proxy" / "TgWsProxy_windows.exe",
            *(sorted((bin_dir / "tg-ws-proxy" / "proxy").rglob("*.py")) if (bin_dir / "tg-ws-proxy" / "proxy").exists() else []),
            *(sorted((bin_dir / "tg-ws-proxy" / "utils").rglob("*.py")) if (bin_dir / "tg-ws-proxy" / "utils").exists() else []),
            bin_dir / "tg-ws-proxy" / "pyproject.toml",
            bin_dir / "tg-ws-proxy" / "LICENSE",
        ]
        zdy_bin_tracked = sorted((bin_dir / "files").glob("*.bin")) if (bin_dir / "files").exists() else []
        zdy_list_tracked = [
            lists_dir / name
            for name in (
                "list-general.txt",
                "list-google.txt",
                "list-exclude.txt",
                "ipset-exclude.txt",
                "ipset-all.txt",
                "ipset-all.txt.backup",
            )
            if (lists_dir / name).exists()
        ]
        zdy_preset_tracked = (
            sorted((presets_path / "zapret-discord-youtube").rglob("*"))
            if (presets_path / "zapret-discord-youtube").exists()
            else []
        )

        manifest_data: dict[str, Any] = {
            "schema_version": 2,
            "netdoctor_version": __version__,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "artifacts": {
                "sing-box": {
                    "tag": UPSTREAM_RELEASES["sing-box"]["tag"],
                    "source": (
                        "preinstalled"
                        if (singbox_preexisted and "sing-box" not in outdated)
                        else UPSTREAM_RELEASES["sing-box"]["direct_archive"]
                    ),
                    "protected": True,
                    "files": _collect_records("bin", bin_dir, [singbox_exe]),
                },
                "zapret-win-bundle": {
                    "tag": UPSTREAM_RELEASES["zapret-win-bundle"]["tag"],
                    "commit": UPSTREAM_RELEASES["zapret-win-bundle"]["commit"],
                    "source": UPSTREAM_RELEASES["zapret-win-bundle"]["branch_archive"],
                    "files": _collect_records("bin", bin_dir, zapret_tracked),
                },
                "tg-ws-proxy": {
                    "tag": UPSTREAM_RELEASES["tg-ws-proxy"]["tag"],
                    "source": UPSTREAM_RELEASES["tg-ws-proxy"]["source_archive"],
                    "exe_url": UPSTREAM_RELEASES["tg-ws-proxy"]["exe_url"],
                    "files": _collect_records("bin", bin_dir, tg_tracked),
                },
                "zapret-discord-youtube": {
                    "tag": UPSTREAM_RELEASES["zapret-discord-youtube"]["tag"],
                    "source": UPSTREAM_RELEASES["zapret-discord-youtube"]["release_archive"],
                    "files": [
                        *_collect_records("bin", bin_dir, zdy_bin_tracked),
                        *_collect_records("lists", lists_dir, zdy_list_tracked),
                        *_collect_records("presets", presets_path, zdy_preset_tracked),
                    ],
                },
            },
        }
        if xray_exe.is_file():
            manifest_data["artifacts"]["xray"] = {
                "tag": UPSTREAM_RELEASES["xray"]["tag"],
                "source": UPSTREAM_RELEASES["xray"]["direct_archive"],
                "files": _collect_records("bin", bin_dir, [xray_exe]),
            }
        manifest_path = bin_dir / "manifest.json"
        _write_bytes_atomic(manifest_path, (json.dumps(manifest_data, indent=2) + "\n").encode("utf-8"))
        return {
            "manifest_path": manifest_path,
            "sing-box": singbox_exe,
            "zapret-win-bundle": zapret_files,
            "tg-ws-proxy": tg_files,
            "zapret-discord-youtube": zdy_files,
        }

    try:
        if client is not None:
            return await _run(client)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, trust_env=False) as own_client:
            return await _run(own_client)
    except Exception:
        _rollback_fetched_trees()
        raise
    finally:
        shutil.rmtree(bak_root, ignore_errors=True)


def verify_binaries(
    bin_dir: str | Path = DEFAULT_BIN_DIR,
    lists_dir: str | Path = DEFAULT_LISTS_DIR,
    presets_dir: str | Path | None = None,
    *,
    run_checks: bool = True,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Verify presence, PE headers, companion files, manifest hashes, and non-destructive runnability."""
    bin_path = Path(bin_dir).resolve()
    lists_path = Path(lists_dir).resolve()
    presets_path = Path(presets_dir).resolve() if presets_dir is not None else (bin_path.parent / "presets")
    is_admin = _is_admin()

    tools: dict[str, dict[str, Any]] = {}

    # 1. sing-box
    sb_exe = bin_path / "sing-box.exe"
    sb_pe = _is_pe_binary(sb_exe)
    sb_info: dict[str, Any] = {
        "exists": sb_exe.is_file(),
        "pe_valid": sb_pe,
        "path": str(sb_exe),
        "size": sb_exe.stat().st_size if sb_exe.is_file() else 0,
        "sha256": sha256_file(sb_exe) if sb_exe.is_file() else None,
        "runnable": None,
        "version": None,
        "config_checked": False,
        "config_ok": None,
        "status": "missing",
        "detail": "",
    }
    if sb_pe:
        if run_checks:
            try:
                proc = subprocess.run(
                    [str(sb_exe), "version"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    **hidden_subprocess_kwargs(),
                )
                out = (proc.stdout or proc.stderr or "").strip()
                first_line = out.splitlines()[0] if out else ""
                sb_info["version"] = first_line
                sb_info["runnable"] = proc.returncode == 0
                cfg = bin_path.resolve().parent / "configs" / "sing-box.json"
                if cfg.is_file():
                    sb_info["config_checked"] = True
                    chk = subprocess.run(
                        [str(sb_exe), "check", "-c", str(cfg)],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout,
                        **hidden_subprocess_kwargs(),
                    )
                    sb_info["config_ok"] = chk.returncode == 0
                    if chk.returncode != 0:
                        sb_info["status"] = "error"
                        sb_info["detail"] = (chk.stderr or chk.stdout or "sing-box check failed").strip()
                if sb_info["status"] != "error":
                    if sb_info["runnable"]:
                        sb_info["status"] = "ok"
                        sb_info["detail"] = first_line or "ok"
                    else:
                        sb_info["status"] = "error"
                        sb_info["detail"] = f"version exit {proc.returncode}"
            except Exception as exc:
                sb_info["runnable"] = False
                sb_info["status"] = "error"
                sb_info["detail"] = str(exc)
        else:
            sb_info["status"] = "ok"
            sb_info["detail"] = "PE present (checks skipped)"
    elif sb_exe.is_file():
        sb_info["status"] = "error"
        sb_info["detail"] = "Invalid PE header"
    else:
        sb_info["detail"] = "sing-box.exe not found"
    tools["sing-box"] = sb_info

    # 2. winws2
    winws_exe = bin_path / "winws2.exe"
    winws_pe = _is_pe_binary(winws_exe)
    lua_files = list((bin_path / "lua").glob("*.lua")) if (bin_path / "lua").is_dir() else []
    files_entries = [p for p in (bin_path / "files").iterdir() if p.is_file()] if (bin_path / "files").is_dir() else []
    filter_entries = (
        [p for p in (bin_path / "windivert.filter").iterdir() if p.is_file()]
        if (bin_path / "windivert.filter").is_dir()
        else []
    )
    supporting = {
        "WinDivert.dll": (bin_path / "WinDivert.dll").is_file() and (bin_path / "WinDivert.dll").stat().st_size > 0,
        "WinDivert64.sys": (bin_path / "WinDivert64.sys").is_file() and (bin_path / "WinDivert64.sys").stat().st_size > 0,
        "cygwin1.dll": (bin_path / "cygwin1.dll").is_file() and (bin_path / "cygwin1.dll").stat().st_size > 0,
        "lua": len(lua_files) >= 1,
        "files": len(files_entries) >= 1,
        "windivert.filter": len(filter_entries) >= 1,
    }
    winws_info: dict[str, Any] = {
        "exists": winws_exe.is_file(),
        "pe_valid": winws_pe,
        "path": str(winws_exe),
        "size": winws_exe.stat().st_size if winws_exe.is_file() else 0,
        "sha256": sha256_file(winws_exe) if winws_exe.is_file() else None,
        "supporting_files": supporting,
        "uac_required": False,
        "runnable": None,
        "status": "missing",
        "detail": "",
    }
    if winws_pe and all(supporting.values()):
        if run_checks:
            try:
                proc = subprocess.run(
                    [str(winws_exe.resolve()), "--version"],
                    cwd=str(bin_path.resolve()),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    **hidden_subprocess_kwargs(),
                )
                combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                if proc.returncode in (0, 1):
                    winws_info["runnable"] = True
                    winws_info["status"] = "ok"
                    winws_info["detail"] = combined.splitlines()[0] if combined else f"exit {proc.returncode}"
                else:
                    winws_info["runnable"] = False
                    winws_info["status"] = "error"
                    winws_info["detail"] = f"exit {proc.returncode}"
            except OSError as exc:
                if getattr(exc, "winerror", None) == 740:
                    winws_info["uac_required"] = True
                    winws_info["runnable"] = None
                    winws_info["status"] = "warn_uac"
                    winws_info["detail"] = "Requires UAC elevation (WinError 740); binary & supporting files present"
                else:
                    winws_info["runnable"] = False
                    winws_info["status"] = "error"
                    winws_info["detail"] = str(exc)
            except Exception as exc:
                winws_info["runnable"] = False
                winws_info["status"] = "error"
                winws_info["detail"] = str(exc)
        else:
            winws_info["status"] = "ok"
            winws_info["detail"] = "PE & companion files present (checks skipped)"
    else:
        missing_parts = [k for k, v in supporting.items() if not v]
        winws_info["status"] = "missing" if not winws_exe.is_file() else "error"
        winws_info["detail"] = (
            "winws2.exe missing or invalid PE"
            if not winws_pe
            else f"Missing supporting files: {', '.join(missing_parts)}"
        )
    tools["winws2"] = winws_info

    # 3. blockcheck2
    bc_cmd = bin_path / "blockcheck" / "blockcheck2.cmd"
    bc_sh = bin_path / "blockcheck" / "zapret2" / "blockcheck2.sh"
    bc_fake_dir = bin_path / "blockcheck" / "zapret" / "files" / "fake"
    bc_bash = bin_path / "cygwin" / "bin" / "bash.exe"
    bc_cygpath = bin_path / "cygwin" / "bin" / "cygpath.exe"
    bc_elevator = bin_path / "tools" / "elevator.exe"
    bc_checks = {
        "blockcheck2.cmd": bc_cmd.is_file() and bc_cmd.stat().st_size > 0,
        "blockcheck2.sh": bc_sh.is_file() and bc_sh.stat().st_size > 0,
        "fake_payloads": bc_fake_dir.is_dir() and any(bc_fake_dir.iterdir()),
        "cygwin_bash": _is_pe_binary(bc_bash),
        "cygwin_cygpath": _is_pe_binary(bc_cygpath),
        "elevator": _is_pe_binary(bc_elevator),
    }
    bc_info: dict[str, Any] = {
        "exists": bc_cmd.is_file(),
        "path": str(bc_cmd),
        "sha256": sha256_file(bc_cmd) if bc_cmd.is_file() else None,
        "components": bc_checks,
        "runnable": None,
        "status": "missing",
        "detail": "",
    }
    if all(bc_checks.values()):
        if run_checks:
            try:
                proc = subprocess.run(
                    [str(bc_cygpath), "--help"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    **hidden_subprocess_kwargs(),
                )
                bc_info["runnable"] = proc.returncode == 0
                if proc.returncode == 0:
                    bc_info["status"] = "ok"
                    bc_info["detail"] = "blockcheck2 tree & cygpath verified"
                else:
                    bc_info["status"] = "error"
                    bc_info["detail"] = f"cygpath --help exit {proc.returncode}"
            except Exception as exc:
                bc_info["runnable"] = False
                bc_info["status"] = "error"
                bc_info["detail"] = str(exc)
        else:
            bc_info["status"] = "ok"
            bc_info["detail"] = "blockcheck2 tree present"
    else:
        missing_bc = [k for k, v in bc_checks.items() if not v]
        bc_info["status"] = "missing" if not bc_cmd.is_file() else "error"
        bc_info["detail"] = f"Missing blockcheck2 components: {', '.join(missing_bc)}"
    tools["blockcheck2"] = bc_info

    # 4. tg-ws-proxy
    tg_dir = bin_path / "tg-ws-proxy"
    tg_exe = tg_dir / "TgWsProxy_windows.exe"
    tg_script = tg_dir / "proxy" / "tg_ws_proxy.py"
    tg_exe_pe = _is_pe_binary(tg_exe)
    tg_info: dict[str, Any] = {
        "exists": tg_exe.is_file() and tg_script.is_file(),
        "exe_exists": tg_exe.is_file(),
        "exe_pe_valid": tg_exe_pe,
        "headless_exists": tg_script.is_file(),
        "path": str(tg_script),
        "exe_path": str(tg_exe),
        "sha256": sha256_file(tg_exe) if tg_exe.is_file() else None,
        "headless_sha256": sha256_file(tg_script) if tg_script.is_file() else None,
        "runnable": None,
        "status": "missing",
        "detail": "",
    }
    if tg_exe_pe and tg_script.is_file() and tg_script.stat().st_size > 0:
        if run_checks:
            try:
                proc = subprocess.run(
                    [sys.executable, str(tg_script.resolve()), "--help"],
                    cwd=str(tg_dir.resolve()),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    **hidden_subprocess_kwargs(),
                )
                tg_info["runnable"] = proc.returncode == 0
                if proc.returncode == 0:
                    tg_info["status"] = "ok"
                    tg_info["detail"] = "TgWsProxy_windows.exe PE + headless --help ok"
                else:
                    tg_info["status"] = "error"
                    tg_info["detail"] = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            except Exception as exc:
                tg_info["runnable"] = False
                tg_info["status"] = "error"
                tg_info["detail"] = str(exc)
        else:
            tg_info["status"] = "ok"
            tg_info["detail"] = "TgWsProxy_windows.exe PE & headless script present"
    else:
        tg_info["status"] = "missing" if not (tg_exe.is_file() or tg_script.is_file()) else "error"
        tg_info["detail"] = "Missing TgWsProxy_windows.exe (valid PE) or proxy/tg_ws_proxy.py"
    tools["tg-ws-proxy"] = tg_info

    # 6. lists
    required_lists = (
        "list-general.txt",
        "list-google.txt",
        "list-exclude.txt",
        "ipset-exclude.txt",
        "ipset-all.txt",
        "ipset-all.txt.backup",
    )
    list_files_info: dict[str, dict[str, Any]] = {}
    missing_lists: list[str] = []
    for fname in required_lists:
        fpath = lists_path / fname
        ok_file = fpath.is_file() and fpath.stat().st_size > 0
        list_files_info[fname] = {
            "exists": fpath.is_file(),
            "size": fpath.stat().st_size if fpath.is_file() else 0,
            "ok": ok_file,
        }
        if not ok_file:
            missing_lists.append(fname)
    bin_blobs = list((bin_path / "files").glob("*.bin")) if (bin_path / "files").is_dir() else []
    lists_ok = not missing_lists and len(bin_blobs) >= 1
    lists_report: dict[str, Any] = {
        "path": str(lists_path),
        "files": list_files_info,
        "bin_blobs_count": len(bin_blobs),
        "status": "ok" if lists_ok else "error",
        "detail": (
            f"{len(required_lists)} lists + {len(bin_blobs)} .bin payloads ok"
            if lists_ok
            else f"Missing lists={missing_lists}, .bin count={len(bin_blobs)}"
        ),
    }

    # 7. presets
    zdy_presets = presets_path / "zapret-discord-youtube"
    bat_files = list(zdy_presets.glob("general*.bat")) if zdy_presets.is_dir() else []
    targets_txt = zdy_presets / "utils" / "targets.txt"
    presets_ok = zdy_presets.is_dir() and len(bat_files) >= 1 and targets_txt.is_file() and targets_txt.stat().st_size > 0
    presets_report: dict[str, Any] = {
        "path": str(zdy_presets),
        "bat_count": len(bat_files),
        "targets_exists": targets_txt.is_file(),
        "status": "ok" if presets_ok else "error",
        "detail": (
            f"{len(bat_files)} general*.bat presets + utils/targets.txt ok"
            if presets_ok
            else "Missing general*.bat presets or utils/targets.txt"
        ),
    }

    # 8. manifest.json integrity
    manifest_file = bin_path / "manifest.json"
    manifest_report: dict[str, Any] = {
        "path": str(manifest_file),
        "exists": manifest_file.is_file(),
        "checked_files": 0,
        "mismatches": [],
        "outdated_artifacts": {},
        "status": "missing",
        "detail": "",
    }
    if manifest_file.is_file():
        try:
            manifest_obj = json.loads(manifest_file.read_text(encoding="utf-8"))
            artifacts = manifest_obj.get("artifacts", {})
            if not isinstance(artifacts, dict):
                raise ValueError("artifacts must be a JSON object")
            root_map = {
                "bin": bin_path.resolve(),
                "lists": lists_path.resolve(),
                "presets": presets_path.resolve(),
            }
            checked = 0
            mismatches: list[str] = []
            present_entries: set[tuple[str, str, str]] = set()
            for art_name, art_val in artifacts.items():
                if art_name == "byedpi":
                    continue
                if not isinstance(art_val, dict):
                    checked += 1
                    mismatches.append(f"{art_name}:invalid_artifact_entry")
                    continue
                files_list = art_val.get("files", [])
                if not isinstance(files_list, list):
                    checked += 1
                    mismatches.append(f"{art_name}:invalid_files_list")
                    continue
                for rec in files_list:
                    checked += 1
                    if not isinstance(rec, dict):
                        mismatches.append(f"{art_name}:invalid_record")
                        continue
                    root_key = rec.get("root")
                    relpath = rec.get("relpath", "")
                    if not isinstance(root_key, str) or root_key not in root_map:
                        mismatches.append(f"{art_name}:{relpath}:unknown_root:{root_key}")
                        continue
                    if not isinstance(relpath, str) or not relpath.strip():
                        mismatches.append(f"{art_name}:{relpath}:empty_relpath")
                        continue
                    if relpath.startswith(("/", "\\")) or ":" in relpath or "\x00" in relpath:
                        mismatches.append(f"{art_name}:{relpath}:path_traversal")
                        continue
                    norm_rel = relpath.replace("\\", "/")
                    if any(part in ("", ".", "..") for part in norm_rel.split("/")):
                        mismatches.append(f"{art_name}:{relpath}:path_traversal")
                        continue
                    root_resolved = root_map[root_key]
                    target_resolved = (root_resolved / norm_rel).resolve()
                    if target_resolved == root_resolved or not target_resolved.is_relative_to(root_resolved):
                        mismatches.append(f"{art_name}:{relpath}:path_traversal")
                        continue
                    present_entries.add((art_name, root_key, norm_rel))
                    if not target_resolved.is_file():
                        mismatches.append(f"{art_name}:{relpath}:missing")
                    elif target_resolved.stat().st_size != rec.get("size"):
                        mismatches.append(f"{art_name}:{relpath}:size_mismatch")
                    elif sha256_file(target_resolved) != rec.get("sha256"):
                        mismatches.append(f"{art_name}:{relpath}:sha256_mismatch")

            required_manifest_entries: tuple[tuple[str, str, str], ...] = (
                ("sing-box", "bin", "sing-box.exe"),
                ("zapret-win-bundle", "bin", "winws2.exe"),
                ("zapret-win-bundle", "bin", "WinDivert.dll"),
                ("zapret-win-bundle", "bin", "WinDivert64.sys"),
                ("zapret-win-bundle", "bin", "cygwin1.dll"),
                ("zapret-win-bundle", "bin", "blockcheck/blockcheck2.cmd"),
                ("tg-ws-proxy", "bin", "tg-ws-proxy/TgWsProxy_windows.exe"),
                ("tg-ws-proxy", "bin", "tg-ws-proxy/proxy/tg_ws_proxy.py"),
                ("zapret-discord-youtube", "lists", "list-general.txt"),
                ("zapret-discord-youtube", "lists", "list-google.txt"),
                ("zapret-discord-youtube", "lists", "list-exclude.txt"),
                ("zapret-discord-youtube", "lists", "ipset-exclude.txt"),
                ("zapret-discord-youtube", "lists", "ipset-all.txt"),
                ("zapret-discord-youtube", "lists", "ipset-all.txt.backup"),
                ("zapret-discord-youtube", "presets", "zapret-discord-youtube/general.bat"),
                ("zapret-discord-youtube", "presets", "zapret-discord-youtube/utils/targets.txt"),
            )
            for req_art, req_root, req_rel in required_manifest_entries:
                if (req_art, req_root, req_rel) not in present_entries:
                    mismatches.append(f"{req_art}:{req_rel}:missing_from_manifest")

            outdated = get_outdated_pinned_artifacts(bin_path)
            manifest_report["outdated_artifacts"] = outdated
            for art_name, info in outdated.items():
                mismatches.append(
                    f"{art_name}:version_mismatch:{info['installed'] or 'none'}!={info['expected']}"
                )

            manifest_report["checked_files"] = checked
            manifest_report["mismatches"] = mismatches
            if checked > 0 and not mismatches:
                manifest_report["status"] = "ok"
                manifest_report["detail"] = f"{checked} files match manifest SHA256"
            else:
                manifest_report["status"] = "error"
                manifest_report["detail"] = (
                    "Empty manifest" if checked == 0 and not mismatches else f"Mismatches: {', '.join(mismatches[:5])}"
                )
        except Exception as exc:
            manifest_report["status"] = "error"
            manifest_report["detail"] = f"Invalid manifest.json: {exc}"
    else:
        manifest_report["detail"] = "manifest.json not found"

    overall_ok = (
        all(t["status"] in ("ok", "warn_uac") for t in tools.values())
        and lists_report["status"] == "ok"
        and presets_report["status"] == "ok"
        and manifest_report["status"] == "ok"
    )
    return {
        "ok": overall_ok,
        "is_admin": is_admin,
        "tools": tools,
        "lists": lists_report,
        "presets": presets_report,
        "manifest": manifest_report,
    }


def _is_pid_running(pid: int | None, expected_create_time: float | None = None) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        if not psutil.pid_exists(pid):
            return False
        proc = psutil.Process(pid)
        try:
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                return False
        except psutil.AccessDenied:
            # PID exists in OS table but is protected/elevated; treat as running.
            return True
        if (
            isinstance(expected_create_time, (int, float))
            and not isinstance(expected_create_time, bool)
            and expected_create_time > 0
        ):
            try:
                if abs(float(proc.create_time()) - float(expected_create_time)) > 2.0:
                    return False
            except psutil.AccessDenied:
                return True
            except (psutil.NoSuchProcess, psutil.ZombieProcess, ValueError, OSError):
                return False
        return True
    except psutil.AccessDenied:
        return True
    except (psutil.NoSuchProcess, psutil.ZombieProcess, ValueError, OSError):
        return False


def inspect_supervisor_state(
    state_path: str | Path | None = None,
    logs_dir: str | Path = Path("logs"),
) -> dict[str, dict[str, Any]]:
    """Read supervisor_state.json safely and check live OS status for each recorded PID."""
    resolved_state = Path(state_path) if state_path is not None else (Path(logs_dir) / "supervisor_state.json")
    if not resolved_state.is_file():
        return {}
    try:
        data = json.loads(resolved_state.read_text(encoding="utf-8"))
    except Exception:
        return {}
    procs = data.get("processes") if isinstance(data, dict) else None
    if not isinstance(procs, dict):
        return {}

    result: dict[str, dict[str, Any]] = {}
    for name, info in procs.items():
        pid = info.get("pid") if isinstance(info, dict) else None
        expected_ct = info.get("create_time") if isinstance(info, dict) else None
        alive = _is_pid_running(pid, expected_create_time=expected_ct)
        result[str(name)] = {
            "pid": pid,
            "running": alive,
            "status": "running" if alive else "stopped",
        }
    return result


def read_supervisor_meta(
    state_path: str | Path | None = None,
    logs_dir: str | Path = Path("logs"),
) -> dict[str, Any]:
    """Read optional runtime metadata (e.g. Clash secret, dynamic ports) from supervisor_state.json."""
    resolved_state = Path(state_path) if state_path is not None else (Path(logs_dir) / "supervisor_state.json")
    if not resolved_state.is_file():
        return {}
    try:
        data = json.loads(resolved_state.read_text(encoding="utf-8"))
    except Exception:
        return {}
    meta = data.get("meta") if isinstance(data, dict) else None
    return dict(meta) if isinstance(meta, dict) else {}


def _isolated_workspace_root() -> Path | None:
    if os.environ.get("NETDOCTOR_TEST_ISOLATION") != "1":
        return None
    env_root = os.environ.get("NETDOCTOR_WORKSPACE_ROOT", "").strip()
    if not env_root:
        return None
    return Path(env_root).expanduser().resolve()


def _is_path_inside(candidate: str | Path | None, base: Path) -> bool:
    if candidate is None:
        return False
    try:
        cand_norm = Path(os.path.normcase(str(Path(candidate).resolve())))
        base_norm = Path(os.path.normcase(str(base.resolve())))
        return cand_norm == base_norm or cand_norm.is_relative_to(base_norm)
    except (OSError, ValueError):
        return False


_SMHNR_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
_SMHNR_VALUE_NAME = "DisableSmartNameResolution"


def _flush_dns_cache_safe() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.dnsapi.DnsFlushResolverCache()
    except Exception:  # noqa: BLE001
        pass


def enable_windows_smhnr_guard(logs_dir: str | Path = Path("logs")) -> bool:
    """Disable Windows SMHNR idempotently while hybrid TUN is active, saving original state for rollback."""
    if sys.platform != "win32":
        return False
    state_path = Path(logs_dir) / "smhnr_guard_state.json"
    try:
        import winreg

        if not state_path.is_file():
            existed = False
            prev_val: int | None = None
            prev_type: int | None = None
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _SMHNR_POLICY_KEY, 0, winreg.KEY_READ) as k:
                    prev_val, prev_type = winreg.QueryValueEx(k, _SMHNR_VALUE_NAME)
                    existed = True
            except FileNotFoundError:
                pass
            state_path.parent.mkdir(parents=True, exist_ok=True)
            _write_bytes_atomic(
                state_path,
                json.dumps({"existed": existed, "value": prev_val, "type": prev_type}, indent=2).encode("utf-8"),
            )

        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _SMHNR_POLICY_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, _SMHNR_VALUE_NAME, 0, winreg.REG_DWORD, 1)
        _flush_dns_cache_safe()
        return True
    except (PermissionError, OSError):
        return False


def restore_windows_smhnr_guard(logs_dir: str | Path = Path("logs")) -> bool:
    """Restore original Windows SMHNR policy state saved by `enable_windows_smhnr_guard`."""
    if sys.platform != "win32":
        return False
    state_path = Path(logs_dir) / "smhnr_guard_state.json"
    if not state_path.is_file():
        return False
    try:
        import winreg

        saved = json.loads(state_path.read_text(encoding="utf-8"))
        existed = bool(saved.get("existed"))
        prev_val = saved.get("value")
        prev_type = saved.get("type")
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _SMHNR_POLICY_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if existed and prev_val is not None:
                winreg.SetValueEx(k, _SMHNR_VALUE_NAME, 0, int(prev_type or winreg.REG_DWORD), prev_val)
            else:
                try:
                    winreg.DeleteValue(k, _SMHNR_VALUE_NAME)
                except FileNotFoundError:
                    pass
        state_path.unlink(missing_ok=True)
        _flush_dns_cache_safe()
        return True
    except (PermissionError, OSError, ValueError):
        return False


def stop_persisted_supervisor(
    state_path: str | Path | None = None,
    logs_dir: str | Path = Path("logs"),
    bin_dir: str | Path | None = None,
) -> list[str]:
    """Stop any live processes (and child process trees) recorded in supervisor_state.json in reverse order."""
    resolved_state = Path(state_path) if state_path is not None else (Path(logs_dir) / "supervisor_state.json")
    iso_root = _isolated_workspace_root()
    if iso_root is not None and not _is_path_inside(resolved_state, iso_root):
        return []
    with _STATE_LOCK:
        procs: dict[str, Any] = {}
        existing_meta: dict[str, Any] = {}
        if resolved_state.is_file():
            try:
                data = json.loads(resolved_state.read_text(encoding="utf-8"))
                raw_procs = data.get("processes") if isinstance(data, dict) else None
                if isinstance(raw_procs, dict):
                    procs = raw_procs
                raw_meta = data.get("meta") if isinstance(data, dict) else None
                if isinstance(raw_meta, dict):
                    existing_meta = dict(raw_meta)
            except Exception:
                procs = {}

        stopped: list[str] = []
        remaining: dict[str, Any] = {}
        for name in reversed(list(procs.keys())):
            info = procs.get(name)
            pid = info.get("pid") if isinstance(info, dict) else None
            expected_ct = info.get("create_time") if isinstance(info, dict) else None
            if _is_pid_running(pid, expected_create_time=expected_ct):
                if iso_root is not None:
                    try:
                        proc = psutil.Process(int(pid))
                        proc_exe = proc.exe() or ""
                        if (
                            Path(proc_exe).name.lower() in {"sing-box.exe", "winws2.exe", "xray.exe", "tako.exe"}
                            and not _is_path_inside(proc_exe, iso_root)
                        ):
                            continue
                    except (psutil.Error, OSError, ValueError):
                        pass
                try:
                    if terminate_process_tree(int(pid)):
                        stopped.append(str(name))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired, OSError, ValueError):
                    pass
                if _is_pid_running(pid, expected_create_time=expected_ct):
                    remaining[str(name)] = info

        if bin_dir is not None:
            for orphan_name in cleanup_orphaned_service_processes(bin_dir):
                if orphan_name not in stopped:
                    stopped.append(orphan_name)

        if remaining:
            remaining = {
                n: info
                for n, info in remaining.items()
                if isinstance(info, dict)
                and _is_pid_running(info.get("pid"), expected_create_time=info.get("create_time"))
            }

        ports_to_wait: list[int] = []
        for name in stopped:
            ports_to_wait.extend(SERVICE_PORTS.get(name, ()))
        if ports_to_wait:
            wait_ports_released(ports_to_wait, timeout=3.0)

        if resolved_state.is_file() or stopped:
            if remaining:
                payload: dict[str, Any] = {
                    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "processes": remaining,
                }
                if "sing-box" in remaining and existing_meta:
                    payload["meta"] = existing_meta
                _write_bytes_atomic(resolved_state, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))
            else:
                _write_bytes_atomic(resolved_state, b'{"processes": {}}\n')
        if not remaining:
            restore_windows_smhnr_guard(logs_dir)
        return stopped


MANAGED_SERVICE_NAMES: tuple[str, ...] = (
    "sing-box",
    "xray",
    "winws2-tcp",
    "winws2-udp",
    "winws2",
    "tg-ws-proxy",
    "byedpi",
)

SERVICE_PORTS: dict[str, tuple[int, ...]] = {
    "sing-box": (2080, 2081, 19090),
    "tg-ws-proxy": (10808,),
    "xray": (18100,),
}


def wait_file_handles_released(
    paths: Sequence[Path],
    *,
    timeout: float = 4.0,
    poll_interval: float = 0.15,
) -> bool:
    """Poll until existing files can be opened read-write without Windows sharing violations."""
    if os.name != "nt":
        return True
    targets = [Path(p) for p in paths if Path(p).is_file()]
    if not targets:
        return True
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        locked: list[Path] = []
        for p in targets:
            if not p.is_file():
                continue
            try:
                fd = os.open(str(p), os.O_RDWR)
                os.close(fd)
            except OSError as exc:
                if isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32):
                    locked.append(p)
        if not locked:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(max(0.05, float(poll_interval)))


def is_local_port_busy(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if binding ``host:port`` fails (port already occupied)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, int(port)))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def pick_free_local_port(
    preferred: int,
    host: str = "127.0.0.1",
    exclude: set[int] | None = None,
) -> int:
    """Return `preferred` if bindable, otherwise scan nearby ports or ask the OS for a free ephemeral port."""
    used = set(exclude or ())
    pref = int(preferred)
    if pref > 0 and pref not in used and not is_local_port_busy(pref, host=host):
        return pref
    start = pref + 1 if pref > 0 else 10000
    for cand in range(start, min(65535, start + 30)):
        if cand not in used and not is_local_port_busy(cand, host=host):
            return cand
    for _ in range(8):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((host, 0))
            port = int(sock.getsockname()[1])
        finally:
            sock.close()
        if port > 0 and port not in used and not is_local_port_busy(port, host=host):
            return port
    return pref


def wait_ports_released(
    ports: Sequence[int],
    timeout: float = 3.0,
    host: str = "127.0.0.1",
) -> list[int]:
    """Poll until all given local TCP ports become bindable or timeout expires; returns still-busy ports."""
    unique_ports = list(dict.fromkeys(int(p) for p in ports if int(p) > 0))
    if not unique_ports:
        return []
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        busy = [p for p in unique_ports if is_local_port_busy(p, host=host)]
        if not busy or time.monotonic() >= deadline:
            return busy
        time.sleep(0.05)


def terminate_process_tree(
    pid: int,
    *,
    extra_pids: Sequence[int] | None = None,
    graceful_timeout: float = 1.5,
    kill_timeout: float = 2.0,
) -> bool:
    """Terminate and reap a process along with its recursive children and any pre-snapshotted extra PIDs."""
    self_pid = os.getpid()
    seen_pids: set[int] = set()
    targets: list[psutil.Process] = []

    def _add_proc(p: psutil.Process) -> None:
        try:
            p_pid = int(p.pid)
        except (psutil.Error, ValueError, TypeError):
            return
        if p_pid <= 0 or p_pid == self_pid or p_pid in seen_pids:
            return
        seen_pids.add(p_pid)
        targets.append(p)

    # Snapshot children BEFORE terminating parent so Windows venv launcher children are never orphaned
    if isinstance(pid, int) and pid > 0 and pid != self_pid:
        try:
            root = psutil.Process(pid)
            for child in root.children(recursive=True):
                _add_proc(child)
            _add_proc(root)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, OSError):
            pass

    for raw_ep in extra_pids or ():
        try:
            ep = int(raw_ep)
        except (TypeError, ValueError):
            continue
        if ep <= 0 or ep == self_pid or ep in seen_pids:
            continue
        try:
            ep_proc = psutil.Process(ep)
            for child in ep_proc.children(recursive=True):
                _add_proc(child)
            _add_proc(ep_proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, OSError):
            pass

    if not targets:
        return False

    acted = False
    for p in targets:
        try:
            if p.is_running():
                p.terminate()
                acted = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, OSError):
            pass

    try:
        _gone, alive = psutil.wait_procs(targets, timeout=max(0.1, float(graceful_timeout)))
    except Exception:
        alive = [p for p in targets if p.is_running()]

    if alive:
        for p in alive:
            try:
                if p.is_running():
                    p.kill()
                    acted = True
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, OSError):
                pass
        try:
            psutil.wait_procs(alive, timeout=max(0.1, float(kill_timeout)))
        except Exception:
            pass

    return acted


_ORPHAN_CANDIDATE_NAMES: frozenset[str] = frozenset(
    {
        "sing-box.exe",
        "xray.exe",
        "winws2.exe",
        "ciadpi.exe",
        "python.exe",
        "pythonw.exe",
        "tg-ws-proxy.exe",
        "tgwsproxy_windows.exe",
    }
)


def cleanup_orphaned_service_processes(
    bin_dir: str | Path,
    names: Sequence[str] | None = None,
    *,
    exclude_pids: set[int] | None = None,
) -> list[str]:
    """Terminate leftover netdoctor service processes (or venv child interpreters) scoped strictly to bin_dir."""
    iso_root = _isolated_workspace_root()
    if iso_root is not None and not _is_path_inside(bin_dir, iso_root):
        return []
    bin_path = Path(bin_dir).resolve()
    target_names = set(names) if names is not None else {"tg-ws-proxy", "sing-box", "winws2", "winws2-tcp", "winws2-udp", "xray"}

    def _norm(p: str | Path) -> str:
        return os.path.normcase(os.path.normpath(str(p)))

    tg_dir_norm = _norm((bin_path / "tg-ws-proxy").resolve())
    tg_script_norm = _norm((bin_path / "tg-ws-proxy" / "proxy" / "tg_ws_proxy.py").resolve())
    tg_exe_norm = _norm((bin_path / "tg-ws-proxy" / "TgWsProxy_windows.exe").resolve())
    sb_exe_norm = _norm((bin_path / "sing-box.exe").resolve())
    winws_exe_norm = _norm((bin_path / "winws2.exe").resolve())
    ciadpi_exe_norm = _norm((bin_path / "ciadpi.exe").resolve())
    xray_exe_norm = _norm((bin_path / "xray.exe").resolve())

    self_pid = os.getpid()
    skip_pids = set(exclude_pids or ())
    matches: list[tuple[str, int]] = []

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            info = proc.info if isinstance(proc.info, dict) else {}
            pid = int(info.get("pid") or 0)
            if pid <= 0 or pid == self_pid or pid in skip_pids:
                continue
            proc_name = str(info.get("name") or "").strip().lower()
            if proc_name and proc_name not in _ORPHAN_CANDIDATE_NAMES:
                continue
            if not proc_name and "exe" not in info and "cmdline" not in info:
                continue
            if "exe" in info and info.get("exe") is not None:
                exe_raw = str(info.get("exe") or "").strip()
            else:
                try:
                    exe_raw = str(proc.exe() or "").strip() if hasattr(proc, "exe") else ""
                except (psutil.Error, OSError):
                    exe_raw = ""
            exe_norm = _norm(exe_raw) if exe_raw else ""
            if "cmdline" in info and info.get("cmdline") is not None:
                cmdline = [str(a) for a in (info.get("cmdline") or []) if a]
            else:
                try:
                    cmdline = [str(a) for a in (proc.cmdline() or []) if a] if hasattr(proc, "cmdline") else []
                except (psutil.Error, OSError):
                    cmdline = []
            cmd_norms = [_norm(a) for a in cmdline]

            svc_match: str | None = None
            if "sing-box" in target_names and (
                exe_norm == sb_exe_norm or (cmd_norms and cmd_norms[0] == sb_exe_norm)
            ):
                svc_match = "sing-box"
            elif any(w in target_names for w in ("winws2", "winws2-tcp", "winws2-udp")) and (
                exe_norm == winws_exe_norm or (cmd_norms and cmd_norms[0] == winws_exe_norm)
            ):
                # Split winws2-tcp and winws2-udp share bin/winws2.exe; distinguish them by role flags
                cmd_joined = " ".join(cmdline).lower()
                if "--wf-udp-out" in cmd_joined or "winws2_udp_preset" in cmd_joined:
                    detected_winws = "winws2-udp"
                elif "--wf-raw-part" in cmd_joined or "--filter-tcp" in cmd_joined or "winws2_tcp_preset" in cmd_joined:
                    detected_winws = "winws2-tcp"
                else:
                    detected_winws = "winws2"
                if "winws2" in target_names or detected_winws in target_names:
                    svc_match = detected_winws
            elif "byedpi" in target_names and (
                exe_norm == ciadpi_exe_norm or (cmd_norms and cmd_norms[0] == ciadpi_exe_norm)
            ):
                svc_match = "byedpi"
            elif "xray" in target_names and (
                exe_norm == xray_exe_norm or (cmd_norms and cmd_norms[0] == xray_exe_norm)
            ):
                svc_match = "xray"
            elif "tg-ws-proxy" in target_names:
                if exe_norm == tg_exe_norm or (cmd_norms and cmd_norms[0] == tg_exe_norm):
                    svc_match = "tg-ws-proxy"
                elif any(
                    cn == tg_script_norm or (cn.endswith("tg_ws_proxy.py") and tg_dir_norm in cn)
                    for cn in cmd_norms
                ):
                    svc_match = "tg-ws-proxy"

            if svc_match is not None:
                matches.append((svc_match, pid))
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, ValueError):
            continue

    cleaned: list[str] = []
    for svc_name, pid in matches:
        try:
            if terminate_process_tree(pid) and svc_name not in cleaned:
                cleaned.append(svc_name)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired, OSError):
            pass
    return cleaned


def _parse_sc_binary_path(qc_output: str) -> str:
    for line in (qc_output or "").splitlines():
        if "BINARY_PATH_NAME" in line and ":" in line:
            val = line.split(":", 1)[1].strip().strip('"').strip("'")
            if val.startswith("\\??\\"):
                val = val[4:]
            return val.strip()
    return ""


def _path_is_inside_dir(target: Path, parent: Path) -> bool:
    try:
        t_norm = Path(os.path.normcase(str(target.resolve())))
        p_norm = Path(os.path.normcase(str(parent.resolve())))
        return t_norm.is_relative_to(p_norm)
    except (OSError, ValueError):
        return False


def cleanup_foreign_windivert_service(expected_bin_dir: str | Path) -> list[str]:
    """Stop & delete stale WinDivert/WinDivert14 SCM services ONLY when their driver path is outside expected_bin_dir."""
    if os.environ.get("NETDOCTOR_TEST_ISOLATION") == "1":
        return []
    if os.name != "nt" or not _is_admin():
        return []
    expected_root = Path(expected_bin_dir).resolve()
    cleaned: list[str] = []
    for svc_name in ("WinDivert", "WinDivert14"):
        try:
            qc = subprocess.run(
                ["sc.exe", "qc", svc_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                **hidden_subprocess_kwargs(),
            )
        except (subprocess.SubprocessError, OSError):
            continue
        if qc.returncode != 0:
            continue
        raw_bin = _parse_sc_binary_path(qc.stdout)
        if not raw_bin:
            continue
        if _path_is_inside_dir(Path(raw_bin), expected_root):
            continue
        for action in ("stop", "delete"):
            try:
                subprocess.run(
                    ["sc.exe", action, svc_name],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3.0,
                    **hidden_subprocess_kwargs(),
                )
            except (subprocess.SubprocessError, OSError):
                pass
        cleaned.append(svc_name)
    return cleaned


_MANIFEST_INDEX_LOCK = threading.Lock()
_MANIFEST_INDEX_CACHE: dict[str, tuple[tuple[int, int], dict[str, tuple[str, int | None]]]] = {}


def _load_bin_manifest_index(bin_dir: Path) -> tuple[bool, dict[str, tuple[str, int | None]], str]:
    """Load mtime-cached `(sha256, size)` index for `bin` files from `bin/manifest.json`."""
    manifest_file = Path(bin_dir).resolve() / "manifest.json"
    if not manifest_file.is_file():
        return False, {}, "no_manifest"
    try:
        st = manifest_file.stat()
        sig = (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return True, {}, "invalid_manifest"

    cache_key = str(manifest_file)
    with _MANIFEST_INDEX_LOCK:
        cached = _MANIFEST_INDEX_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return True, cached[1], "ok"

    try:
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return True, {}, "invalid_manifest"
    if not isinstance(data, dict) or not isinstance(data.get("artifacts"), dict):
        return True, {}, "invalid_manifest"

    index: dict[str, tuple[str, int | None]] = {}
    for art in data["artifacts"].values():
        if not isinstance(art, dict):
            continue
        for rec in art.get("files") or []:
            if not isinstance(rec, dict):
                continue
            if str(rec.get("root") or "bin").strip().lower() != "bin":
                continue
            rel = str(rec.get("relpath") or "").replace("\\", "/").lstrip("/").lower()
            sha = str(rec.get("sha256") or "").strip().lower()
            raw_sz = rec.get("size")
            try:
                sz = int(raw_sz) if raw_sz is not None else None
            except (TypeError, ValueError):
                sz = None
            if rel:
                index[rel] = (sha, sz)

    with _MANIFEST_INDEX_LOCK:
        if len(_MANIFEST_INDEX_CACHE) > 32:
            _MANIFEST_INDEX_CACHE.clear()
        _MANIFEST_INDEX_CACHE[cache_key] = (sig, index)
    return True, index, "ok"


def verify_binary_before_launch(
    bin_dir: str | Path,
    exe_path: str | Path,
    *,
    script_path: str | Path | None = None,
) -> tuple[bool, str]:
    """Verify SHA-256 + size of target executable/script against `bin/manifest.json` (fail-closed on mismatch)."""
    bin_res = Path(bin_dir).resolve()
    has_manifest, index, status = _load_bin_manifest_index(bin_res)
    if not has_manifest:
        return True, "no_manifest"
    if status != "ok":
        return False, status

    targets: list[Path] = [Path(exe_path)]
    if script_path is not None:
        targets.append(Path(script_path))

    for cand in targets:
        try:
            cand_res = cand.resolve()
        except OSError:
            continue
        if not cand_res.is_relative_to(bin_res):
            continue
        rel = cand_res.relative_to(bin_res).as_posix().lower()
        if rel not in index:
            continue
        if not cand_res.is_file():
            return False, f"missing_file:{rel}"
        exp_sha, exp_sz = index[rel]
        if exp_sz is not None:
            try:
                if cand_res.stat().st_size != exp_sz:
                    return False, f"size_mismatch:{rel}"
            except OSError:
                return False, f"stat_failed:{rel}"
        if exp_sha:
            try:
                actual_sha = sha256_file(cand_res).lower()
            except OSError:
                return False, f"hash_failed:{rel}"
            if not hmac.compare_digest(actual_sha, exp_sha):
                return False, f"sha256_mismatch:{rel}"
    return True, "verified"


def validate_singbox_config(bin_dir: str | Path, config_path: str | Path) -> tuple[bool, str]:
    """Validate a sing-box JSON config via `sing-box.exe check -c <config_path>` if binary is present."""
    exe = Path(bin_dir) / "sing-box.exe"
    if not exe.is_file():
        return True, "skipped"
    ok_bin, bin_err = verify_binary_before_launch(bin_dir, exe)
    if not ok_bin:
        return False, f"Binary integrity check failed: {bin_err}"
    try:
        proc = subprocess.run(
            [str(exe), "check", "-c", str(config_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            **hidden_subprocess_kwargs(),
        )
        return proc.returncode == 0, (proc.stderr or proc.stdout or "").strip()
    except (subprocess.SubprocessError, OSError) as exc:
        return False, str(exc)


def validate_xray_config(bin_dir: str | Path, config_path: str | Path) -> tuple[bool, str]:
    """Validate an Xray-core JSON config via `xray.exe run -test -c <config_path>` if binary is present."""
    exe = Path(bin_dir) / "xray.exe"
    if not exe.is_file():
        return True, "skipped"
    ok_bin, bin_err = verify_binary_before_launch(bin_dir, exe)
    if not ok_bin:
        return False, f"Binary integrity check failed: {bin_err}"
    src_path = Path(config_path)
    tmp_json_path: Path | None = None
    check_path = src_path
    try:
        # Xray determines config format strictly by file extension (.json).
        if src_path.suffix.lower() != ".json":
            fd, tmp_name = tempfile.mkstemp(prefix=".xray_check.", suffix=".json", dir=str(src_path.parent))
            os.close(fd)
            tmp_json_path = Path(tmp_name)
            shutil.copyfile(src_path, tmp_json_path)
            check_path = tmp_json_path
        proc = subprocess.run(
            [str(exe), "run", "-test", "-c", str(check_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            **hidden_subprocess_kwargs(),
        )
        return proc.returncode == 0, (proc.stderr or proc.stdout or "").strip()
    except (subprocess.SubprocessError, OSError) as exc:
        return False, str(exc)
    finally:
        if tmp_json_path is not None:
            tmp_json_path.unlink(missing_ok=True)


class RestartStormError(RuntimeError):
    """Raised when a supervised process hits the restart rate limit (storm protection)."""


class _SafeWindowsRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler resilient to transient Windows read locks during rollover."""

    def doRollover(self) -> None:  # noqa: N802
        if self.stream:
            try:
                self.stream.flush()
            except OSError:
                pass
            try:
                self.stream.close()
            except OSError:
                pass
            self.stream = None  # type: ignore[assignment]
        try:
            super().doRollover()
        except PermissionError:
            # If an external reader momentarily holds a read handle on Windows, truncate in-place instead of WinError 32
            try:
                with open(self.baseFilename, "r+b") as fp:
                    fp.seek(0)
                    fp.truncate(0)
            except OSError:
                pass
            if not self.delay:
                try:
                    self.stream = self._open()
                except OSError:
                    self.stream = None  # type: ignore[assignment]


def _safe_prestart_rotate_log(log_path: Path, max_bytes: int = LOG_ROTATE_MAX_BYTES) -> None:
    """Rotate/truncate a stopped process's log before opening it (never rename an open child handle)."""
    if not log_path.is_file():
        return
    try:
        prev_size = log_path.stat().st_size
    except OSError:
        return
    if prev_size <= 0:
        return
    prev_path = log_path.with_name(f"{log_path.stem}.prev.log")
    tail_keep = min(512 * 1024, max_bytes)
    try:
        if prev_size > max_bytes:
            with log_path.open("rb") as src:
                src.seek(max(0, prev_size - tail_keep))
                _write_bytes_atomic(prev_path, src.read(tail_keep))
        else:
            shutil.copy2(log_path, prev_path)
    except OSError:
        pass
    try:
        with log_path.open("r+b") as fp:
            fp.seek(0)
            fp.truncate(0)
    except OSError:
        pass


def _start_pipe_log_pump(
    name: str,
    pipe_stream: Any,
    log_path: Path,
    *,
    max_bytes: int,
    backup_count: int,
) -> tuple[threading.Thread, _SafeWindowsRotatingFileHandler]:
    """Drain child stdout/stderr PIPE in a lightweight thread via RotatingFileHandler."""
    handler = _SafeWindowsRotatingFileHandler(
        str(log_path),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
        delay=False,
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    write_lock = threading.Lock()

    def _emit_line(line_text: str) -> None:
        rec = logging.LogRecord(
            name=f"netdoctor.proc.{name}",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg=line_text,
            args=(),
            exc_info=None,
        )
        with write_lock:
            handler.emit(rec)
            if handler.stream is not None:
                try:
                    handler.stream.flush()
                except OSError:
                    pass

    def _pump() -> None:
        try:
            while True:
                raw_line = pipe_stream.readline()
                if not raw_line:
                    break
                if isinstance(raw_line, bytes):
                    text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                else:
                    text = str(raw_line).rstrip("\r\n")
                _emit_line(text)
        except Exception:
            pass
        finally:
            try:
                pipe_stream.close()
            except Exception:
                pass
            with write_lock:
                try:
                    handler.close()
                except Exception:
                    pass

    t = threading.Thread(target=_pump, name=f"netdoc-log-{name}", daemon=True)
    t.start()
    return t, handler


class ProcessSupervisor:
    """Manages external processes (winws2, sing-box, tg-ws-proxy) with log redirection, state persistence, and reverse teardown."""

    def __init__(
        self,
        bin_dir: str | Path = DEFAULT_BIN_DIR,
        logs_dir: str | Path = Path("logs"),
        state_path: str | Path | None = None,
        *,
        restart_window_sec: float = 60.0,
        max_restarts_in_window: int = 5,
        storm_cooldown_sec: float = 30.0,
        log_max_bytes: int = LOG_ROTATE_MAX_BYTES,
        log_backup_count: int = LOG_ROTATE_BACKUP_COUNT,
    ) -> None:
        self.bin_dir = Path(bin_dir)
        self.logs_dir = Path(logs_dir)
        self.state_path = Path(state_path) if state_path is not None else (self.logs_dir / "supervisor_state.json")
        self.processes: dict[str, subprocess.Popen[bytes]] = {}
        self._adopted: dict[str, dict[str, Any]] = {}
        self._log_files: dict[str, Any] = {}
        self._log_pumps: dict[str, tuple[threading.Thread, _SafeWindowsRotatingFileHandler]] = {}
        self._cmds: dict[str, list[str]] = {}
        self._started_at: dict[str, str] = {}
        self._create_times: dict[str, float] = {}
        self._stopped_names: set[str] = set()
        self._meta: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._restart_window_sec = max(1.0, float(restart_window_sec))
        self._max_restarts_in_window = max(1, int(max_restarts_in_window))
        self._storm_cooldown_sec = max(1.0, float(storm_cooldown_sec))
        self._log_max_bytes = max(1024, int(log_max_bytes))
        self._log_backup_count = max(1, int(log_backup_count))
        self._restart_timestamps: dict[str, deque[float]] = {}
        self._restart_blocked_until: dict[str, float] = {}

    def can_restart(self, name: str, *, now: float | None = None) -> tuple[bool, float]:
        """Return (allowed, retry_after_sec) for per-service restart storm protection."""
        cur = time.monotonic() if now is None else float(now)
        with self._lock:
            blocked_until = self._restart_blocked_until.get(name, 0.0)
            if cur < blocked_until:
                return False, round(blocked_until - cur, 2)
            hist = self._restart_timestamps.get(name)
            if hist is not None:
                cutoff = cur - self._restart_window_sec
                while hist and hist[0] < cutoff:
                    hist.popleft()
                if len(hist) >= self._max_restarts_in_window:
                    new_until = cur + self._storm_cooldown_sec
                    self._restart_blocked_until[name] = new_until
                    return False, round(self._storm_cooldown_sec, 2)
            return True, 0.0

    def _record_restart_attempt(self, name: str, *, now: float | None = None) -> None:
        cur = time.monotonic() if now is None else float(now)
        with self._lock:
            allowed, retry_after = self.can_restart(name, now=cur)
            if not allowed:
                raise RestartStormError(
                    f"Restart storm protection active for '{name}': "
                    f"exceeded {self._max_restarts_in_window} starts in {int(self._restart_window_sec)}s "
                    f"(cooldown {retry_after:.1f}s)"
                )
            hist = self._restart_timestamps.setdefault(name, deque())
            hist.append(cur)

    def reset_restart_guard(self, name: str | None = None) -> None:
        """Clear restart storm counters for one service or all services."""
        with self._lock:
            if name is None:
                self._restart_timestamps.clear()
                self._restart_blocked_until.clear()
            else:
                self._restart_timestamps.pop(name, None)
                self._restart_blocked_until.pop(name, None)

    def get_restart_guard_status(self, name: str) -> dict[str, Any]:
        allowed, retry_after = self.can_restart(name)
        with self._lock:
            recent = len(self._restart_timestamps.get(name, ()))
        return {
            "name": name,
            "allowed": allowed,
            "retry_after_sec": retry_after,
            "recent_starts": recent,
            "max_restarts_in_window": self._max_restarts_in_window,
            "window_sec": self._restart_window_sec,
        }

    def set_runtime_meta(self, meta: dict[str, Any]) -> None:
        """Persist runtime metadata (Clash secret, dynamic ports) alongside running processes."""
        with self._lock, _STATE_LOCK:
            self._meta.update({k: v for k, v in (meta or {}).items() if v is not None})
            self._save_state()

    def _read_persisted_state_unlocked(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            self._adopted = {}
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            self._adopted = {}
            return {}
        if not self._meta and isinstance(data, dict) and isinstance(data.get("meta"), dict):
            self._meta = dict(data["meta"])
        procs = data.get("processes") if isinstance(data, dict) else None
        if not isinstance(procs, dict):
            self._adopted = {}
            return {}

        adopted: dict[str, Any] = {}
        for name, info in procs.items():
            name_str = str(name)
            if name_str in self.processes or name_str in self._stopped_names:
                continue
            if not isinstance(info, dict):
                continue
            pid = info.get("pid")
            expected_ct = info.get("create_time")
            if _is_pid_running(pid, expected_create_time=expected_ct):
                entry = dict(info)
                entry["pid"] = pid
                entry["running"] = True
                if not isinstance(entry.get("cmd"), list):
                    entry["cmd"] = []
                adopted[name_str] = entry
        self._adopted = dict(adopted)
        return adopted

    def adopt_persisted_state(self) -> dict[str, Any]:
        """Read supervisor_state.json and return still-running processes not currently managed or stopped."""
        with self._lock, _STATE_LOCK:
            return self._read_persisted_state_unlocked()

    def _save_state(self) -> None:
        with self._lock, _STATE_LOCK:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            merged_processes: dict[str, Any] = self._read_persisted_state_unlocked()
            for name, proc in self.processes.items():
                if proc.poll() is None:
                    entry: dict[str, Any] = {
                        "pid": proc.pid,
                        "running": True,
                        "cmd": _redact_cmd(self._cmds.get(name, [])),
                        "started_at": self._started_at.get(name, ""),
                    }
                    if name in self._create_times:
                        entry["create_time"] = self._create_times[name]
                    merged_processes[name] = entry
            payload: dict[str, Any] = {
                "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "processes": merged_processes,
            }
            if self._meta:
                payload["meta"] = dict(self._meta)
            _write_bytes_atomic(self.state_path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))

    def start_process(
        self,
        name: str,
        cmd: list[str],
        cwd: Path | None = None,
        *,
        skip_stop: bool = False,
        bypass_storm_guard: bool = False,
    ) -> subprocess.Popen[bytes]:
        if not cmd:
            raise ValueError(f"Empty command for process '{name}'")
        exe = cmd[0]
        exe_path = Path(exe)
        if exe_path.is_absolute() or "/" in exe or "\\" in exe or exe.lower().endswith(".exe"):
            if not exe_path.is_file() and shutil.which(exe) is None:
                raise FileNotFoundError(f"Executable not found for '{name}': {exe}")
        base_cwd = Path(cwd) if cwd is not None else self.bin_dir
        script_cand: Path | None = None
        if exe_path.name.lower().startswith("python"):
            for tok in cmd[1:]:
                if not tok.startswith("-") and tok.lower().endswith(".py"):
                    tp = Path(tok)
                    script_cand = tp if tp.is_absolute() else (base_cwd / tp)
                    break
        ok_bin, bin_err = verify_binary_before_launch(self.bin_dir, exe_path, script_path=script_cand)
        if not ok_bin:
            raise RuntimeError(f"Binary integrity check failed for '{name}': {bin_err}")

        with self._lock:
            if not bypass_storm_guard:
                self._record_restart_attempt(name)
            is_winws = name in ("winws2", "winws2-tcp", "winws2-udp")
            if is_winws:
                winws_cwd = Path(cwd) if cwd is not None else (exe_path.parent if exe_path.parent != Path(".") else self.bin_dir)
                _sync_blockcheck_fake_bins(winws_cwd)

            if not skip_stop:
                was_running = (name in self.processes and self.processes[name].poll() is None) or (
                    name in self._adopted
                    and _is_pid_running(
                        self._adopted[name].get("pid"),
                        expected_create_time=self._adopted[name].get("create_time"),
                    )
                )
                if not was_running:
                    persisted = inspect_supervisor_state(state_path=self.state_path)
                    was_running = bool((persisted.get(name) or {}).get("running"))
                self.stop_process(name)
                if was_running and is_winws:
                    # Allow WinDivert64.sys kernel driver to finish releasing the filter handle cleanly
                    time.sleep(0.5)
                elif was_running and name == "sing-box":
                    # Allow Wintun adapter teardown to settle before re-creating tako-tun
                    time.sleep(0.25)

            prev_fp = self._log_files.pop(name, None)
            if prev_fp is not None:
                try:
                    prev_fp.close()
                except OSError:
                    pass
            prev_pump = self._log_pumps.pop(name, None)
            if prev_pump is not None:
                prev_thread, prev_handler = prev_pump
                prev_thread.join(timeout=0.5)
                try:
                    prev_handler.close()
                except Exception:
                    pass

            self.logs_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.logs_dir / f"{name}.log"
            # Pre-start safe rotation/truncation before opening RotatingFileHandler (no os.rename on open child handle)
            _safe_prestart_rotate_log(log_path, max_bytes=self._log_max_bytes)

            def _spawn_with_pump() -> tuple[subprocess.Popen[bytes], int]:
                try:
                    pre_sz = log_path.stat().st_size if log_path.is_file() else 0
                except OSError:
                    pre_sz = 0
                p = subprocess.Popen(
                    cmd,
                    cwd=str(cwd or self.bin_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    **hidden_subprocess_kwargs(new_process_group=True),
                )
                self._stopped_names.discard(name)
                self.processes[name] = p
                p_stdout = getattr(p, "stdout", None)
                if p_stdout is not None:
                    try:
                        pump_thread, rot_handler = _start_pipe_log_pump(
                            name,
                            p_stdout,
                            log_path,
                            max_bytes=self._log_max_bytes,
                            backup_count=self._log_backup_count,
                        )
                        self._log_pumps[name] = (pump_thread, rot_handler)
                        self._log_files[name] = rot_handler
                    except OSError:
                        pass
                return p, pre_sz

            def _read_chunk(offset: int) -> str:
                if not log_path.is_file():
                    return ""
                try:
                    cur_sz = log_path.stat().st_size
                    start = offset if cur_sz >= offset else 0
                    with log_path.open("rb") as lf:
                        lf.seek(start)
                        return lf.read(max(0, cur_sz - start)).decode("utf-8", errors="replace")
                except OSError:
                    return ""

            if is_winws:
                init_wait = _WINDIVERT_INIT_WAIT
                with _WINDIVERT_OPEN_LOCK:
                    for attempt in range(len(_WINDIVERT_RETRY_BACKOFFS) + 1):
                        proc, pre_sz = _spawn_with_pump()
                        deadline = time.monotonic() + init_wait
                        while time.monotonic() < deadline:
                            if proc.poll() is not None:
                                break
                            chunk_low = _read_chunk(pre_sz).lower()
                            if "windivert initialized" in chunk_low or "capture is started" in chunk_low:
                                break
                            time.sleep(0.05)
                        if proc.poll() is None:
                            break
                        # Wait briefly for pipe pump to flush exit reason before checking ERROR_DEV_NOT_EXIST
                        pump_pair = self._log_pumps.get(name)
                        if pump_pair is not None:
                            pump_pair[0].join(timeout=0.25)
                        if (
                            attempt < len(_WINDIVERT_RETRY_BACKOFFS)
                            and _is_windivert_dev_not_exist(_read_chunk(pre_sz))
                        ):
                            old_fp = self._log_files.pop(name, None)
                            if old_fp is not None:
                                try:
                                    old_fp.close()
                                except OSError:
                                    pass
                            old_pump = self._log_pumps.pop(name, None)
                            if old_pump is not None:
                                try:
                                    old_pump[0].join(timeout=0.5)
                                except Exception:
                                    pass
                                try:
                                    old_pump[1].close()
                                except Exception:
                                    pass
                            time.sleep(_WINDIVERT_RETRY_BACKOFFS[attempt])
                            continue
                        break
            else:
                proc, _ = _spawn_with_pump()
            self._cmds[name] = list(cmd)
            self._started_at[name] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                self._create_times[name] = round(float(psutil.Process(proc.pid).create_time()), 2)
            except (psutil.Error, OSError):
                self._create_times.pop(name, None)
            self._save_state()
            clear_bypass_active_cache()
            return proc

    def stop_process(self, name: str) -> None:
        with self._lock:
            self._stopped_names.add(name)
            try:
                proc = self.processes.pop(name, None)
                adopted_info = self._adopted.pop(name, None)
                log_fp = self._log_files.pop(name, None)
                log_pump = self._log_pumps.pop(name, None)
                self._cmds.pop(name, None)
                self._started_at.pop(name, None)
                self._create_times.pop(name, None)

                target_pid: int | None = None
                if proc is not None and proc.poll() is None:
                    target_pid = proc.pid
                elif adopted_info and _is_pid_running(
                    adopted_info.get("pid"),
                    expected_create_time=adopted_info.get("create_time"),
                ):
                    target_pid = int(adopted_info["pid"])
                elif self.state_path.is_file():
                    try:
                        data = json.loads(self.state_path.read_text(encoding="utf-8"))
                        st_entry = (data.get("processes") or {}).get(name) if isinstance(data, dict) else None
                        if isinstance(st_entry, dict) and _is_pid_running(
                            st_entry.get("pid"),
                            expected_create_time=st_entry.get("create_time"),
                        ):
                            target_pid = int(st_entry["pid"])
                    except Exception:
                        pass

                # Snapshot child PIDs (e.g. Windows venv pythonw.exe -> Python312\pythonw.exe) BEFORE signalling parent
                child_pids: list[int] = []
                if target_pid is not None:
                    try:
                        child_pids = [c.pid for c in psutil.Process(target_pid).children(recursive=True)]
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error, OSError):
                        child_pids = []

                # Skip CTRL_BREAK_EVENT on Windows: fails with WinError 6 / CPython 3.12 SystemError under pythonw.exe and cannot reach CREATE_NO_WINDOW children
                if os.name != "nt" and proc is not None and proc.poll() is None:
                    try:
                        proc.send_signal(signal.SIGTERM)
                        proc.wait(timeout=0.6)
                    except (subprocess.TimeoutExpired, OSError, ValueError):
                        pass

                if target_pid is not None:
                    terminate_process_tree(target_pid, extra_pids=child_pids)
                elif child_pids:
                    for cpid in child_pids:
                        terminate_process_tree(cpid)

                if proc is not None:
                    try:
                        proc.wait(timeout=0.5)
                    except (subprocess.TimeoutExpired, OSError):
                        pass

                live_other_pids: set[int] = {
                    int(other_proc.pid)
                    for k, other_proc in self.processes.items()
                    if k != name and other_proc is not None and other_proc.poll() is None
                }
                for k, a_info in self._adopted.items():
                    if k != name and isinstance(a_info, dict) and _is_pid_running(
                        a_info.get("pid"),
                        expected_create_time=a_info.get("create_time"),
                    ):
                        live_other_pids.add(int(a_info["pid"]))

                cleanup_orphaned_service_processes(self.bin_dir, names=(name,), exclude_pids=live_other_pids)

                if log_pump is not None:
                    pump_thread, rot_handler = log_pump
                    pump_thread.join(timeout=0.5)
                    if not pump_thread.is_alive():
                        try:
                            rot_handler.close()
                        except Exception:
                            pass
                else:
                    if proc is not None and getattr(proc, "stdout", None) is not None:
                        try:
                            proc.stdout.close()
                        except Exception:
                            pass
                    if log_fp is not None:
                        try:
                            log_fp.close()
                        except OSError:
                            pass

                ports: list[int] = list(SERVICE_PORTS.get(name, ()))
                if name == "sing-box":
                    for k in ("mixed_port", "vpn_probe_port", "clash_port"):
                        v = self._meta.get(k)
                        if isinstance(v, int) and v > 0 and v not in ports:
                            ports.append(v)
                elif name == "byedpi":
                    v = self._meta.get("byedpi_port")
                    if isinstance(v, int) and v > 0 and v not in ports:
                        ports.append(v)
                elif name == "tg-ws-proxy":
                    v = self._meta.get("tg_ws_port")
                    if isinstance(v, int) and v > 0 and v not in ports:
                        ports.append(v)
                elif name == "xray":
                    for v in (self._meta.get("xray_ports") or ()):
                        if isinstance(v, int) and v > 0 and v not in ports:
                            ports.append(v)
                if ports:
                    wait_ports_released(ports, timeout=2.5)

                self._save_state()
            finally:
                # Only suppress re-adoption during stop+save; allow adopting future external CLI launches.
                self._stopped_names.discard(name)
                clear_bypass_active_cache()

    def stop_all(self) -> None:
        with self._lock:
            names = list(reversed(list(dict.fromkeys([*self._adopted.keys(), *self.processes.keys()]))))
            for name in names:
                self.stop_process(name)
            self.reset_restart_guard()
            self._save_state()
            clear_bypass_active_cache()

    def start_stack(
        self,
        specs: list[tuple[str, list[str]] | tuple[str, list[str], Path | None]],
        startup_wait: float = 0.85,
        *,
        skip_stop: bool = False,
    ) -> dict[str, subprocess.Popen[bytes]]:
        """Start a stack of services, rolling back started processes if any crashes."""
        with self._lock:
            started: list[tuple[str, subprocess.Popen[bytes]]] = []

            def _rollback() -> None:
                if skip_stop:
                    for svc_name, _proc in reversed(started):
                        self.stop_process(svc_name)
                else:
                    self.stop_all()

            for spec in specs:
                if len(spec) == 2:
                    name, cmd = spec
                    cwd = None
                else:
                    name, cmd, cwd = spec
                try:
                    proc = self.start_process(name, cmd, cwd=cwd, skip_stop=skip_stop)
                except Exception:
                    _rollback()
                    raise
                started.append((name, proc))

            def _abort_if_exited() -> None:
                for svc_name, proc in started:
                    rc = proc.poll()
                    if rc is not None:
                        log_path = self.logs_dir / f"{svc_name}.log"
                        _rollback()
                        detail = ""
                        try:
                            if log_path.is_file():
                                lines = [
                                    ln.strip()
                                    for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                                    if ln.strip()
                                ]
                                if lines:
                                    detail = f": {lines[-1][:180]}"
                        except OSError:
                            pass
                        raise RuntimeError(f"Service '{svc_name}' exited prematurely on startup with code {rc}{detail}")

            _abort_if_exited()
            if startup_wait > 0 and started:
                deadline = time.monotonic() + float(startup_wait)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.05, remaining))
                    _abort_if_exited()
                _abort_if_exited()
            return dict(self.processes)

    def reload_process(
        self,
        name: str,
        cmd: list[str],
        cwd: Path | None = None,
        *,
        bypass_storm_guard: bool = False,
    ) -> subprocess.Popen[bytes]:
        """Atomically stop an existing process and start the updated one."""
        with self._lock:
            return self.start_process(name, cmd, cwd=cwd, bypass_storm_guard=bypass_storm_guard)

    def status(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            report: dict[str, dict[str, Any]] = {}
            for name, info in self._adopted.items():
                if name in self.processes:
                    continue
                pid = info.get("pid") if isinstance(info, dict) else None
                expected_ct = info.get("create_time") if isinstance(info, dict) else None
                if _is_pid_running(pid, expected_create_time=expected_ct):
                    report[name] = {
                        "pid": pid,
                        "running": True,
                        "exit_code": None,
                    }
            for name, proc in self.processes.items():
                code = proc.poll()
                report[name] = {
                    "pid": proc.pid,
                    "running": code is None,
                    "exit_code": code,
                }
            return report
