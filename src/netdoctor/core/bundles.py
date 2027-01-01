"""Declarative AppBundle registry, child-process inheritance, and indivisible routing compiler."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

import psutil
import yaml
from pydantic import BaseModel, Field

from netdoctor.paths import resolve_workspace_root

BUNDLE_MODES: tuple[str, ...] = ("direct_clean", "direct_dpi", "vpn", "tcp_vpn_udp_direct")

# Declarative whitelist of kernel anti-cheats and heavy game download CDNs that MUST stay direct.
KERNEL_ANTICHEAT_PROCESSES: tuple[str, ...] = (
    "EasyAntiCheat.exe",
    "EasyAntiCheat_EOS.exe",
    "BEService.exe",
    "BEService_x64.exe",
    "vgc.exe",
    "EAAntiCheat.GameService.exe",
    "EAAntiCheat.GameServiceLauncher.exe",
)
KERNEL_ANTICHEAT_PROCESSES_LOW: frozenset[str] = frozenset(p.lower() for p in KERNEL_ANTICHEAT_PROCESSES)

GAME_DOWNLOAD_CDN_DOMAINS: tuple[str, ...] = (
    "download.epicgames.com",
    "fastly-download.epicgames.com",
    "epicgames-download1.akamaized.net",
    "cloudflare.epicgamescdn.com",
    "steamcontent.com",
    "steamstatic.com",
    "steamusercontent.com",
)

_CANDIDATE_ROOT = Path(__file__).resolve().parents[3]
_REPO_ROOT = _CANDIDATE_ROOT if (_CANDIDATE_ROOT / "configs").is_dir() else resolve_workspace_root()
DEFAULT_BUNDLES_PATH = (
    (_REPO_ROOT / "configs" / "bundles.yaml")
    if (_REPO_ROOT / "configs" / "bundles.yaml").is_file()
    else (Path("configs") / "bundles.yaml")
)


class AppBundle(BaseModel):
    id: str
    name: str
    category: str = "game"  # "game" | "app" | "custom"
    coupling: str = "tight"  # "tight" | "storefront"
    default_mode: str = "direct_clean"
    processes: list[str] = Field(default_factory=list)
    auth_domains: list[str] = Field(default_factory=list)
    download_cdn_domains: list[str] = Field(default_factory=list)
    path_patterns: list[str] = Field(default_factory=list)
    builtin: bool = True


def _clean_proc_list(items: list[str] | tuple[str, ...]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        name = Path(str(raw or "").strip().replace("\\", "/")).name.strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            out.append(name)
    return out


def _clean_domain_list(items: list[str] | tuple[str, ...]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        dom = str(raw or "").strip().lower().lstrip(".")
        if dom and dom not in seen:
            seen.add(dom)
            out.append(dom)
    return out


_BUNDLES_CACHE_LOCK = threading.Lock()
_BUNDLES_YAML_CACHE: dict[str, tuple[tuple[int, int], list[AppBundle]]] = {}


def clear_bundles_cache() -> None:
    """Invalidate the cached `configs/bundles.yaml` entries."""
    with _BUNDLES_CACHE_LOCK:
        _BUNDLES_YAML_CACHE.clear()


def load_bundles(
    bundles_path: str | Path | None = None,
    storage: Any | None = None,
) -> list[AppBundle]:
    """Load built-in bundles from configs/bundles.yaml (mtime-cached) and merge user custom bundles from Storage."""
    p = Path(bundles_path) if bundles_path is not None else DEFAULT_BUNDLES_PATH
    if not p.is_file():
        alt = _REPO_ROOT / "configs" / "bundles.yaml"
        if alt.is_file():
            p = alt

    builtin_bundles: list[AppBundle] = []
    seen_ids: set[str] = set()
    if p.is_file():
        try:
            rp = p.resolve()
            st = rp.stat()
            sig = (int(st.st_mtime_ns), int(st.st_size))
            cache_key = str(rp)
        except OSError:
            sig = None
            cache_key = ""

        cached_list: list[AppBundle] | None = None
        if sig is not None and cache_key:
            with _BUNDLES_CACHE_LOCK:
                hit = _BUNDLES_YAML_CACHE.get(cache_key)
                if hit is not None and hit[0] == sig:
                    cached_list = hit[1]

        if cached_list is None:
            parsed: list[AppBundle] = []
            try:
                raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                items = raw.get("bundles") if isinstance(raw, dict) else raw
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        bid = str(item.get("id") or "").strip().lower()
                        if not bid or bid in seen_ids:
                            continue
                        seen_ids.add(bid)
                        def_mode = str(item.get("default_mode") or "direct_clean").strip().lower()
                        if def_mode not in BUNDLE_MODES:
                            def_mode = "direct_clean"
                        parsed.append(
                            AppBundle(
                                id=bid,
                                name=str(item.get("name") or bid).strip(),
                                category=str(item.get("category") or "game").strip() or "game",
                                coupling=str(item.get("coupling") or "tight").strip().lower() or "tight",
                                default_mode=def_mode,
                                processes=_clean_proc_list(item.get("processes") or []),
                                auth_domains=_clean_domain_list(item.get("auth_domains") or []),
                                download_cdn_domains=_clean_domain_list(item.get("download_cdn_domains") or []),
                                path_patterns=[str(x).strip() for x in (item.get("path_patterns") or []) if str(x).strip()],
                                builtin=True,
                            )
                        )
            except Exception:
                parsed = []
            if sig is not None and cache_key and parsed:
                with _BUNDLES_CACHE_LOCK:
                    if len(_BUNDLES_YAML_CACHE) > 16:
                        _BUNDLES_YAML_CACHE.clear()
                    _BUNDLES_YAML_CACHE[cache_key] = (sig, parsed)
            cached_list = parsed

        builtin_bundles = [b.model_copy(deep=True) for b in cached_list]
        seen_ids = {b.id for b in builtin_bundles}

    bundles: list[AppBundle] = list(builtin_bundles)

    if storage is not None and hasattr(storage, "get_setting"):
        import json

        raw_custom = storage.get_setting("custom_bundles", "[]")
        try:
            custom_items = json.loads(raw_custom) if raw_custom else []
        except (TypeError, ValueError):
            custom_items = []
        if isinstance(custom_items, list):
            for item in custom_items:
                if not isinstance(item, dict):
                    continue
                bid = str(item.get("id") or "").strip().lower()
                if not bid or bid in seen_ids:
                    continue
                seen_ids.add(bid)
                def_mode = str(item.get("default_mode") or "direct_clean").strip().lower()
                if def_mode not in BUNDLE_MODES:
                    def_mode = "direct_clean"
                bundles.append(
                    AppBundle(
                        id=bid,
                        name=str(item.get("name") or bid).strip(),
                        category=str(item.get("category") or "custom").strip() or "custom",
                        coupling=str(item.get("coupling") or "tight").strip().lower() or "tight",
                        default_mode=def_mode,
                        processes=_clean_proc_list(item.get("processes") or []),
                        auth_domains=_clean_domain_list(item.get("auth_domains") or []),
                        download_cdn_domains=_clean_domain_list(item.get("download_cdn_domains") or []),
                        path_patterns=[str(x).strip() for x in (item.get("path_patterns") or []) if str(x).strip()],
                        builtin=False,
                    )
                )

    return bundles


def expand_running_bundle_processes(bundles: list[AppBundle]) -> dict[str, dict[str, Any]]:
    """Inspect active OS processes to detect running bundles and inherit tight child processes."""
    proc_to_bundle: dict[str, AppBundle] = {}
    for b in bundles:
        for p in b.processes:
            proc_to_bundle.setdefault(p.lower(), b)

    has_path_patterns = any(b.path_patterns for b in bundles)
    ppid_map_fn = getattr(getattr(psutil, "_psplatform", None), "ppid_map", None)
    ppid_by_pid: dict[int, int] = {}
    if callable(ppid_map_fn):
        try:
            ppid_by_pid = dict(ppid_map_fn() or {})
        except Exception:
            ppid_by_pid = {}
    if ppid_by_pid:
        attrs = ["pid", "name", "exe"] if has_path_patterns else ["pid", "name"]
    else:
        attrs = ["pid", "ppid", "name", "exe"] if has_path_patterns else ["pid", "ppid", "name"]
    pid_info: dict[int, tuple[int, str, str]] = {}
    try:
        for proc in psutil.process_iter(attrs):
            info = proc.info
            pid = int(info.get("pid") or 0)
            if pid <= 0:
                continue
            ppid = int(info["ppid"]) if info.get("ppid") is not None else int(ppid_by_pid.get(pid, 0))
            name = str(info.get("name") or "").strip()
            exe = str(info.get("exe") or "").strip()
            if not exe and name:
                matched_b = proc_to_bundle.get(name.lower())
                if matched_b is not None and matched_b.coupling == "tight" and callable(getattr(proc, "exe", None)):
                    try:
                        exe = str(proc.exe() or "").strip()
                    except (psutil.Error, OSError):
                        exe = ""
            if name:
                pid_info[pid] = (ppid, name, exe)
    except Exception:
        pid_info = {}

    result: dict[str, dict[str, Any]] = {
        b.id: {"running": False, "processes": set(), "inherited": set(), "path_regexes": set(b.path_patterns)}
        for b in bundles
    }
    matched_pids: dict[int, AppBundle] = {}
    for pid, (_ppid, name, exe) in pid_info.items():
        b = proc_to_bundle.get(name.lower())
        if b is None and exe:
            exe_low = exe.lower()
            for cand in bundles:
                for pat in cand.path_patterns:
                    try:
                        if re.search(pat, exe_low, re.IGNORECASE):
                            b = cand
                            break
                    except re.error:
                        continue
                if b is not None:
                    break
        if b is not None:
            matched_pids[pid] = b
            entry = result[b.id]
            entry["running"] = True
            entry["processes"].add(name)
            if b.coupling == "tight" and exe:
                parent_dir = str(Path(exe).parent)
                if len(parent_dir) > 6 and not parent_dir.lower().endswith("\\system32"):
                    escaped = re.escape(parent_dir)
                    entry["path_regexes"].add(f"(?i)^{escaped}.*")

    # Propagate children of tight bundle processes (multi-hop up to 4 levels)
    for _ in range(4):
        added = False
        for pid, (ppid, name, _exe) in pid_info.items():
            if pid in matched_pids:
                continue
            parent_bundle = matched_pids.get(ppid)
            if parent_bundle is not None and parent_bundle.coupling == "tight":
                matched_pids[pid] = parent_bundle
                entry = result[parent_bundle.id]
                entry["processes"].add(name)
                entry["inherited"].add(name)
                added = True
        if not added:
            break

    return {
        bid: {
            "running": bool(v["running"]),
            "processes": sorted(v["processes"], key=str.lower),
            "inherited": sorted(v["inherited"], key=str.lower),
            "path_regexes": sorted(v["path_regexes"]),
        }
        for bid, v in result.items()
    }


def match_process_to_bundle(
    proc_name: str,
    bundles: list[AppBundle],
    *,
    exe_path: str = "",
    running_map: dict[str, dict[str, Any]] | None = None,
) -> AppBundle | None:
    """Resolve a process name (or inherited running child) to its owning AppBundle."""
    clean = Path(str(proc_name or "").strip().replace("\\", "/")).name.lower()
    if not clean:
        return None
    for b in bundles:
        if any(p.lower() == clean for p in b.processes):
            return b
        if running_map:
            rm = running_map.get(b.id) or {}
            if any(str(p).lower() == clean for p in rm.get("processes") or []):
                return b
        if exe_path and b.path_patterns:
            for pat in b.path_patterns:
                try:
                    if re.search(pat, exe_path, re.IGNORECASE):
                        return b
                except re.error:
                    continue
    return None


def compile_bundle_rules(
    bundles: list[AppBundle],
    mode_map: dict[str, dict[str, Any]] | None = None,
    *,
    running_map: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compile indivisible sing-box & winws2 routing lists across all configured AppBundles."""
    modes = mode_map or {}
    direct_procs: list[str] = []
    direct_regex: list[str] = []
    direct_domains: list[str] = []
    vpn_procs: list[str] = []
    vpn_regex: list[str] = []
    vpn_domains: list[str] = []
    tcp_vpn_procs: list[str] = []
    tcp_vpn_regex: list[str] = []
    tcp_vpn_domains: list[str] = []
    pass_domains: list[str] = []
    dpi_auth_domains: list[str] = []
    enable_game_udp_dpi = False

    seen_dp: set[str] = set()
    seen_vp: set[str] = set()
    seen_tvp: set[str] = set()
    seen_dd: set[str] = set()
    seen_vd: set[str] = set()
    seen_tvd: set[str] = set()
    seen_pass: set[str] = set()
    seen_dpi_auth: set[str] = set()

    # Collect download CDNs from bundles explicitly switched to `vpn` so they are never forced to direct/pass.
    vpn_mode_cdn_doms: set[str] = set()
    for b in bundles:
        rec = modes.get(b.id) or {}
        b_mode = str(rec.get("mode") or b.default_mode or "direct_clean").strip().lower()
        if b_mode not in BUNDLE_MODES:
            b_mode = b.default_mode if b.default_mode in BUNDLE_MODES else "direct_clean"
        if b_mode == "vpn":
            for cdn in b.download_cdn_domains:
                cdn_c = cdn.strip().lower().lstrip(".")
                if cdn_c:
                    vpn_mode_cdn_doms.add(cdn_c)

    # Kernel anti-cheats and heavy game download CDNs are forced to direct / pass unless their bundle is in `vpn` mode.
    for ac_proc in KERNEL_ANTICHEAT_PROCESSES:
        if ac_proc.lower() not in seen_dp:
            seen_dp.add(ac_proc.lower())
            direct_procs.append(ac_proc)
    for cdn_dom in GAME_DOWNLOAD_CDN_DOMAINS:
        cdn_clean = cdn_dom.strip().lower().lstrip(".")
        if not cdn_clean or cdn_clean in vpn_mode_cdn_doms:
            continue
        if cdn_clean not in seen_dd:
            seen_dd.add(cdn_clean)
            direct_domains.append(cdn_clean)
        if cdn_clean not in seen_pass:
            seen_pass.add(cdn_clean)
            pass_domains.append(cdn_clean)

    for b in bundles:
        rec = modes.get(b.id) or {}
        mode = str(rec.get("mode") or b.default_mode or "direct_clean").strip().lower()
        if mode not in BUNDLE_MODES:
            mode = b.default_mode if b.default_mode in BUNDLE_MODES else "direct_clean"
        custom_procs = _clean_proc_list(rec.get("custom_processes") or [])
        inherited = _clean_proc_list((running_map or {}).get(b.id, {}).get("inherited") or [])
        all_procs = _clean_proc_list([*b.processes, *custom_procs, *inherited])
        all_regex = list(dict.fromkeys([*b.path_patterns, *((running_map or {}).get(b.id, {}).get("path_regexes") or [])]))

        # Storefront download CDNs stay direct & pass unless the bundle is explicitly routed via VPN.
        if mode != "vpn":
            for cdn in b.download_cdn_domains:
                if cdn not in seen_dd:
                    seen_dd.add(cdn)
                    direct_domains.append(cdn)
                if cdn not in seen_pass:
                    seen_pass.add(cdn)
                    pass_domains.append(cdn)

        if mode == "vpn":
            for p in all_procs:
                if p.lower() in KERNEL_ANTICHEAT_PROCESSES_LOW:
                    continue
                if p.lower() not in seen_vp:
                    seen_vp.add(p.lower())
                    vpn_procs.append(p)
            for rx in all_regex:
                if rx not in vpn_regex:
                    vpn_regex.append(rx)
            for dom in (*b.auth_domains, *b.download_cdn_domains):
                if dom not in seen_vd:
                    seen_vd.add(dom)
                    vpn_domains.append(dom)
        elif mode == "tcp_vpn_udp_direct":
            for p in all_procs:
                if p.lower() in KERNEL_ANTICHEAT_PROCESSES_LOW:
                    continue
                if p.lower() not in seen_tvp:
                    seen_tvp.add(p.lower())
                    tcp_vpn_procs.append(p)
            for rx in all_regex:
                if rx not in tcp_vpn_regex:
                    tcp_vpn_regex.append(rx)
            for dom in b.auth_domains:
                if dom not in seen_tvd:
                    seen_tvd.add(dom)
                    tcp_vpn_domains.append(dom)
        else:
            for p in all_procs:
                if p.lower() not in seen_dp:
                    seen_dp.add(p.lower())
                    direct_procs.append(p)
            for rx in all_regex:
                if rx not in direct_regex:
                    direct_regex.append(rx)
            if mode != "direct_dpi":
                for dom in b.auth_domains:
                    if dom not in seen_dd:
                        seen_dd.add(dom)
                        direct_domains.append(dom)
            if mode == "direct_clean":
                for dom in b.auth_domains:
                    if dom not in seen_pass:
                        seen_pass.add(dom)
                        pass_domains.append(dom)
            elif mode == "direct_dpi":
                if b.category == "game":
                    enable_game_udp_dpi = True
                for dom in b.auth_domains:
                    if dom not in seen_dpi_auth:
                        seen_dpi_auth.add(dom)
                        dpi_auth_domains.append(dom)

    return {
        "direct_processes": direct_procs,
        "direct_path_regexes": direct_regex,
        "direct_domains": direct_domains,
        "vpn_processes": vpn_procs,
        "vpn_path_regexes": vpn_regex,
        "vpn_domains": vpn_domains,
        "tcp_vpn_processes": tcp_vpn_procs,
        "tcp_vpn_path_regexes": tcp_vpn_regex,
        "tcp_vpn_domains": tcp_vpn_domains,
        "pass_domains": pass_domains,
        "dpi_auth_domains": dpi_auth_domains,
        "enable_game_udp_dpi": enable_game_udp_dpi,
    }
