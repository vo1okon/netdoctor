"""Declarative service catalog loader and single source of truth for domain clusters."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping, NamedTuple

import yaml

from netdoctor.core.domain_utils import (
    MULTI_LABEL_TLDS as _MULTI_LABEL_TLDS,
    extract_etld1 as _extract_etld1,
    is_ip_address,
    normalize_host as _clean_dom,
)
from netdoctor.paths import resolve_workspace_root

_CANDIDATE_ROOT = Path(__file__).resolve().parents[3]
_REPO_ROOT = _CANDIDATE_ROOT if (_CANDIDATE_ROOT / "configs").is_dir() else resolve_workspace_root()
DEFAULT_SERVICES_PATH = (
    (_REPO_ROOT / "configs" / "services.yaml")
    if (_REPO_ROOT / "configs" / "services.yaml").is_file()
    else (Path("configs") / "services.yaml")
)
BUILTIN_SERVICES_PATH = Path(__file__).resolve().parent / "default_services.yaml"
BUILTIN_CATALOG_VERSION = 9

_LOCK = threading.Lock()
_CACHE: dict[str, tuple[tuple[int, int] | None, dict[str, Any]]] = {}
_PATH_RESOLVE_CACHE: dict[str, tuple[Path, str]] = {}
_SYNC_CHECKED_SIGS: dict[str, tuple[int, int] | None] = {}


DEFAULT_RU_DIRECT_DOMAINS: tuple[str, ...] = (
    "ru",
    "su",
    "xn--p1ai",
    "vk.com",
    "yandex.com",
    "yandex.net",
    "yastatic.net",
    "gosuslugi.ru",
    "sberbank.ru",
    "tbank.ru",
    "ozon.ru",
    "wildberries.ru",
    "avito.ru",
)

AI_FAIL_CLOSED_EXCLUDED_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "www.googleapis.com",
    }
)


DEFAULT_SHARED_CDN_ROOTS: tuple[str, ...] = (
    "akamaized.net",
    "cloudfront.net",
    "fastly.net",
    "cloudflare.net",
    "edgekey.net",
    "edgesuite.net",
)

SHARED_ROOT_DOMAINS: frozenset[str] = frozenset(
    {
        "googleapis.com",
        "googleusercontent.com",
        "gstatic.com",
        "cloudfront.net",
        "amazonaws.com",
        "akamaized.net",
        "akamaihd.net",
        "akamai.net",
        "akamaiedge.net",
        "akamaitechnologies.com",
        "fastly.net",
        "fastlylb.net",
        "azureedge.net",
        "edgekey.net",
        "edgesuite.net",
        "cloudflare.net",
        "msedge.net",
        "trafficmanager.net",
        "1e100.net",
        "jsdelivr.net",
        "unpkg.com",
        "cdnjs.com",
        "workers.dev",
        "pages.dev",
        "r2.dev",
        "github.io",
        "vercel.app",
        "netlify.app",
        "run.app",
        "livekit.cloud",
    }
)

_GROUP_LABEL_OVERRIDES: dict[str, str] = {
    "youtube": "YouTube",
    "discord": "Discord",
    "telegram": "Telegram",
    "reddit": "Reddit",
    "twitch": "Twitch",
    "spotify": "Spotify",
    "ai_google": "Google AI",
    "ai_openai": "OpenAI",
    "ai_anthropic": "Anthropic",
    "ai_xai": "xAI",
    "ai_ide": "AI IDE",
    "ai_other": "AI Services",
    "geo_meta": "Meta / Instagram",
    "geo_x": "X / Twitter",
}

_LEADING_NON_WORD_RE = re.compile(r"^[^\wА-Яа-яЁё]+", re.UNICODE)

# Multi-label TLDs, _extract_etld1, and _clean_dom are imported from netdoctor.core.domain_utils.


class OffloadTarget(NamedTuple):
    """Declarative VPN->DPI offload target descriptor."""

    policy: str  # "atomic_cluster" | "standalone" | "never"
    key: str
    domains: tuple[str, ...]
    payload_probe_host: str | None = None
    stream_discovery_url: str | None = None
    stream_host_regex: str | None = None
    stream_probe_path: str | None = None
    payload_probe_path: str = "/"
    secondary_probe_hosts: tuple[str, ...] = ()
    canary_idle_probe_confirm: bool = False
    offload_threshold_mb: float | None = None
    default_layer_vpn_first: str | None = None
    strategy_family: str = "general"
    regions: tuple[str, ...] = ("*",)


class ServiceSpec(NamedTuple):
    """Normalized declarative service entry loaded from services.yaml v3."""

    id: str
    title: str
    archetype: str | None
    preset_group: str | None
    domains: tuple[str, ...]
    companion_domains: tuple[str, ...]
    geo_sensitive: bool
    quic_reject: bool
    offload_policy: str
    atomic_cluster: bool
    offload_threshold_mb: float | None
    default_layer_vpn_first: str | None
    strategy_family: str
    payload_probe_host: str | None = None
    payload_probe_path: str = "/"
    secondary_probe_hosts: tuple[str, ...] = ()
    canary_idle_probe_confirm: bool = False
    process_names: tuple[str, ...] = ()
    raw_tcp_ports: tuple[int, ...] = ()
    regions: tuple[str, ...] = ("*",)


def _normalize_regions(raw_regions: Any) -> tuple[str, ...]:
    if raw_regions is None:
        return ("*",)
    if isinstance(raw_regions, str):
        items: Iterable[Any] = [raw_regions]
    elif isinstance(raw_regions, Iterable):
        items = raw_regions
    else:
        return ("*",)
    out: list[str] = []
    for r in items:
        s = str(r or "").strip().upper()
        if s and s not in out:
            out.append(s)
    return tuple(out) if out else ("*",)


def is_service_active_for_country(
    spec: ServiceSpec | OffloadTarget | Mapping[str, Any],
    country_cc: str | None,
) -> bool:
    """Return True if a service/cluster applies in `country_cc` (conservative RU fallback when unknown)."""
    if isinstance(spec, Mapping):
        regions = _normalize_regions(spec.get("regions"))
    else:
        regions = _normalize_regions(getattr(spec, "regions", ("*",)))
    if "*" in regions:
        return True
    if not country_cc or not str(country_cc).strip():
        return "RU" in regions
    return str(country_cc).strip().upper() in regions


# Canonical eTLD+1 and host normalization live in netdoctor.core.domain_utils.


def _parse_catalog_version(raw: Any) -> int:
    try:
        return int(raw or 1)
    except (TypeError, ValueError):
        return 1


def _parse_optional_positive_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if val > 0.0 else None


def _parse_default_layer(raw: Any) -> str | None:
    low = str(raw or "").strip().lower()
    if low in ("direct", "vpn"):
        return low
    return None


def ensure_services_catalog_synced(path: Path | None = None) -> bool:
    """Auto-sync `configs/services.yaml` from the built-in reference if missing or outdated."""
    if not BUILTIN_SERVICES_PATH.is_file():
        return False
    p = Path(path) if path is not None else DEFAULT_SERVICES_PATH
    try:
        builtin_bytes = BUILTIN_SERVICES_PATH.read_bytes()
    except OSError:
        return False

    needs_sync = not p.is_file()
    existing_bytes: bytes | None = None
    if not needs_sync:
        try:
            existing_bytes = p.read_bytes()
            raw = yaml.safe_load(existing_bytes.decode("utf-8")) or {}
            ver = _parse_catalog_version(raw.get("catalog_version")) if isinstance(raw, dict) else 1
            if ver < BUILTIN_CATALOG_VERSION:
                needs_sync = True
        except Exception:  # noqa: BLE001
            needs_sync = True

    if not needs_sync:
        return False

    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        if existing_bytes is not None and existing_bytes != builtin_bytes:
            bak_path = p.with_name(p.name + ".bak")
            shutil.copy2(p, bak_path)
        fd, tmp_name = tempfile.mkstemp(prefix=".services_sync_", suffix=".tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(builtin_bytes)
            os.replace(tmp_name, p)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        with _LOCK:
            _CACHE.pop(str(p.resolve()), None)
            _CACHE.pop(str(p), None)
            _PATH_RESOLVE_CACHE.pop("__default__", None)
            _SYNC_CHECKED_SIGS.pop(str(p.resolve()), None)
        return True
    except OSError:
        return False


def _stat_sig(p: Path) -> tuple[int, int] | None:
    try:
        st = p.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def load_service_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Load configs/services.yaml (v2 with archetype inheritance) with mtime caching."""
    is_default = path is None
    raw_key = "__default__" if is_default else str(path)
    with _LOCK:
        resolved_entry = _PATH_RESOLVE_CACHE.get(raw_key)
    if resolved_entry is not None:
        p, key = resolved_entry
    else:
        p = Path(path) if not is_default else DEFAULT_SERVICES_PATH
        exists = p.is_file()
        if not exists and is_default:
            alt = _REPO_ROOT / "configs" / "services.yaml"
            if alt.is_file():
                p = alt
                exists = True
        key = str(p.resolve()) if exists else str(p)
        if exists:
            with _LOCK:
                if len(_PATH_RESOLVE_CACHE) > 16:
                    _PATH_RESOLVE_CACHE.clear()
                _PATH_RESOLVE_CACHE[raw_key] = (p, key)

    sig = _stat_sig(p)
    if is_default:
        with _LOCK:
            checked_sig = _SYNC_CHECKED_SIGS.get(key)
        if sig is None or checked_sig != sig:
            if ensure_services_catalog_synced(p):
                sig = _stat_sig(p)
                key = str(p.resolve()) if sig is not None else str(p)
            with _LOCK:
                _SYNC_CHECKED_SIGS[key] = sig

    if sig is None and resolved_entry is not None:
        with _LOCK:
            _PATH_RESOLVE_CACHE.pop(raw_key, None)

    read_path = p
    if not read_path.is_file() and is_default and BUILTIN_SERVICES_PATH.is_file():
        read_path = BUILTIN_SERVICES_PATH
        sig = _stat_sig(read_path)
        key = str(read_path.resolve())

    with _LOCK:
        cached = _CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]

    if not read_path.is_file():
        data: dict[str, Any] = {
            "catalog_version": 1,
            "archetypes": {},
            "shared_cdn_roots": DEFAULT_SHARED_CDN_ROOTS,
            "multi_tenant_cdn_suffixes": (),
            "shared_cloud_hosts": (),
            "ru_direct_domains": DEFAULT_RU_DIRECT_DOMAINS,
            "clusters": [],
        }
    else:
        raw = yaml.safe_load(read_path.read_text(encoding="utf-8")) or {}
        catalog_version = _parse_catalog_version(raw.get("catalog_version"))
        archetypes: dict[str, dict[str, Any]] = {}
        raw_archetypes = raw.get("archetypes")
        if isinstance(raw_archetypes, dict):
            for arch_name, arch_val in raw_archetypes.items():
                if not isinstance(arch_val, dict):
                    continue
                aname = str(arch_name or "").strip().lower()
                if aname:
                    archetypes[aname] = dict(arch_val)

        raw_shared_roots = raw.get("shared_cdn_roots")
        shared_cdn_roots = tuple(
            dict.fromkeys(
                _clean_dom(x)
                for x in (raw_shared_roots if raw_shared_roots is not None else DEFAULT_SHARED_CDN_ROOTS)
                if _clean_dom(x)
            )
        )
        raw_cdn = raw.get("multi_tenant_cdn_suffixes")
        if raw_cdn is None:
            raw_cdn = raw.get("shared_cloud_hosts")
        cdn_suffixes = tuple(_clean_dom(x) for x in (raw_cdn or ()) if _clean_dom(x))
        raw_ru = raw.get("ru_direct_domains")
        ru_direct = tuple(
            dict.fromkeys(_clean_dom(x) for x in (raw_ru if raw_ru is not None else DEFAULT_RU_DIRECT_DOMAINS) if _clean_dom(x))
        )
        clusters: list[dict[str, Any]] = []
        for item in raw.get("clusters") or ():
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id") or "").strip().lower()
            if not cid:
                continue
            arch_name_raw = str(item.get("archetype") or "").strip().lower()
            arch_name = arch_name_raw or None
            arch_defaults = archetypes.get(arch_name_raw, {}) if arch_name_raw else {}
            merged = {**arch_defaults, **item}

            domains = tuple(_clean_dom(d) for d in (merged.get("domains") or ()) if _clean_dom(d))
            companions = tuple(_clean_dom(d) for d in (merged.get("companion_domains") or ()) if _clean_dom(d))
            probe_map = {
                _clean_dom(k): _clean_dom(v)
                for k, v in (merged.get("default_probe_hosts") or {}).items()
                if _clean_dom(k) and _clean_dom(v)
            }
            raw_sp = merged.get("stream_probe")
            stream_probe: dict[str, Any] | None = None
            if isinstance(raw_sp, dict):
                sp_doms = tuple(_clean_dom(d) for d in (raw_sp.get("domains") or ()) if _clean_dom(d))
                sp_url = str(raw_sp.get("discovery_url") or "").strip()
                sp_rx = str(raw_sp.get("shard_regex") or "").strip()
                if sp_doms and sp_url and sp_rx:
                    stream_probe = {
                        "domains": sp_doms,
                        "discovery_url": sp_url,
                        "shard_regex": sp_rx,
                        "probe_path": str(raw_sp.get("probe_path") or "/generate_204").strip() or "/generate_204",
                        "require_throughput": bool(raw_sp.get("require_throughput", True)),
                    }
            raw_policy = str(merged.get("offload_policy") or "").strip().lower()
            is_geo = bool(merged.get("geo_sensitive", False))
            is_atomic_flag = bool(merged.get("atomic_cluster", False))
            offload_eligible = merged.get("offload_eligible")
            if offload_eligible is False or raw_policy == "never":
                offload_policy = "never"
            elif raw_policy == "eligible":
                offload_policy = "eligible"
                is_atomic_flag = bool(merged.get("atomic_cluster", True))
            elif raw_policy in ("atomic_cluster", "standalone"):
                offload_policy = raw_policy
            elif cid.startswith("ai_") or is_geo:
                offload_policy = "never"
            elif is_atomic_flag:
                offload_policy = "atomic_cluster"
            else:
                offload_policy = "standalone"

            offload_threshold_mb = _parse_optional_positive_float(merged.get("offload_threshold_mb"))
            default_layer_vpn_first = _parse_default_layer(merged.get("default_layer_vpn_first"))
            strategy_family = str(merged.get("strategy_family") or "general").strip().lower() or "general"
            regions = _normalize_regions(merged.get("regions"))

            process_names = tuple(
                dict.fromkeys(str(p_val).strip() for p_val in (merged.get("process_names") or ()) if str(p_val).strip())
            )
            raw_tcp_ports_list: list[int] = []
            for p_raw in merged.get("raw_tcp_ports") or ():
                try:
                    p_int = int(p_raw)
                except (TypeError, ValueError):
                    continue
                if 1 <= p_int <= 65535 and p_int not in raw_tcp_ports_list:
                    raw_tcp_ports_list.append(p_int)
            clusters.append(
                {
                    "id": cid,
                    "title": str(merged.get("title") or cid).strip(),
                    "archetype": arch_name,
                    "preset_group": (str(merged.get("preset_group")).strip().lower() if merged.get("preset_group") else None),
                    "enable_game_filter": bool(merged.get("enable_game_filter", False)),
                    "recommended_dns": (str(merged.get("recommended_dns")).strip() if merged.get("recommended_dns") else None),
                    "geo_sensitive": is_geo,
                    "quic_reject": bool(merged.get("quic_reject", False)),
                    "atomic_cluster": is_atomic_flag or offload_policy == "atomic_cluster",
                    "offload_policy": offload_policy,
                    "offload_eligible": offload_policy != "never",
                    "offload_threshold_mb": offload_threshold_mb,
                    "default_layer_vpn_first": default_layer_vpn_first,
                    "strategy_family": strategy_family,
                    "regions": regions,
                    "process_names": process_names,
                    "raw_tcp_ports": tuple(raw_tcp_ports_list),
                    "domains": domains,
                    "companion_domains": companions,
                    "default_probe_hosts": probe_map,
                    "stream_probe": stream_probe,
                    "payload_probe_host": _clean_dom(merged.get("payload_probe_host")) or None,
                    "payload_probe_path": (
                        (lambda pp: pp if pp.startswith("/") else f"/{pp}")(
                            str(merged.get("payload_probe_path") or "/").strip() or "/"
                        )
                    ),
                    "secondary_probe_hosts": tuple(
                        dict.fromkeys(_clean_dom(h) for h in (merged.get("secondary_probe_hosts") or ()) if _clean_dom(h))
                    ),
                    "canary_idle_probe_confirm": bool(merged.get("canary_idle_probe_confirm", False)),
                    "stream_discovery_url": (
                        str(merged.get("stream_discovery_url") or (stream_probe.get("discovery_url") if stream_probe else "") or "").strip()
                        or None
                    ),
                    "stream_host_regex": (
                        str(merged.get("stream_host_regex") or (stream_probe.get("shard_regex") if stream_probe else "") or "").strip()
                        or None
                    ),
                    "stream_probe_path": (
                        str(merged.get("stream_probe_path") or (stream_probe.get("probe_path") if stream_probe else "") or "").strip()
                        or None
                    ),
                }
            )
        data = {
            "catalog_version": catalog_version,
            "archetypes": archetypes,
            "shared_cdn_roots": shared_cdn_roots,
            "multi_tenant_cdn_suffixes": cdn_suffixes,
            "shared_cloud_hosts": cdn_suffixes,
            "ru_direct_domains": ru_direct,
            "clusters": clusters,
        }

    with _LOCK:
        if len(_CACHE) > 8:
            _CACHE.clear()
        _CACHE[key] = (sig, data)
    return data


def get_shared_cdn_roots(path: str | Path | None = None) -> frozenset[str]:
    """Return bare shared multi-tenant CDN root domains that must never be offloaded as a whole."""
    return frozenset(load_service_catalog(path).get("shared_cdn_roots") or DEFAULT_SHARED_CDN_ROOTS)


def resolve_offload_target(
    domain: str,
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> OffloadTarget:
    """Resolve `domain` to a declarative OffloadTarget(policy, key, domains)."""
    low = _clean_dom(domain)
    if not low or "." not in low or is_ip_address(low):
        return OffloadTarget("never", low, ())

    cat = load_service_catalog(path)
    ru_direct = cat.get("ru_direct_domains") or DEFAULT_RU_DIRECT_DOMAINS
    if country_cc in (None, "") or str(country_cc).strip().lower() == "ru":
        if any(low == d or low.endswith("." + d) for d in ru_direct):
            return OffloadTarget("never", low, ())

    shared_roots = frozenset(cat.get("shared_cdn_roots") or DEFAULT_SHARED_CDN_ROOTS)
    multi_tenant = frozenset(cat.get("multi_tenant_cdn_suffixes") or ())
    blocked_roots = shared_roots | multi_tenant
    etld1 = _extract_etld1(low)
    clusters = cat.get("clusters") or ()

    # 1. Explicit `never` clusters (AI, geo-restricted, direct_cdn, etc.) always win.
    never_domains: set[str] = set()
    for cl in clusters:
        if cl.get("offload_policy") != "never":
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        never_domains.update(d for d in (*cl.get("domains", ()), *cl.get("companion_domains", ())) if d and d not in shared_roots)
        members = [d for d in (*cl.get("domains", ()), *cl.get("companion_domains", ())) if d and d not in shared_roots]
        if any(low == d or low.endswith("." + d) for d in members):
            return OffloadTarget(
                "never",
                f"cluster:{cl['id']}",
                (),
                offload_threshold_mb=cl.get("offload_threshold_mb"),
                default_layer_vpn_first=cl.get("default_layer_vpn_first"),
                strategy_family=str(cl.get("strategy_family") or "general"),
                regions=tuple(cl.get("regions") or ("*",)),
            )

    # 2. Declared `atomic_cluster` / `eligible` services move all non-`never` member domains together.
    for cl in clusters:
        if cl.get("offload_policy") not in ("atomic_cluster", "eligible"):
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        members = [d for d in (*cl.get("domains", ()), *cl.get("companion_domains", ())) if d and d not in shared_roots]
        if any(low == d or low.endswith("." + d) for d in members):
            all_doms = tuple(
                dict.fromkeys(
                    d for d in (*cl.get("domains", ()), *cl.get("companion_domains", ())) if d and d not in never_domains
                )
            )
            return OffloadTarget(
                "atomic_cluster",
                f"cluster:{cl['id']}",
                all_doms,
                payload_probe_host=cl.get("payload_probe_host"),
                stream_discovery_url=cl.get("stream_discovery_url"),
                stream_host_regex=cl.get("stream_host_regex"),
                stream_probe_path=cl.get("stream_probe_path"),
                payload_probe_path=cl.get("payload_probe_path") or "/",
                secondary_probe_hosts=tuple(cl.get("secondary_probe_hosts") or ()),
                canary_idle_probe_confirm=bool(cl.get("canary_idle_probe_confirm", False)),
                offload_threshold_mb=cl.get("offload_threshold_mb"),
                default_layer_vpn_first=cl.get("default_layer_vpn_first"),
                strategy_family=str(cl.get("strategy_family") or "general"),
                regions=tuple(cl.get("regions") or ("*",)),
            )

    # 3. Bare or subdomain hits on shared multi-tenant CDN roots are forbidden.
    if low in blocked_roots or etld1 in shared_roots or any(low.endswith("." + r) for r in shared_roots):
        return OffloadTarget("never", etld1, ())

    # 4. Unknown/standalone sites offload strictly by eTLD+1.
    return OffloadTarget("standalone", etld1, (etld1,))


def get_multi_tenant_cdn_suffixes(path: str | Path | None = None) -> frozenset[str]:
    """Return unified multi-tenant CDN/cloud suffixes from configs/services.yaml."""
    return frozenset(load_service_catalog(path).get("multi_tenant_cdn_suffixes") or ())


def is_multi_tenant_cdn_host(domain: str, path: str | Path | None = None) -> bool:
    """Return True when `domain` is a concrete subdomain of a multi-tenant CDN/cloud suffix."""
    low = _clean_dom(domain)
    if not low or "." not in low:
        return False
    for sfx in get_multi_tenant_cdn_suffixes(path):
        if low.endswith("." + sfx) and low != sfx:
            return True
    return False


def get_service_specs(path: str | Path | None = None) -> tuple[ServiceSpec, ...]:
    """Return normalized ServiceSpec tuples for all clusters in the service catalog."""
    specs: list[ServiceSpec] = []
    for cl in load_service_catalog(path).get("clusters") or ():
        specs.append(
            ServiceSpec(
                id=str(cl["id"]),
                title=str(cl.get("title") or cl["id"]),
                archetype=cl.get("archetype"),
                preset_group=cl.get("preset_group"),
                domains=tuple(cl.get("domains") or ()),
                companion_domains=tuple(cl.get("companion_domains") or ()),
                geo_sensitive=bool(cl.get("geo_sensitive", False)),
                quic_reject=bool(cl.get("quic_reject", False)),
                offload_policy=str(cl.get("offload_policy") or "standalone"),
                atomic_cluster=bool(cl.get("atomic_cluster", False)),
                offload_threshold_mb=cl.get("offload_threshold_mb"),
                default_layer_vpn_first=cl.get("default_layer_vpn_first"),
                strategy_family=str(cl.get("strategy_family") or "general"),
                payload_probe_host=cl.get("payload_probe_host"),
                payload_probe_path=str(cl.get("payload_probe_path") or "/"),
                secondary_probe_hosts=tuple(cl.get("secondary_probe_hosts") or ()),
                canary_idle_probe_confirm=bool(cl.get("canary_idle_probe_confirm", False)),
                process_names=tuple(cl.get("process_names") or ()),
                raw_tcp_ports=tuple(cl.get("raw_tcp_ports") or ()),
                regions=tuple(cl.get("regions") or ("*",)),
            )
        )
    return tuple(specs)


def get_direct_cdn_domains(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> tuple[str, ...]:
    """Return all primary and companion domains for clusters with `default_layer_vpn_first == 'direct'`."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if cl.get("default_layer_vpn_first") != "direct":
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        for dom in (*cl.get("domains", ()), *cl.get("companion_domains", ())):
            clean = _clean_dom(dom)
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


def get_geo_vpn_domains(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
    ignore_country: bool = False,
) -> tuple[str, ...]:
    """Return primary and companion domains for non-AI `geo_vpn` clusters active in `country_cc`."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        cid = str(cl.get("id") or "").lower()
        if cid.startswith("ai_"):
            continue
        if cl.get("archetype") != "geo_vpn" and cl.get("default_layer_vpn_first") != "vpn":
            continue
        if not ignore_country and not is_service_active_for_country(cl, country_cc):
            continue
        for dom in (*cl.get("domains", ()), *cl.get("companion_domains", ())):
            clean = _clean_dom(dom)
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


def get_ru_direct_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return compact RU/direct domain suffixes from configs/services.yaml."""
    return tuple(load_service_catalog(path).get("ru_direct_domains") or DEFAULT_RU_DIRECT_DOMAINS)


_DPI_PRIMARY_ARCHETYPES: frozenset[str] = frozenset({"dpi_media", "dpi_realtime", "dpi_web"})


def get_dpi_primary_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return primary and companion domains for DPI archetypes (dpi_media/dpi_realtime/dpi_web)."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if str(cl.get("archetype") or "").strip().lower() not in _DPI_PRIMARY_ARCHETYPES:
            continue
        for dom in (*cl.get("domains", ()), *cl.get("companion_domains", ())):
            clean = _clean_dom(dom)
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


def is_dpi_primary_domain(domain: str, path: str | Path | None = None) -> bool:
    """Return True if `domain` belongs to a DPI-primary cluster (exact or suffix match)."""
    low = _clean_dom(domain)
    if not low:
        return False
    return any(low == d or low.endswith("." + d) for d in get_dpi_primary_domains(path))


def get_strategy_family(domain: str | None, path: str | Path | None = None) -> str:
    """Resolve `strategy_family` ('video', 'cloudflare', 'general') for `domain` from services.yaml."""
    clean = _clean_dom(domain or "")
    if not clean:
        return "general"
    fam = str(resolve_offload_target(clean, path=path).strategy_family or "general").strip().lower()
    return fam or "general"


def get_domains_for_strategy_family(strategy_family: str, path: str | Path | None = None) -> tuple[str, ...]:
    """Return all primary and companion domains for DPI-primary clusters matching `strategy_family`."""
    wanted = (strategy_family or "general").strip().lower() or "general"
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if str(cl.get("archetype") or "").strip().lower() not in _DPI_PRIMARY_ARCHETYPES:
            continue
        cl_fam = str(cl.get("strategy_family") or "general").strip().lower() or "general"
        if cl_fam != wanted:
            continue
        for dom in (*cl.get("domains", ()), *cl.get("companion_domains", ())):
            clean = _clean_dom(dom)
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


def get_dpi_calibration_clusters(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return one representative calibration target per `strategy_family` from services.yaml."""
    by_family: dict[str, dict[str, Any]] = {}
    for cl in load_service_catalog(path).get("clusters") or ():
        if str(cl.get("archetype") or "").strip().lower() not in _DPI_PRIMARY_ARCHETYPES:
            continue
        fam = str(cl.get("strategy_family") or "general").strip().lower() or "general"
        if fam in by_family:
            continue
        doms = tuple(str(d).strip().lower() for d in (cl.get("domains") or ()) if str(d).strip())
        if not doms:
            continue
        host = str(cl.get("payload_probe_host") or doms[0]).strip().lower()
        cid = str(cl.get("id") or fam).strip().lower()
        title = str(cl.get("title") or cid.title()).strip()
        by_family[fam] = {
            "id": cid,
            "label": title,
            "host": host,
            "strategy_family": fam,
            "domains": doms,
            "stream_discovery_url": str(cl.get("stream_discovery_url") or ""),
            "stream_shard_regex": str(cl.get("stream_shard_regex") or ""),
        }
    return [by_family[f] for f in ("video", "cloudflare", "general") if f in by_family] + [
        v for k, v in by_family.items() if k not in ("video", "cloudflare", "general")
    ]


def get_ai_cluster_domains(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> tuple[str, ...]:
    """Return domains and companion domains for all `ai_*` clusters active in `country_cc`."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        cid = str(cl.get("id") or "").lower()
        if not cid.startswith("ai_"):
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        for dom in (*cl.get("domains", ()), *cl.get("companion_domains", ())):
            clean = _clean_dom(dom)
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(out)


get_shared_cloud_hosts = get_multi_tenant_cdn_suffixes
is_shared_cloud_host = is_multi_tenant_cdn_host


def get_companion_domains(domain: str, path: str | Path | None = None) -> tuple[str, ...]:
    """Return companion domains and peer primary domains for any cluster matching `domain`."""
    low = _clean_dom(domain)
    if not low:
        return ()
    shared_set = get_shared_cloud_hosts(path)
    if low in shared_set:
        return ()
    out: list[str] = []
    seen: set[str] = {low}
    for cl in load_service_catalog(path).get("clusters") or ():
        prim = cl["domains"]
        comp = cl["companion_domains"]
        members = [d for d in (*prim, *comp) if d and d not in shared_set]
        if any(low == d or low.endswith("." + d) for d in members):
            for cand in (*prim, *comp):
                if cand and cand not in seen:
                    seen.add(cand)
                    out.append(cand)
    return tuple(out)


def get_cdn_domain_expansions(path: str | Path | None = None) -> dict[str, tuple[str, ...]]:
    """Build primary_domain -> tuple[companion_domains...] mapping from services.yaml."""
    mapping: dict[str, tuple[str, ...]] = {}
    for cl in load_service_catalog(path).get("clusters") or ():
        for prim in cl["domains"]:
            peers = tuple(
                dict.fromkeys(d for d in (*cl["domains"], *cl["companion_domains"]) if d and d != prim)
            )
            if peers:
                mapping[prim] = peers
    return mapping


def get_geo_sensitive_domains(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> tuple[str, ...]:
    """Return all primary and companion domains belonging to active geo_sensitive clusters."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["geo_sensitive"]:
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        for dom in (*cl["domains"], *cl["companion_domains"]):
            if dom and dom not in seen:
                seen.add(dom)
                out.append(dom)
    return tuple(out)


def get_smartdns_eligible_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return geo_sensitive cluster domains eligible for SmartDNS."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["geo_sensitive"]:
            continue
        for dom in (*cl["domains"], *cl["companion_domains"]):
            if dom and dom not in seen:
                seen.add(dom)
                out.append(dom)
    return tuple(out)


def get_geo_seed_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return primary domains of geo_sensitive clusters for initial calibration seeding."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["geo_sensitive"]:
            continue
        for dom in cl["domains"]:
            if dom and dom not in seen:
                seen.add(dom)
                out.append(dom)
    return tuple(out)


def get_quic_reject_domains(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> tuple[str, ...]:
    """Return domains belonging to active quic_reject clusters (primary + companion)."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["quic_reject"]:
            continue
        if not is_service_active_for_country(cl, country_cc):
            continue
        for dom in (*cl["domains"], *cl["companion_domains"]):
            if dom and dom not in seen:
                seen.add(dom)
                out.append(dom)
    return tuple(out)


def get_service_presets(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Aggregate clusters by `preset_group` into one-click service presets."""
    presets: dict[str, dict[str, Any]] = {}
    for cl in load_service_catalog(path).get("clusters") or ():
        pg = cl["preset_group"]
        if not pg:
            continue
        entry = presets.get(pg)
        if entry is None:
            entry = {
                "id": pg,
                "title": cl["title"],
                "domains": [],
                "enable_game_filter": bool(cl["enable_game_filter"]),
                "recommended_dns": cl["recommended_dns"],
            }
            presets[pg] = entry
        else:
            entry["enable_game_filter"] = entry["enable_game_filter"] or bool(cl["enable_game_filter"])
            if not entry["recommended_dns"] and cl["recommended_dns"]:
                entry["recommended_dns"] = cl["recommended_dns"]
        for dom in (*cl["domains"], *cl["companion_domains"]):
            if dom and dom not in entry["domains"]:
                entry["domains"].append(dom)
    return presets


def get_domain_aliases(
    path: str | Path | None = None,
    *,
    exclude_geo: bool = False,
) -> tuple[tuple[tuple[str, ...], str], ...]:
    """Build (companion_tuple, canonical_domain) pairs from clusters (for hosts-guard core target protection)."""
    aliases: list[tuple[tuple[str, ...], str]] = []
    for cl in load_service_catalog(path).get("clusters") or ():
        if exclude_geo and cl["geo_sensitive"]:
            continue
        if not cl["domains"] or not cl["companion_domains"]:
            continue
        canonical = cl["domains"][0]
        others = tuple(dict.fromkeys([*cl["domains"][1:], *cl["companion_domains"]]))
        if others:
            aliases.append((others, canonical))
    return tuple(aliases)


def get_default_probe_host(domain: str, path: str | Path | None = None) -> str | None:
    """Return a concrete probing subdomain for a bare CDN/service domain when configured."""
    low = _clean_dom(domain)
    if not low:
        return None
    for cl in load_service_catalog(path).get("clusters") or ():
        hit = cl["default_probe_hosts"].get(low)
        if hit:
            return hit
    return None


def get_atomic_cluster_domains(domain: str, path: str | Path | None = None) -> tuple[str, ...]:
    """Return all domains of an atomic cluster matching `domain`, or `()` if not atomic."""
    low = _clean_dom(domain)
    if not low:
        return ()
    shared_set = get_shared_cloud_hosts(path)
    if low in shared_set:
        return ()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl.get("atomic_cluster"):
            continue
        members = [d for d in (*cl["domains"], *cl["companion_domains"]) if d and d not in shared_set]
        if any(low == d or low.endswith("." + d) for d in members):
            return tuple(dict.fromkeys((*cl["domains"], *cl["companion_domains"])))
    return ()


def get_stream_probe_spec(domain: str, path: str | Path | None = None) -> dict[str, Any] | None:
    """Return stream-shard probe spec for any domain belonging to a cluster with `stream_probe`."""
    low = _clean_dom(domain)
    if not low:
        return None
    shared_set = get_shared_cloud_hosts(path)
    if low in shared_set:
        return None
    for cl in load_service_catalog(path).get("clusters") or ():
        sp = cl.get("stream_probe")
        if not isinstance(sp, dict):
            continue
        members = [d for d in (*cl["domains"], *cl["companion_domains"]) if d and d not in shared_set]
        if any(low == d or low.endswith("." + d) for d in members):
            return {
                "cluster_id": cl["id"],
                "primary_domains": tuple(cl["domains"]),
                **sp,
            }
    return None


def is_stream_domain(domain: str, path: str | Path | None = None) -> bool:
    """Return True when `domain` equals or is a subdomain of a cluster's stream_probe domain."""
    low = _clean_dom(domain)
    sp = get_stream_probe_spec(low, path)
    if not sp:
        return False
    return any(low == sd or low.endswith("." + sd) for sd in sp["domains"])


def get_cluster_raw_tcp_rules(
    path: str | Path | None = None,
    *,
    country_cc: str | None = None,
) -> list[dict[str, Any]]:
    """Return declarative raw-TCP process/port rules for active clusters defining `process_names` and `raw_tcp_ports`."""
    rules: list[dict[str, Any]] = []
    for cl in load_service_catalog(path).get("clusters") or ():
        if not is_service_active_for_country(cl, country_cc):
            continue
        procs = tuple(cl.get("process_names") or ())
        ports = tuple(cl.get("raw_tcp_ports") or ())
        if not procs or not ports:
            continue
        rules.append(
            {
                "id": cl["id"],
                "domains": tuple(cl.get("domains") or ()),
                "process_names": procs,
                "raw_tcp_ports": ports,
            }
        )
    return rules


def _excluded_shared_roots(cat: Mapping[str, Any]) -> set[str]:
    excluded: set[str] = set(SHARED_ROOT_DOMAINS)
    for raw in (*((cat.get("shared_cdn_roots") or ())), *((cat.get("multi_tenant_cdn_suffixes") or ()))):
        etld = _extract_etld1(str(raw or ""))
        if etld:
            excluded.add(etld)
    return excluded


def get_locked_session_roots(
    catalog: Mapping[str, Any] | None = None,
    ai_route_active: bool = True,
    *,
    country_cc: str | None = None,
) -> dict[str, str]:
    """Dynamically compute `{root_domain: 'ai' | 'geo_vpn'}` from service catalog clusters.

    Shared multi-tenant cloud/CDN/hosting roots (`SHARED_ROOT_DOMAINS` + catalog shared roots)
    are strictly excluded so unrelated services are never locked together.
    """
    cat = catalog if catalog is not None else load_service_catalog()
    excluded = _excluded_shared_roots(cat)
    locked: dict[str, str] = {}
    for cl in cat.get("clusters") or ():
        if not isinstance(cl, Mapping):
            continue
        if country_cc is not None and not is_service_active_for_country(cl, country_cc):
            continue
        cid = str(cl.get("id") or "").strip().lower()
        is_ai = cid.startswith("ai_")
        is_geo_vpn = (
            not is_ai
            and (
                cl.get("archetype") == "geo_vpn"
                or cl.get("default_layer_vpn_first") == "vpn"
            )
        )
        if not is_ai and not is_geo_vpn:
            continue
        if is_ai and not ai_route_active:
            continue
        for dom in (*(cl.get("domains") or ()), *(cl.get("companion_domains") or ())):
            root = _extract_etld1(str(dom or ""))
            # Bare microsoft.com hosts Teams/OneDrive/Office/Store; only copilot.microsoft.com belongs to rs-ai.
            if not root or "." not in root or root in excluded or root == "microsoft.com":
                continue
            if is_ai:
                locked[root] = "ai"
            else:
                locked.setdefault(root, "geo_vpn")
    return locked


def _clean_group_label(cid: str, raw_title: str) -> str:
    if cid in _GROUP_LABEL_OVERRIDES:
        return _GROUP_LABEL_OVERRIDES[cid]
    title = str(raw_title or cid).strip()
    stripped = _LEADING_NON_WORD_RE.sub("", title).strip()
    return stripped or title or cid


def get_domain_group(
    host: str,
    catalog: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    """Return `(group_key, group_label)` for UI Monitor grouping."""
    low = _clean_dom(host)
    if not low:
        return ("host:", "")
    if is_ip_address(low):
        return (f"host:{low}", low)

    cat = catalog if catalog is not None else load_service_catalog()
    shared_cdn = frozenset(cat.get("shared_cdn_roots") or DEFAULT_SHARED_CDN_ROOTS)
    excluded = _excluded_shared_roots(cat)

    for cl in cat.get("clusters") or ():
        if not isinstance(cl, Mapping):
            continue
        cid = str(cl.get("id") or "").strip().lower()
        if not cid:
            continue
        members = [
            _clean_dom(d)
            for d in (*(cl.get("domains") or ()), *(cl.get("companion_domains") or ()))
            if _clean_dom(d) and _clean_dom(d) not in shared_cdn
        ]
        if any(low == d or low.endswith("." + d) for d in members):
            return (f"svc:{cid}", _clean_group_label(cid, str(cl.get("title") or cid)))

    etld1 = _extract_etld1(low)
    if not etld1 or low in excluded or etld1 in excluded:
        return (f"host:{low}", low)
    return (f"root:{etld1}", etld1)


def get_auto_tune_seed_domains(path: str | Path | None = None) -> list[str]:
    """Return core non-geo service domains used by one-click auto_tune_all_sync."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if cl["geo_sensitive"]:
            continue
        if cl["preset_group"] in ("discord", "youtube", "telegram", "social") or cl["id"] == "rutracker":
            for dom in cl["domains"]:
                if dom not in seen:
                    seen.add(dom)
                    out.append(dom)
            for comp in cl["companion_domains"][:2]:
                if comp not in seen:
                    seen.add(comp)
                    out.append(comp)
    return out
