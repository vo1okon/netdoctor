"""Declarative service catalog loader and single source of truth for domain clusters."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Iterable

import yaml

from netdoctor.paths import resolve_workspace_root

_CANDIDATE_ROOT = Path(__file__).resolve().parents[3]
_REPO_ROOT = _CANDIDATE_ROOT if (_CANDIDATE_ROOT / "configs").is_dir() else resolve_workspace_root()
DEFAULT_SERVICES_PATH = (
    (_REPO_ROOT / "configs" / "services.yaml")
    if (_REPO_ROOT / "configs" / "services.yaml").is_file()
    else (Path("configs") / "services.yaml")
)

_LOCK = threading.Lock()
_CACHE: dict[str, tuple[tuple[int, int] | None, dict[str, Any]]] = {}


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


def _clean_dom(raw: Any) -> str:
    return str(raw or "").strip().lower().strip(".")


def load_service_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Load configs/services.yaml with mtime caching."""
    p = Path(path) if path is not None else DEFAULT_SERVICES_PATH
    if not p.is_file():
        alt = _REPO_ROOT / "configs" / "services.yaml"
        if alt.is_file():
            p = alt
    key = str(p.resolve()) if p.is_file() else str(p)
    try:
        st = p.stat()
        sig: tuple[int, int] | None = (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        sig = None

    with _LOCK:
        cached = _CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]

    if not p.is_file():
        data: dict[str, Any] = {
            "multi_tenant_cdn_suffixes": (),
            "shared_cloud_hosts": (),
            "ru_direct_domains": DEFAULT_RU_DIRECT_DOMAINS,
            "clusters": [],
        }
    else:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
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
            domains = tuple(_clean_dom(d) for d in (item.get("domains") or ()) if _clean_dom(d))
            companions = tuple(_clean_dom(d) for d in (item.get("companion_domains") or ()) if _clean_dom(d))
            probe_map = {
                _clean_dom(k): _clean_dom(v)
                for k, v in (item.get("default_probe_hosts") or {}).items()
                if _clean_dom(k) and _clean_dom(v)
            }
            raw_sp = item.get("stream_probe")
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
            clusters.append(
                {
                    "id": cid,
                    "title": str(item.get("title") or cid).strip(),
                    "preset_group": (str(item.get("preset_group")).strip().lower() if item.get("preset_group") else None),
                    "enable_game_filter": bool(item.get("enable_game_filter", False)),
                    "recommended_dns": (str(item.get("recommended_dns")).strip() if item.get("recommended_dns") else None),
                    "geo_sensitive": bool(item.get("geo_sensitive", False)),
                    "quic_reject": bool(item.get("quic_reject", False)),
                    "atomic_cluster": bool(item.get("atomic_cluster", False)),
                    "domains": domains,
                    "companion_domains": companions,
                    "default_probe_hosts": probe_map,
                    "stream_probe": stream_probe,
                }
            )
        data = {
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


def get_ru_direct_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return compact RU/direct domain suffixes from configs/services.yaml."""
    return tuple(load_service_catalog(path).get("ru_direct_domains") or DEFAULT_RU_DIRECT_DOMAINS)


def get_ai_cluster_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return domains and companion domains for all `ai_*` clusters from configs/services.yaml."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        cid = str(cl.get("id") or "").lower()
        if not cid.startswith("ai_"):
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


def get_geo_sensitive_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return all primary and companion domains belonging to geo_sensitive clusters."""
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


def get_quic_reject_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return domains belonging to quic_reject clusters (primary + companion)."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["quic_reject"]:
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
