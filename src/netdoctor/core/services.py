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
        data: dict[str, Any] = {"shared_cloud_hosts": [], "clusters": []}
    else:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        shared = tuple(_clean_dom(x) for x in (raw.get("shared_cloud_hosts") or ()) if _clean_dom(x))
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
            clusters.append(
                {
                    "id": cid,
                    "title": str(item.get("title") or cid).strip(),
                    "preset_group": (str(item.get("preset_group")).strip().lower() if item.get("preset_group") else None),
                    "enable_game_filter": bool(item.get("enable_game_filter", False)),
                    "recommended_dns": (str(item.get("recommended_dns")).strip() if item.get("recommended_dns") else None),
                    "geo_sensitive": bool(item.get("geo_sensitive", False)),
                    "smartdns_incompatible": bool(item.get("smartdns_incompatible", False)),
                    "quic_reject": bool(item.get("quic_reject", False)),
                    "domains": domains,
                    "companion_domains": companions,
                    "default_probe_hosts": probe_map,
                }
            )
        data = {"shared_cloud_hosts": shared, "clusters": clusters}

    with _LOCK:
        if len(_CACHE) > 8:
            _CACHE.clear()
        _CACHE[key] = (sig, data)
    return data


def get_shared_cloud_hosts(path: str | Path | None = None) -> frozenset[str]:
    """Return multi-tenant cloud suffixes whose subdomains must never collapse to eTLD+1."""
    return frozenset(load_service_catalog(path).get("shared_cloud_hosts") or ())


def is_shared_cloud_host(domain: str, path: str | Path | None = None) -> bool:
    """Return True when `domain` is a concrete subdomain of a shared cloud suffix."""
    low = _clean_dom(domain)
    if not low or "." not in low:
        return False
    for sfx in get_shared_cloud_hosts(path):
        if low.endswith("." + sfx) and low != sfx:
            return True
    return False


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


def expand_cluster_domains(domains: Iterable[str], path: str | Path | None = None) -> list[str]:
    """Expand a sequence of domains with their cluster companions while preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in domains:
        low = _clean_dom(raw)
        if not low:
            continue
        for cand in (low, *get_companion_domains(low, path)):
            if cand and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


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


def get_smartdns_incompatible_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return all domains belonging to clusters marked `smartdns_incompatible: true`."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl.get("smartdns_incompatible"):
            continue
        for dom in (*cl["domains"], *cl["companion_domains"]):
            if dom and dom not in seen:
                seen.add(dom)
                out.append(dom)
    return tuple(out)


def is_smartdns_incompatible_domain(domain: str, path: str | Path | None = None) -> bool:
    """Return True if `domain` (or its parent suffix) belongs to a smartdns_incompatible cluster."""
    low = _clean_dom(domain)
    if not low:
        return False
    return any(low == d or low.endswith("." + d) for d in get_smartdns_incompatible_domains(path))


def get_smartdns_eligible_domains(path: str | Path | None = None) -> tuple[str, ...]:
    """Return geo_sensitive cluster domains eligible for SmartDNS (excluding smartdns_incompatible)."""
    out: list[str] = []
    seen: set[str] = set()
    for cl in load_service_catalog(path).get("clusters") or ():
        if not cl["geo_sensitive"] or cl.get("smartdns_incompatible"):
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


def get_cluster_domains(cluster_id: str, path: str | Path | None = None) -> tuple[str, ...]:
    """Return primary + companion domains for a named cluster id."""
    cid = str(cluster_id or "").strip().lower()
    for cl in load_service_catalog(path).get("clusters") or ():
        if cl["id"] == cid:
            return tuple(dict.fromkeys([*cl["domains"], *cl["companion_domains"]]))
    return ()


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
