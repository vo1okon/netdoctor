"""Canonical domain, IP, eTLD+1, DPI slot lookup, and layer label utilities."""

from __future__ import annotations

import ipaddress
from typing import Any, Mapping

LAYER_RU_MAP: dict[str, str] = {
    "direct": "Напрямую",
    "dpi": "DPI",
    "dns": "SmartDNS",
    "vpn": "VPN",
    "ai": "VPN",
}

MULTI_LABEL_TLDS: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "com.tr",
        "com.ua",
        "org.ua",
        "net.ua",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.cn",
        "net.cn",
        "org.cn",
        "co.kr",
        "com.mx",
        "com.ar",
        "co.in",
        "com.sg",
        "com.hk",
        "co.nz",
        "co.za",
        "msk.ru",
        "spb.ru",
        "org.ru",
        "net.ru",
        "pp.ru",
    }
)

SKIP_ETLD_SUFFIXES: tuple[str, ...] = (
    ".in-addr.arpa",
    ".ip6.arpa",
    ".local",
    ".localhost",
)


def is_ip_address(value: Any) -> bool:
    """Return True if `value` is a valid IPv4 or IPv6 literal (optionally bracketed)."""
    clean = str(value or "").strip().strip("[]")
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def normalize_host(raw: Any) -> str:
    """Normalize a hostname to lowercase stripped form without leading/trailing dots."""
    return str(raw or "").strip().lower().strip(".")


def extract_etld1(host: str) -> str:
    """Extract eTLD+1 for a hostname, returning IP literals and special local/rDNS tokens unchanged."""
    clean = normalize_host(host)
    if not clean or "." not in clean:
        return clean
    if is_ip_address(clean) or any(clean.endswith(sfx) for sfx in SKIP_ETLD_SUFFIXES):
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in MULTI_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def lookup_domain_suffix_value(
    host: str,
    mapping: Mapping[str, Any] | None,
) -> tuple[str, Any] | None:
    """Match `host` against `mapping` walking exact host -> parent suffixes (mirrors Lua `_lookup_route()`)."""
    if not isinstance(mapping, Mapping) or not mapping:
        return None
    cur = normalize_host(host)
    if not cur:
        return None
    while cur:
        val = mapping.get(cur)
        if val is not None:
            return cur, val
        dot = cur.find(".")
        if dot < 0:
            break
        cur = cur[dot + 1 :]
    return None


def lookup_dpi_slot_match(
    host: str,
    dpi_routes_map: Mapping[str, int] | None,
) -> tuple[str, int] | None:
    """Match `host` against `dpi_routes_map` mirroring Lua `_lookup_route()` 1:1.

    Walks from exact host up through parent suffixes. The moment ANY key exists
    in `dpi_routes_map`, returns `(matched_key, int(slot))` immediately —
    even when `slot == 0` (explicit DIRECT/PASS must NOT fall through to a parent).
    """
    matched = lookup_domain_suffix_value(host, dpi_routes_map)
    if matched is None:
        return None
    key, raw_slot = matched
    try:
        return key, int(raw_slot)
    except (TypeError, ValueError):
        return None


def lookup_dpi_slot(
    host: str,
    dpi_routes_map: Mapping[str, int] | None,
) -> int | None:
    """Return the matched DPI slot integer (including `0` for PASS/DIRECT), or `None`."""
    hit = lookup_dpi_slot_match(host, dpi_routes_map)
    return hit[1] if hit is not None else None
