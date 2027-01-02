"""Universal parser for VPN subscriptions: Happ, V2Ray/Xray/Clash URI & YAML lists (vless, vmess, trojan, ss, hy/hy2, tuic, anytls, shadowtls, naive, wireguard/awg, socks, http, ssh), Sing-box JSON, and Amnezia vpn:// links."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import time
import urllib.parse
import uuid
import zlib
from typing import Any

import httpx
import yaml

from netdoctor.models import VpnNode

ALLOWED_SUBSCRIPTION_OUTBOUND_TYPES: frozenset[str] = frozenset({
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "wireguard",
    "anytls",
    "socks",
    "http",
})
ALLOWED_SUBSCRIPTION_ENDPOINT_TYPES: frozenset[str] = frozenset({"wireguard"})
_FORBIDDEN_OUTBOUND_TYPES: frozenset[str] = frozenset({"ssh", "tailscale", "tor"})
_SYSTEM_DETOUR_TAGS: frozenset[str] = frozenset({
    "direct",
    "block",
    "dns",
    "dns-out",
    "vpn-auto",
    "vpn-select",
    "vpn-probe",
    "vpn-ai",
})
_FORBIDDEN_OUTBOUND_FIELDS: frozenset[str] = frozenset({"torrc", "plugin", "plugin_opts", "plugin-opts"})


def sanitize_outbound_dict(obj: dict[str, Any], *, _root_tag: str | None = None) -> dict[str, Any]:
    """Deep-copy a subscription outbound/endpoint dict, stripping dangerous file/command/detour fields."""
    root_tag = (
        _root_tag
        if _root_tag is not None
        else str(obj.get("tag") or "").strip().lower()
    )

    def _clean(val: Any, *, is_top: bool = False) -> Any:
        if isinstance(val, list):
            return [_clean(item) for item in val]
        if not isinstance(val, dict):
            return val
        out: dict[str, Any] = {}
        for k, v in val.items():
            ks = str(k)
            kl = ks.lower()
            if kl.endswith("_path") or kl.endswith("_directory") or kl in _FORBIDDEN_OUTBOUND_FIELDS:
                continue
            if kl == "detour":
                if not is_top or not isinstance(v, str):
                    continue
                dv = v.strip()
                dl = dv.lower()
                if not dv or dl in _SYSTEM_DETOUR_TAGS or (root_tag and dl == root_tag):
                    continue
                out[ks] = dv
                continue
            out[ks] = _clean(v)
        return out

    return _clean(obj, is_top=True)

_SUBSCRIPTION_USER_AGENTS: tuple[str, ...] = (
    "v2rayN/7.0",
    "Happ/3.0",
    "ClashMeta",
    "HiddifyNext/2.5.7",
    "v2rayNG/1.9.0",
    "sing-box/1.14.4",
)

_HAPP_ENCRYPTED_LINK_ERROR = (
    "Зашифрованные ссылки happ:// расшифровываются только внутри приложения Happ. "
    "Используйте обычную https://-ссылку подписки."
)

_REGION_FLAGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("eu", ("🇩🇪", "🇳🇱", "🇫🇮", "🇫🇷", "🇬🇧", "🇸🇪", "🇵🇱", "🇨🇿", "🇨🇭", "🇦🇹", "🇱🇻", "🇪🇪", "🇪🇺", "🇧🇬")),
    ("us", ("🇺🇸", "🇨🇦")),
    ("ru", ("🇷🇺",)),
    ("asia", ("🇸🇬", "🇯🇵", "🇹🇷", "🇭🇰", "🇰🇷", "🇦🇪")),
)

_AUTO_SELECT_NODE_RE = re.compile(
    r"(?:автовыбор|авто[\s_-]*выбор|автоподбор|auto[\s_-]*select|autoselect|\bauto\b|\bsmart\b|\bfastest\b|\boptimal\b|балансир|load[\s_-]*balance)",
    re.IGNORECASE,
)
_INFO_BANNER_TAG_RE = re.compile(
    r"(?:^|[\s|•·])(?:"
    r"(?:дата|истекает|осталось|трафик|подписк[аиу]?|поддержк[аи]?|канал|обновит[еь]|продлит[еь]|тариф|баланс|лимит|инфо)"
    r"|(?:\bexpire[sd]?\b|\bremaining\b|\btraffic\b|\bsupport\b|\brenew\b|\binfo\b|\bsubscription\b|\bchannel\b|\btelegram\b)"
    r"|\btg\s*:|(?:^|\s)@[a-z0-9_]{3,}|t\.me/"
    r")",
    re.IGNORECASE,
)
_DUMMY_HOSTNAMES: frozenset[str] = frozenset({"example.com", "example.org", "example.net", "none", "null", "fake"})
_PLACEHOLDER_MARKERS: tuple[str, ...] = ("↙", "↘", "⬇", "↓", "⬆", "===", "───", "———")
_PLACEHOLDER_SERVER_SUFFIXES: tuple[str, ...] = (".invalid", ".local", ".localhost", ".internal", ".obed", ".lan", ".home", ".arpa")
_ZERO_UUID = "00000000-0000-0000-0000-000000000000"
_NON_ROUTABLE_IP_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_YOUTUBE_GL_RE = re.compile(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"')


def _extract_clean_egress_reason(health_rec: dict[str, Any]) -> str:
    tcaps = health_rec.get("target_caps") if isinstance(health_rec.get("target_caps"), dict) else {}
    return str(health_rec.get("clean_egress_reason") or tcaps.get("clean_egress_reason") or "").strip()


def parse_cloudflare_trace(text: str) -> dict[str, str]:
    """Parse key=value lines from Cloudflare `/cdn-cgi/trace` response text."""
    out: dict[str, str] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if key:
            out[key] = val
    loc = out.get("loc", "").upper()
    if len(loc) == 2 and loc.isalpha():
        out["loc"] = loc
    else:
        out.pop("loc", None)
    return out


_OBVIOUS_RU_MARKERS: tuple[str, ...] = (
    "россия",
    "russia",
    "белые списки",
    "белый список",
    "white list",
    "whitelist",
    "москва",
    "moscow",
    "мск",
    "спб",
    "питер",
    "🇷🇺",
)
_OBVIOUS_RU_WORD_RE = re.compile(r"(?<![A-Za-z0-9])RU(?:\d+)?(?![A-Za-z0-9])", re.IGNORECASE)


def is_obvious_ru_node(node: VpnNode | dict[str, Any]) -> bool:
    """Return True if a node is explicitly marked as Russian or whitelist/bypass."""
    if isinstance(node, dict):
        region = str(node.get("region") or "").strip().lower()
        display_name = str(node.get("display_name") or "")
        tag = str(node.get("tag") or "")
        server = str(node.get("server") or "")
    else:
        region = str(getattr(node, "region", "") or "").strip().lower()
        display_name = str(getattr(node, "display_name", "") or "")
        tag = str(getattr(node, "tag", "") or "")
        server = str(getattr(node, "server", "") or "")

    if region == "ru":
        return True
    combined = f"{display_name} {tag}".strip()
    if infer_node_region(combined, server) == "ru":
        return True
    low = combined.lower()
    if any(marker in low for marker in _OBVIOUS_RU_MARKERS):
        return True
    if _OBVIOUS_RU_WORD_RE.search(combined):
        return True
    return False


async def probe_https_trace_via_proxy(
    proxy_url: str,
    *,
    timeout: float = 3.5,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Verify real HTTPS connectivity and exit country via Cloudflare `/cdn-cgi/trace` (with 1.1.1.1 fallback)."""
    eff_timeout = min(max(0.5, float(timeout)), 3.5)
    if not proxy_url and client is None:
        return {
            "https_verified": False,
            "verified_country": None,
            "http_ttfb_ms": None,
            "ru_egress": False,
            "error": "no_proxy",
        }
    targets = (
        "https://cloudflare.com/cdn-cgi/trace",
        "https://1.1.1.1/cdn-cgi/trace",
    )
    own_client = client is None
    eff_client = (
        httpx.AsyncClient(
            proxy=proxy_url,
            timeout=eff_timeout,
            follow_redirects=False,
            trust_env=False,
        )
        if own_client
        else client
    )
    last_err = "https_verify_failed"
    try:
        for url in targets:
            t0 = time.perf_counter()
            try:
                resp = await eff_client.get(
                    url,
                    headers={"User-Agent": "netdoctor-probe/1.0"},
                    timeout=eff_timeout,
                    follow_redirects=False,
                )
                ttfb_ms = int(round((time.perf_counter() - t0) * 1000.0))
                if resp.status_code == 200:
                    parsed = parse_cloudflare_trace(resp.text)
                    if parsed.get("loc") or parsed.get("ip") or parsed.get("fl"):
                        loc = parsed.get("loc") or None
                        return {
                            "https_verified": True,
                            "verified_country": loc,
                            "http_ttfb_ms": ttfb_ms,
                            "ru_egress": (loc == "RU"),
                            "error": "",
                        }
                    last_err = "invalid_trace"
                else:
                    last_err = f"http_{resp.status_code}"
            except httpx.TimeoutException:
                last_err = "timeout"
            except Exception as exc:
                last_err = str(exc).strip()[:120] or type(exc).__name__
    finally:
        if own_client:
            await eff_client.aclose()
    return {
        "https_verified": False,
        "verified_country": None,
        "http_ttfb_ms": None,
        "ru_egress": False,
        "error": last_err,
    }


def is_egress_ru_tainted(health_rec: dict[str, Any] | None) -> bool:
    """Return True iff the node's real exit IP is Russian (ignores Google-only GeoIP=RU blocks)."""
    if not isinstance(health_rec, dict):
        return False
    if health_rec.get("ru_egress"):
        return True
    verified_cc = str(health_rec.get("verified_country") or "").strip().upper()
    if verified_cc == "RU":
        return True
    reason = _extract_clean_egress_reason(health_rec)
    if reason == "egress_geo=RU":
        return True
    # Legacy DB rows overwrote egress_country to "RU" when only Gemini vXmutd returned RU.
    if reason.startswith("gemini_google_geo="):
        return False
    eff = str(
        health_rec.get("egress_country")
        or health_rec.get("effective_geo")
        or health_rec.get("country")
        or ""
    ).strip().upper()
    if eff == "RU":
        return True
    if eff:
        return False
    return bool(health_rec.get("geo_ru_tainted"))


def is_ai_ru_tainted(health_rec: dict[str, Any] | None) -> bool:
    """Return True if the node is unsuitable for AI/Gemini (real RU egress or Google GeoIP=RU/blocked)."""
    if not isinstance(health_rec, dict):
        return False
    if is_egress_ru_tainted(health_rec):
        return True
    reason = _extract_clean_egress_reason(health_rec)
    if reason == "gemini_google_geo=RU":
        return True
    tcaps = health_rec.get("target_caps") if isinstance(health_rec.get("target_caps"), dict) else {}
    clean_val = health_rec.get("clean_egress")
    if clean_val is None:
        clean_val = tcaps.get("clean_egress")
    if clean_val is False:
        return True
    return bool(health_rec.get("geo_ru_tainted"))


def is_geo_ru_tainted(health_rec: dict[str, Any] | None) -> bool:
    """Backward-compatible alias checking AI/GeoIP RU taint."""
    return is_ai_ru_tainted(health_rec)


async def probe_e2e_http_via_proxy(
    proxy_url: str,
    *,
    url: str = "https://www.gstatic.com/generate_204",
    fallback_url: str = "https://cp.cloudflare.com/generate_204",
    timeout: float = 3.0,
    client: httpx.AsyncClient | None = None,
) -> tuple[bool, float | None, str]:
    """Measure real end-to-end HTTPS response latency through an active local proxy (Google/Gemini 204 + CF fallback)."""
    if not proxy_url and client is None:
        return False, None, "no_proxy"
    targets = [url]
    if fallback_url and fallback_url != url:
        targets.append(fallback_url)
    last_err = "e2e_failed"
    own_client = client is None
    eff_client = (
        httpx.AsyncClient(
            proxy=proxy_url,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )
        if own_client
        else client
    )
    try:
        for target in targets:
            t0 = time.perf_counter()
            try:
                resp = await eff_client.get(
                    target,
                    headers={"User-Agent": "netdoctor-probe/1.0"},
                    timeout=timeout,
                    follow_redirects=False,
                )
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                if 200 <= resp.status_code < 400:
                    return True, elapsed_ms, "ok"
                last_err = f"http_{resp.status_code}"
            except httpx.TimeoutException:
                last_err = "timeout"
            except Exception as exc:
                last_err = str(exc).strip()[:120] or type(exc).__name__
    finally:
        if own_client:
            await eff_client.aclose()
    return False, None, last_err


async def probe_egress_country_via_proxy(
    proxy_url: str,
    *,
    timeout: float = 3.5,
    client: httpx.AsyncClient | None = None,
) -> str | None:
    """Detect real exit IP country code via Cloudflare trace, falling back to Google GeoIP."""
    if not proxy_url and client is None:
        return None
    own_client = client is None
    eff_client = (
        httpx.AsyncClient(
            proxy=proxy_url,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )
        if own_client
        else client
    )
    try:
        try:
            resp = await eff_client.get(
                "https://www.cloudflare.com/cdn-cgi/trace",
                headers={"User-Agent": "netdoctor-probe/1.0"},
                timeout=timeout,
                follow_redirects=False,
            )
            if 200 <= resp.status_code < 400:
                for line in resp.text.splitlines():
                    if line.startswith("loc="):
                        code = line[4:].strip().upper()
                        if len(code) == 2 and code.isalpha():
                            return code
        except Exception:
            pass
        return await probe_google_geo_via_proxy(proxy_url, timeout=timeout, client=eff_client)
    finally:
        if own_client:
            await eff_client.aclose()


CLEAN_EGRESS_PROBE_VERSION: int = 2
_GEMINI_WIZ_COUNTRY_RE = re.compile(r'"vXmutd"\s*:\s*"%.@\.\\?"([A-Z]{2})\\?"')
_GEMINI_BLOCKED_COUNTRIES: frozenset[str] = frozenset({"RU", "BY", "CN", "IR", "KP", "SY", "CU", "ZZ"})
_GEMINI_BLOCKED_BODY_PHRASES: tuple[str, ...] = (
    "isn't supported in your country",
    "not supported in your country",
    "not available in your country",
    "gemini isn't available",
)


async def probe_clean_egress_detailed_via_proxy(
    proxy_url: str,
    *,
    timeout: float = 4.0,
    client: httpx.AsyncClient | None = None,
) -> tuple[str | None, bool | None, str]:
    """Return `(effective_geo, clean_egress, reason)` checking Cloudflare geo and Gemini Google GeoIP (`vXmutd`) fail-closed."""
    own_client = client is None
    eff_client = (
        httpx.AsyncClient(
            proxy=proxy_url,
            timeout=timeout,
            follow_redirects=True,
            max_redirects=5,
            trust_env=False,
        )
        if own_client
        else client
    )
    try:
        geo = await probe_egress_country_via_proxy(proxy_url, timeout=timeout, client=eff_client)
        if not geo:
            return None, None, "egress_geo_unknown"
        if geo.upper() == "RU":
            return "RU", False, "egress_geo=RU"
        try:
            resp = await eff_client.get(
                "https://gemini.google.com/app",
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                    ),
                    "Accept-Language": "en-US,en;q=0.9",
                },
                timeout=timeout,
                follow_redirects=True,
            )
            urls_to_check: list[str] = [str(getattr(resp, "url", "") or "").lower()]
            for hist in getattr(resp, "history", ()) or ():
                urls_to_check.append(str(getattr(hist, "url", "") or "").lower())
                h_loc = str((getattr(hist, "headers", None) or {}).get("location") or "").lower()
                if h_loc:
                    urls_to_check.append(h_loc)
            loc = str((getattr(resp, "headers", None) or {}).get("location") or "").lower()
            if loc:
                urls_to_check.append(loc)
            if any("/sorry" in u for u in urls_to_check):
                return geo, False, "gemini_sorry_captcha"
            if any("unavailable" in u or "unsupported" in u for u in urls_to_check):
                return geo, False, "gemini_unavailable_redirect"
            if resp.status_code >= 400:
                return geo, False, f"gemini_http_{resp.status_code}"
            body = resp.text or ""
            low_body = body.lower()
            if any(phrase in low_body for phrase in _GEMINI_BLOCKED_BODY_PHRASES):
                return geo, False, "gemini_region_blocked"
            m_cc = _GEMINI_WIZ_COUNTRY_RE.search(body)
            if m_cc:
                cc = m_cc.group(1).upper()
                if cc in _GEMINI_BLOCKED_COUNTRIES:
                    return geo, False, f"gemini_google_geo={cc}"
                return geo, True, f"gemini_ok({cc})"
            return geo, None, "gemini_unverified"
        except Exception as exc:  # noqa: BLE001
            return geo, None, f"gemini_err:{type(exc).__name__}"
    finally:
        if own_client:
            await eff_client.aclose()


async def probe_clean_egress_via_proxy(
    proxy_url: str,
    *,
    timeout: float = 3.5,
    client: httpx.AsyncClient | None = None,
) -> tuple[str | None, bool | None]:
    """Return `(effective_geo, clean_egress)` where `clean_egress` checks a strict geo-sensitive target."""
    geo, clean, _reason = await probe_clean_egress_detailed_via_proxy(proxy_url, timeout=timeout, client=client)
    return geo, clean


async def probe_google_geo_via_proxy(
    proxy_url: str,
    timeout: float = 4.0,
    *,
    client: httpx.AsyncClient | None = None,
) -> str | None:
    """Empirically detect Google's country assignment (INNERTUBE_CONTEXT_GL) through `proxy_url`."""
    if not proxy_url and client is None:
        return None
    own_client = client is None
    eff_client = (
        httpx.AsyncClient(
            proxy=proxy_url,
            timeout=timeout,
            follow_redirects=True,
            trust_env=False,
        )
        if own_client
        else client
    )
    try:
        try:
            async with eff_client.stream(
                "GET",
                "https://www.youtube.com/?hl=en",
                headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US,en;q=0.9"},
                timeout=timeout,
                follow_redirects=True,
            ) as resp:
                if resp.status_code >= 400:
                    return None
                buf = ""
                async for chunk in resp.aiter_text():
                    buf += chunk
                    m = _YOUTUBE_GL_RE.search(buf)
                    if m:
                        return m.group(1).upper()
                    if len(buf) >= 262144:
                        break
                    if len(buf) > 128:
                        buf = buf[-128:]
        except Exception:
            return None
        return None
    finally:
        if own_client:
            await eff_client.aclose()


def is_auto_select_node(node_or_tag: VpnNode | dict[str, Any] | str) -> bool:
    """Return True if a node tag/display_name indicates a provider built-in auto-select entry."""
    if isinstance(node_or_tag, str):
        text = node_or_tag
    elif isinstance(node_or_tag, VpnNode):
        text = f"{node_or_tag.tag or ''} {node_or_tag.display_name or ''}"
    elif isinstance(node_or_tag, dict):
        text = f"{node_or_tag.get('tag') or ''} {node_or_tag.get('display_name') or ''}"
    else:
        text = ""
    return bool(text.strip() and _AUTO_SELECT_NODE_RE.search(text))


def is_placeholder_node(node: VpnNode | dict[str, Any]) -> bool:
    """Return True for non-routable subscription banners/dividers/Happ dummy placeholders."""
    if isinstance(node, VpnNode):
        protocol = str(node.protocol or "").strip().lower()
        server = str(node.server or "").strip()
        raw_port = node.server_port
        tag = str(node.tag or "").strip()
        display_name = str(node.display_name or "").strip()
        raw_outbound = node.raw_outbound if isinstance(node.raw_outbound, dict) else {}
    elif isinstance(node, dict):
        protocol = str(node.get("protocol") or "").strip().lower()
        raw_outbound = node.get("raw_outbound") if isinstance(node.get("raw_outbound"), dict) else {}
        server = str(node.get("server") or raw_outbound.get("server") or "").strip()
        raw_port = node.get("server_port") if node.get("server_port") is not None else raw_outbound.get("server_port")
        tag = str(node.get("tag") or "").strip()
        display_name = str(node.get("display_name") or "").strip()
    else:
        return True

    if protocol in _FORBIDDEN_OUTBOUND_TYPES:
        return True

    node_uuid = str(raw_outbound.get("uuid") or raw_outbound.get("id") or "").strip().lower()
    if node_uuid == _ZERO_UUID:
        return True

    if raw_port is not None:
        try:
            port_val = int(raw_port)
        except (TypeError, ValueError):
            return True
        if port_val <= 0 or port_val > 65535:
            return True

    if not server:
        return True

    low_srv = server.lower().strip("[]").rstrip(".")
    if low_srv in _DUMMY_HOSTNAMES or low_srv.endswith(_PLACEHOLDER_SERVER_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(low_srv)
        if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast or any(addr in net for net in _NON_ROUTABLE_IP_NETS):
            return True
    except ValueError:
        if "." not in low_srv or low_srv.isdigit():
            return True
        labels = low_srv.split(".")
        if (
            len(labels) < 2
            or any(not _HOST_LABEL_RE.fullmatch(lbl) for lbl in labels)
            or labels[-1].isdigit()
            or len(labels[-1]) < 2
        ):
            return True

    label = f"{tag} {display_name}".strip()
    if any(marker in label for marker in _PLACEHOLDER_MARKERS):
        return True
    if label and _INFO_BANNER_TAG_RE.search(label):
        return True
    return False


def _extract_placeholder_message(placeholder_nodes: Sequence[VpnNode]) -> str:
    for node in placeholder_nodes:
        raw_label = str(node.display_name or node.tag or "").strip()
        if not raw_label:
            continue
        decoded = urllib.parse.unquote(raw_label).strip()
        if decoded:
            return decoded
    return ""


def _filter_placeholder_nodes(nodes: Sequence[VpnNode]) -> list[VpnNode]:
    valid: list[VpnNode] = []
    placeholders: list[VpnNode] = []
    for node in nodes:
        if is_placeholder_node(node):
            placeholders.append(node)
        else:
            valid.append(node)
    if valid:
        return valid
    if placeholders:
        msg = _extract_placeholder_message(placeholders)
        if msg:
            raise ValueError(f"Панель вернула сообщение: {msg}")
        raise ValueError("Панель вернула заглушку 0.0.0.0 (возможно, лимит устройств HWID или истекла подписка)")
    return []


def has_usable_vpn_nodes(nodes: Sequence[VpnNode | dict[str, Any]]) -> bool:
    """Return True if at least one enabled, non-placeholder, non-demo VPN node is configured."""
    for node in nodes:
        if isinstance(node, VpnNode):
            enabled = bool(getattr(node, "enabled", True))
            server = str(node.server or "").strip().lower()
        elif isinstance(node, dict):
            raw_enabled = node.get("enabled")
            enabled = True if raw_enabled is None else bool(raw_enabled)
            raw_ob = node.get("raw_outbound") if isinstance(node.get("raw_outbound"), dict) else {}
            server = str(node.get("server") or raw_ob.get("server") or "").strip().lower()
        else:
            continue
        if not enabled or not server or server.endswith(".example.com") or is_placeholder_node(node):
            continue
        return True
    return False

_REGION_WORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "eu",
        (
            "germany",
            "netherlands",
            "finland",
            "europe",
            "france",
            "united kingdom",
            "sweden",
            "poland",
            "czech",
            "switzerland",
            "austria",
            "latvia",
            "estonia",
            "frankfurt",
            "amsterdam",
            "helsinki",
            "london",
        ),
    ),
    ("us", ("new york", "new-york", "new_york", "dallas", "los angeles", "united states")),
    ("ru", ("russia", "moscow", "saint petersburg", "россия", "москва", "санкт-петербург", "екатеринбург", "новосибирск", "спб", "мск")),
    ("asia", ("asia", "singapore", "japan", "tokyo", "hong kong", "hong-kong", "korea", "seoul", "turkey", "istanbul", "dubai")),
)

_REGION_CODE_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "eu",
        re.compile(r"(?<![A-Za-z])(?:DE|NL|FI|FR|UK|GB|SE|PL|CZ|CH|AT|LV|EE|EU)(?:\d+)?(?![A-Za-z])", re.IGNORECASE),
    ),
    (
        "us",
        re.compile(r"(?<![A-Za-z])(?:USA|US|LA|CA)(?:\d+)?(?![A-Za-z])", re.IGNORECASE),
    ),
    (
        "ru",
        re.compile(r"(?<![A-Za-z])(?:RU|MSK|SPB)(?:\d+)?(?![A-Za-z])", re.IGNORECASE),
    ),
    (
        "asia",
        re.compile(r"(?<![A-Za-z])(?:SG|JP|HK|KR|TR|AE)(?:\d+)?(?![A-Za-z])", re.IGNORECASE),
    ),
)


def _match_region_text(text: str) -> str | None:
    if not text:
        return None
    for region, flags in _REGION_FLAGS:
        if any(flag in text for flag in flags):
            return region
    low = text.lower()
    for region, words in _REGION_WORDS:
        if any(word in low for word in words):
            return region
    for region, pattern in _REGION_CODE_REGEXES:
        if pattern.search(text):
            return region
    return None


def infer_node_region(tag: str, server: str = "") -> str:
    """Infer region bucket ('eu', 'us', 'ru', 'asia', 'other') from node tag and server."""
    region = _match_region_text(tag)
    if region is not None:
        return region
    region = _match_region_text(server)
    return region if region is not None else "other"


def infer_node_transport(raw_outbound: dict[str, Any], protocol: str) -> str:
    """Infer node transport classification ('reality', 'ws', 'grpc', 'httpupgrade', 'quic', 'awg', 'wg', 'tls', 'tcp')."""
    tls = raw_outbound.get("tls")
    if isinstance(tls, dict):
        reality = tls.get("reality")
        if isinstance(reality, dict) and reality.get("enabled"):
            return "reality"

    transport = raw_outbound.get("transport")
    if isinstance(transport, dict) and transport.get("type"):
        return str(transport["type"]).lower()

    proto = (protocol or str(raw_outbound.get("type") or "")).strip().lower()
    if proto in ("hysteria", "hysteria2", "tuic"):
        return "quic"
    if proto == "amneziawg":
        return "awg"
    if proto == "wireguard":
        return "wg"
    if proto in ("anytls", "shadowtls", "naive"):
        return "tls"
    if isinstance(tls, dict) and tls.get("enabled"):
        return "tls"
    return "tcp"


def _make_vpn_node(
    *,
    tag: str,
    protocol: str,
    server: str,
    server_port: int,
    raw_outbound: dict[str, Any],
    subscription_id: str = "default",
    display_name: str = "",
) -> VpnNode:
    """Construct VpnNode cleanly whether or not extended fields exist in VpnNode yet."""
    clean_tag = (tag or "").strip() or "vpn-node"
    shown_name = (display_name or clean_tag).strip() or clean_tag
    ob = dict(raw_outbound)
    if "tag" in ob:
        ob["tag"] = clean_tag
    kwargs: dict[str, Any] = {
        "tag": clean_tag,
        "protocol": protocol,
        "server": server,
        "server_port": server_port,
        "raw_outbound": ob,
        "subscription_id": subscription_id,
        "display_name": shown_name,
        "transport": infer_node_transport(ob, protocol),
        "region": infer_node_region(shown_name, server),
    }
    model_fields = getattr(VpnNode, "model_fields", None)
    if isinstance(model_fields, dict):
        kwargs = {k: v for k, v in kwargs.items() if k in model_fields}
    return VpnNode(**kwargs)


def _pad_b64(data: str) -> str:
    data = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/").rstrip("=")
    missing = len(data) % 4
    if missing:
        data += "=" * (4 - missing)
    return data


def _dedup_tag(tag: str, seen_tags: set[str], suffix_hint: int | str) -> str:
    """Return a guaranteed-unique tag and record it in seen_tags."""
    if tag not in seen_tags:
        seen_tags.add(tag)
        return tag
    candidate = f"{tag}-{suffix_hint}"
    counter = 2
    while candidate in seen_tags:
        candidate = f"{tag}-{suffix_hint}-{counter}"
        counter += 1
    seen_tags.add(candidate)
    return candidate


def _parse_alpn(raw_alpn: Any) -> list[str]:
    if isinstance(raw_alpn, list):
        return [str(x).strip() for x in raw_alpn if str(x).strip()]
    if isinstance(raw_alpn, str):
        return [x.strip() for x in raw_alpn.split(",") if x.strip()]
    return []


def _is_truthy_flag(val: Any) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes")


_ALLOW_INSECURE_KEYS_LOW: frozenset[str] = frozenset({
    "allowinsecure",
    "allow_insecure",
    "insecure",
    "skip-cert-verify",
    "skip_cert_verify",
})


def _extract_allow_insecure(mapping: dict[str, Any] | None) -> bool | None:
    """Extract allowInsecure/insecure/allow_insecure/skip-cert-verify tri-state (True, False, or None if absent)."""
    if not isinstance(mapping, dict):
        return None
    found_false = False
    for raw_k, raw_v in mapping.items():
        if str(raw_k).strip().lower() not in _ALLOW_INSECURE_KEYS_LOW:
            continue
        val = raw_v[0] if isinstance(raw_v, list) and raw_v else raw_v
        if val is True or _is_truthy_flag(val):
            return True
        if val is False or (val is not None and str(val).strip().lower() in ("0", "false", "no")):
            found_false = True
    return False if found_false else None


_XRAY_PCS_KEYS_LOW: frozenset[str] = frozenset({
    "pcs",
    "pinnedpeercertsha256",
    "pinsha256",
    "pinned_peer_cert_sha256",
    "pin_sha256",
})
_XRAY_VCN_KEYS_LOW: frozenset[str] = frozenset({
    "vcn",
    "verifypeercertbyname",
    "verifypeercertinnames",
    "verify_peer_cert_by_name",
    "verify_peer_cert_in_names",
})
_XRAY_TLS_VERIFY_KEYS_LOW: frozenset[str] = _XRAY_PCS_KEYS_LOW | _XRAY_VCN_KEYS_LOW


def _stringify_xray_tls_val(raw_v: Any) -> str:
    if isinstance(raw_v, (list, tuple)):
        return ",".join(str(x).strip() for x in raw_v if str(x or "").strip())
    if raw_v is None or isinstance(raw_v, bool):
        return ""
    return str(raw_v).strip()


def _extract_xray_tls_verify(mapping: dict[str, Any] | None) -> tuple[str, str]:
    """Extract Xray 26.x pinnedPeerCertSha256 (pcs) and verifyPeerCertByName (vcn)."""
    if not isinstance(mapping, dict):
        return "", ""
    pcs = ""
    vcn = ""
    for raw_k, raw_v in mapping.items():
        kl = str(raw_k).strip().lower()
        if not pcs and kl in _XRAY_PCS_KEYS_LOW:
            pcs = _stringify_xray_tls_val(raw_v)
        elif not vcn and kl in _XRAY_VCN_KEYS_LOW:
            vcn = _stringify_xray_tls_val(raw_v)
    return pcs, vcn


def _normalize_outbound_tls_insecure(ob: dict[str, Any]) -> None:
    """Normalize allowInsecure aliases to tls.insecure and canonicalize Xray pcs/vcn fields on tls."""
    tls = ob.get("tls")
    if not isinstance(tls, dict):
        return
    flag = _extract_allow_insecure(tls)
    if flag is None:
        flag = _extract_allow_insecure(ob)
    pcs, vcn = _extract_xray_tls_verify(tls)
    if not pcs or not vcn:
        ob_pcs, ob_vcn = _extract_xray_tls_verify(ob)
        pcs = pcs or ob_pcs
        vcn = vcn or ob_vcn
    strip_keys = {"allowinsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify"} | _XRAY_TLS_VERIFY_KEYS_LOW
    for k in list(tls.keys()):
        if str(k).strip().lower() in strip_keys:
            tls.pop(k, None)
    for k in list(ob.keys()):
        if str(k).strip().lower() in strip_keys:
            ob.pop(k, None)
    if flag is True:
        tls["insecure"] = True
    elif flag is False:
        tls["insecure"] = False
    if pcs:
        tls["pinnedPeerCertSha256"] = pcs
    if vcn:
        tls["verifyPeerCertByName"] = vcn


def _apply_v2ray_transport(
    outbound: dict[str, Any],
    net_type: str,
    host: str,
    path: str,
    service_name: str,
    *,
    mode: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    net = (net_type or "tcp").strip().lower()
    if net == "ws":
        clean_path = path or "/"
        max_early_data: int | None = None
        if "?" in clean_path:
            base_p, query_p = clean_path.split("?", 1)
            q_params = urllib.parse.parse_qs(query_p, keep_blank_values=True)
            if "ed" in q_params:
                try:
                    max_early_data = int(q_params.pop("ed")[0])
                except (ValueError, TypeError):
                    pass
                new_q = urllib.parse.urlencode(q_params, doseq=True)
                clean_path = f"{base_p}?{new_q}" if new_q else (base_p or "/")
        ws_obj: dict[str, Any] = {
            "type": "ws",
            "path": clean_path or "/",
            "headers": {"Host": host},
        }
        if max_early_data is not None and max_early_data > 0:
            ws_obj["max_early_data"] = max_early_data
            ws_obj["early_data_header_name"] = "Sec-WebSocket-Protocol"
        outbound["transport"] = ws_obj
    elif net == "grpc":
        outbound["transport"] = {
            "type": "grpc",
            "service_name": service_name or "",
        }
    elif net in ("http", "h2"):
        http_obj: dict[str, Any] = {
            "type": "http",
            "path": path or "/",
        }
        if host:
            http_obj["host"] = [h.strip() for h in host.split(",") if h.strip()]
        outbound["transport"] = http_obj
    elif net in ("xhttp", "splithttp"):
        xhttp_obj: dict[str, Any] = {"type": net}
        if path:
            xhttp_obj["path"] = path
        if host:
            xhttp_obj["host"] = host
        if mode:
            xhttp_obj["mode"] = mode
        if isinstance(extra, dict) and extra:
            xhttp_obj["extra"] = extra
        outbound["transport"] = xhttp_obj
    elif net == "httpupgrade":
        outbound["transport"] = {
            "type": net,
            "host": host,
            "path": path or "/",
        }


def _extract_xray_last_config_outbounds(
    last_config_raw: Any,
    base_tag: str,
    default_server: str,
    *,
    first_only: bool = False,
    prefer_base_tag: bool = False,
    fallback_tag: str = "xray",
) -> list[VpnNode]:
    """Extract valid proxy outbounds from Amnezia's `xray.last_config` or Xray JSON."""
    if not last_config_raw:
        return []
    last_cfg: Any = last_config_raw
    if isinstance(last_config_raw, str):
        try:
            last_cfg = json.loads(last_config_raw)
        except Exception:
            return []
    if not isinstance(last_cfg, dict):
        return []

    outbounds = last_cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return []

    nodes: list[VpnNode] = []
    for idx, ob in enumerate(outbounds):
        if not isinstance(ob, dict):
            continue

        # Support sing-box format inside last_config
        sb_type = str(ob.get("type") or "").strip().lower()
        if sb_type in _FORBIDDEN_OUTBOUND_TYPES:
            continue
        if sb_type in ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"):
            server = str(ob.get("server") or default_server).strip()
            if not server:
                continue
            try:
                port = int(ob.get("server_port") or 443)
            except (TypeError, ValueError):
                port = 443
            ob_tag_raw = str(ob.get("tag") or "").strip()
            if prefer_base_tag:
                node_tag = base_tag or ob_tag_raw or fallback_tag
            elif ob_tag_raw and ob_tag_raw not in ("proxy", "direct", "block", "dns"):
                node_tag = ob_tag_raw
            else:
                tag_seed = base_tag or fallback_tag
                node_tag = tag_seed if not nodes else f"{tag_seed}-{idx}"
            ob_copy = sanitize_outbound_dict(ob, _root_tag=node_tag.lower())
            _normalize_outbound_tls_insecure(ob_copy)
            ob_copy["tag"] = node_tag
            ob_copy["server"] = server
            ob_copy["server_port"] = port
            nodes.append(
                _make_vpn_node(
                    tag=node_tag,
                    protocol=sb_type,
                    server=server,
                    server_port=port,
                    raw_outbound=ob_copy,
                )
            )
            if first_only:
                break
            continue

        # Support Xray-core format inside last_config
        proto = str(ob.get("protocol") or "").strip().lower()
        if proto not in ("vless", "vmess", "trojan", "shadowsocks", "wireguard", "hysteria", "hysteria2"):
            continue

        settings = ob.get("settings")
        if not isinstance(settings, dict):
            continue
        stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}

        server = ""
        port = 443
        outbound: dict[str, Any] = {}
        out_proto = "hysteria2" if proto in ("hysteria", "hysteria2") else proto

        if proto in ("vless", "vmess"):
            vnext = settings.get("vnext")
            if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
                continue
            ep = vnext[0]
            server = str(ep.get("address") or default_server).strip()
            try:
                port = int(ep.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            users = ep.get("users")
            user = users[0] if isinstance(users, list) and users and isinstance(users[0], dict) else {}
            uuid = str(user.get("id") or "").strip()
            if not server or not uuid:
                continue
            outbound = {
                "type": proto,
                "server": server,
                "server_port": port,
                "uuid": uuid,
            }
            if proto == "vless":
                flow = str(user.get("flow") or "").strip()
                if flow:
                    outbound["flow"] = flow
                enc = str(user.get("encryption") or "").strip()
                if enc and enc.lower() != "none":
                    outbound["encryption"] = enc
            else:
                outbound["security"] = str(user.get("security") or user.get("encryption") or "auto")
                try:
                    outbound["alter_id"] = int(user.get("alterId") or 0)
                except (TypeError, ValueError):
                    outbound["alter_id"] = 0
        elif proto == "wireguard":
            priv_key = str(settings.get("secretKey") or settings.get("privateKey") or "").strip()
            peers = settings.get("peers")
            first_peer = peers[0] if isinstance(peers, list) and peers and isinstance(peers[0], dict) else {}
            raw_ep = str(first_peer.get("endpoint") or "").strip()
            ep_host, ep_port = _parse_host_port(raw_ep, 51820) if raw_ep else ("", 51820)
            server = str(ep_host or default_server).strip()
            port = ep_port or 51820
            if not server or not priv_key:
                continue
            raw_addrs = settings.get("address") or ["10.0.0.2/32"]
            if isinstance(raw_addrs, list):
                local_addrs = [str(a).strip() for a in raw_addrs if str(a).strip()]
            else:
                local_addrs = [a.strip() for a in str(raw_addrs).split(",") if a.strip()]
            outbound = {
                "type": "wireguard",
                "server": server,
                "server_port": port,
                "local_address": local_addrs or ["10.0.0.2/32"],
                "private_key": priv_key,
                "peer_public_key": str(first_peer.get("publicKey") or ""),
            }
            mtu = _parse_int_opt(settings.get("mtu"))
            if mtu:
                outbound["mtu"] = mtu
            psk = str(first_peer.get("preSharedKey") or "").strip()
            if psk:
                outbound["pre_shared_key"] = psk
            reserved = settings.get("reserved")
            if isinstance(reserved, list) and reserved:
                outbound["reserved"] = reserved
        elif proto in ("hysteria", "hysteria2"):
            hs = stream.get("hysteriaSettings") if isinstance(stream.get("hysteriaSettings"), dict) else {}
            ts = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
            server = str(settings.get("address") or default_server).strip()
            try:
                port = int(settings.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            password = str(
                hs.get("auth") or hs.get("password") or settings.get("auth") or settings.get("password") or ""
            )
            if not server:
                continue
            # sing-box rejects `utls` on hysteria2, so emit only SNI / ALPN / insecure
            tls_obj_hy2: dict[str, Any] = {
                "enabled": True,
                "server_name": str(ts.get("serverName") or server),
            }
            alpn_hy2 = _parse_alpn(ts.get("alpn"))
            if alpn_hy2:
                tls_obj_hy2["alpn"] = alpn_hy2
            ins_hy2 = _extract_allow_insecure(ts)
            if ins_hy2 is not None:
                tls_obj_hy2["insecure"] = ins_hy2
            outbound = {
                "type": "hysteria2",
                "server": server,
                "server_port": port,
                "password": password,
                "tls": tls_obj_hy2,
            }
        else:
            servers = settings.get("servers")
            if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
                continue
            srv = servers[0]
            server = str(srv.get("address") or default_server).strip()
            try:
                port = int(srv.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            password = str(srv.get("password") or "")
            if not server or not password:
                continue
            outbound = {
                "type": proto,
                "server": server,
                "server_port": port,
                "password": password,
            }
            if proto == "shadowsocks":
                outbound["method"] = str(srv.get("method") or "chacha20-ietf-poly1305")

        ob_tag_raw = str(ob.get("tag") or "").strip()
        if prefer_base_tag:
            node_tag = base_tag or ob_tag_raw or fallback_tag
        elif base_tag:
            if ob_tag_raw and ob_tag_raw not in ("proxy", "direct", "block", "dns"):
                node_tag = f"{base_tag}-{ob_tag_raw}"
            else:
                node_tag = base_tag if not nodes else f"{base_tag}-{idx}"
        else:
            if ob_tag_raw and ob_tag_raw not in ("direct", "block", "dns"):
                node_tag = ob_tag_raw
            else:
                node_tag = fallback_tag if not nodes else f"{fallback_tag}-{idx}"
        outbound["tag"] = node_tag

        if out_proto not in ("hysteria2", "wireguard"):
            # Convert Xray streamSettings -> sing-box tls + transport
            security = str(stream.get("security") or "").strip().lower()
            if security == "reality":
                rs = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
                server_names = rs.get("serverNames") if isinstance(rs.get("serverNames"), list) else []
                sni = str(rs.get("serverName") or (server_names[0] if server_names else "") or server)
                tls_obj: dict[str, Any] = {
                    "enabled": True,
                    "server_name": sni,
                    "reality": {
                        "enabled": True,
                        "public_key": str(rs.get("publicKey") or ""),
                        "short_id": str(rs.get("shortId") or ""),
                    },
                }
                fp = str(rs.get("fingerprint") or "").strip()
                if fp:
                    tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
                outbound["tls"] = tls_obj
            elif security == "tls":
                ts = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
                sni = str(ts.get("serverName") or server)
                tls_obj = {"enabled": True, "server_name": sni}
                fp = str(ts.get("fingerprint") or "").strip()
                if fp:
                    tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
                alpn = _parse_alpn(ts.get("alpn"))
                if alpn:
                    tls_obj["alpn"] = alpn
                ins_tls = _extract_allow_insecure(ts)
                if ins_tls is not None:
                    tls_obj["insecure"] = ins_tls
                pcs_tls, vcn_tls = _extract_xray_tls_verify(ts)
                if pcs_tls:
                    tls_obj["pinnedPeerCertSha256"] = pcs_tls
                if vcn_tls:
                    tls_obj["verifyPeerCertByName"] = vcn_tls
                outbound["tls"] = tls_obj

            net = str(stream.get("network") or "tcp").strip().lower()
            if net == "ws":
                ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
                headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
                ws_host = str(ws.get("host") or headers.get("Host") or headers.get("host") or server)
                _apply_v2ray_transport(outbound, "ws", ws_host, str(ws.get("path") or "/"), "")
            elif net == "grpc":
                gs = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
                _apply_v2ray_transport(outbound, "grpc", server, "/", str(gs.get("serviceName") or ""))
            elif net in ("httpupgrade", "xhttp", "splithttp"):
                hu = (
                    stream.get("httpupgradeSettings")
                    or stream.get("xhttpSettings")
                    or stream.get("splithttpSettings")
                    or {}
                )
                if not isinstance(hu, dict):
                    hu = {}
                if net in ("xhttp", "splithttp"):
                    raw_hu_host = str(hu.get("host") or "").strip()
                    raw_hu_path = str(hu.get("path") or "").strip()
                    raw_hu_mode = str(hu.get("mode") or "").strip()
                    raw_hu_extra = hu.get("extra") if isinstance(hu.get("extra"), dict) else None
                    _apply_v2ray_transport(
                        outbound,
                        net,
                        raw_hu_host,
                        raw_hu_path,
                        "",
                        mode=raw_hu_mode,
                        extra=raw_hu_extra,
                    )
                else:
                    hu_host = str(hu.get("host") or server)
                    _apply_v2ray_transport(outbound, net, hu_host, str(hu.get("path") or "/"), "")

        nodes.append(
            _make_vpn_node(
                tag=node_tag,
                protocol=out_proto,
                server=server,
                server_port=port,
                raw_outbound=outbound,
            )
        )
        if first_only:
            break

    return nodes


_MAX_AMNEZIA_UNCOMPRESSED_BYTES = 5 * 1024 * 1024
_MAX_SUBSCRIPTION_RESPONSE_BYTES = 10 * 1024 * 1024


def decode_amnezia_vpn_uri(uri: str) -> list[VpnNode]:
    """Decode an Amnezia `vpn://...` URI (Qt qCompress / zlib-compressed JSON) into sing-box VpnNodes."""
    raw_b64 = uri[len("vpn://") :].strip()
    raw_bytes = base64.b64decode(_pad_b64(raw_b64))
    # Qt qCompress prepends a 4-byte big-endian uncompressed size header before zlib stream
    json_bytes: bytes | None = None
    for offset in (4, 0):
        try:
            decomp = zlib.decompressobj()
            chunk = decomp.decompress(raw_bytes[offset:], _MAX_AMNEZIA_UNCOMPRESSED_BYTES)
            if decomp.unconsumed_tail:
                raise ValueError("Amnezia VPN payload exceeds 5 MiB limit")
            json_bytes = chunk + decomp.flush()
            if len(json_bytes) > _MAX_AMNEZIA_UNCOMPRESSED_BYTES:
                raise ValueError("Amnezia VPN payload exceeds 5 MiB limit")
            break
        except zlib.error:
            continue
    if json_bytes is None:
        # Maybe plain base64 JSON without zlib
        if len(raw_bytes) > _MAX_AMNEZIA_UNCOMPRESSED_BYTES:
            raise ValueError("Amnezia VPN payload exceeds 5 MiB limit")
        json_bytes = raw_bytes

    cfg = json.loads(json_bytes.decode("utf-8", errors="replace"))
    nodes: list[VpnNode] = []
    containers = cfg.get("containers") or []
    host_name = cfg.get("hostName") or "amnezia-host"
    description = cfg.get("description") or "amnezia"

    for idx, container in enumerate(containers):
        if not isinstance(container, dict):
            continue
        cname = str(container.get("container") or "")
        tag = f"amnezia-{description}-{idx}"
        if "awg" in cname or "wireguard" in cname:
            awg_cfg = container.get("awg") or container.get("wireguard") or {}
            if isinstance(awg_cfg, dict) and isinstance(awg_cfg.get("last_config"), str):
                try:
                    parsed_awg_last = json.loads(awg_cfg["last_config"])
                    if isinstance(parsed_awg_last, dict):
                        merged = dict(parsed_awg_last)
                        merged.update({k: v for k, v in awg_cfg.items() if k != "last_config"})
                        awg_cfg = merged
                except Exception:
                    pass
            if not isinstance(awg_cfg, dict):
                awg_cfg = {}
            port = _parse_int_opt(awg_cfg.get("port")) or 51820
            raw_client_ips = awg_cfg.get("client_ip") or awg_cfg.get("client_address") or "10.8.1.2/32"
            if isinstance(raw_client_ips, list):
                ip_parts = [str(x).strip() for x in raw_client_ips if str(x).strip()]
            else:
                ip_parts = [x.strip() for x in str(raw_client_ips).split(",") if x.strip()]
            local_addrs = [
                (ip if "/" in ip else (f"{ip}/128" if ":" in ip else f"{ip}/32"))
                for ip in ip_parts
            ] or ["10.8.1.2/32"]
            # Extract AmneziaWG obfuscation parameters (Jc, Jmin, Jmax, S1, S2, H1-H4)
            outbound: dict[str, Any] = {
                "type": "wireguard",
                "tag": tag,
                "server": host_name,
                "server_port": port,
                "local_address": local_addrs,
                "private_key": awg_cfg.get("client_priv_key", ""),
                "peer_public_key": awg_cfg.get("server_pub_key", ""),
                "mtu": _parse_int_opt(awg_cfg.get("mtu")) or 1280,
            }
            psk = str(awg_cfg.get("psk_key") or awg_cfg.get("pre_shared_key") or "").strip()
            if psk:
                outbound["pre_shared_key"] = psk
            for param in ("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"):
                raw_val = awg_cfg.get(param) if param in awg_cfg else awg_cfg.get(param.lower())
                iv = _parse_int_opt(raw_val)
                if iv is not None:
                    outbound[param.lower()] = iv
            nodes.append(
                _make_vpn_node(
                    tag=tag,
                    protocol="amneziawg" if "awg" in cname else "wireguard",
                    server=host_name,
                    server_port=port,
                    raw_outbound=outbound,
                )
            )
        elif "xray" in cname:
            xray_cfg = container.get("xray") or {}
            if not isinstance(xray_cfg, dict):
                xray_cfg = {}
            last_config_raw = xray_cfg.get("last_config") or container.get("last_config")
            extracted = _extract_xray_last_config_outbounds(
                last_config_raw,
                base_tag=tag,
                default_server=host_name,
            )
            if extracted:
                nodes.extend(extracted)
            else:
                port = _parse_int_opt(xray_cfg.get("port")) or 443
                outbound = {
                    "type": "vless",
                    "tag": tag,
                    "server": host_name,
                    "server_port": port,
                    "uuid": xray_cfg.get("client_id", ""),
                    "flow": "xtls-rprx-vision",
                }
                nodes.append(
                    _make_vpn_node(
                        tag=tag,
                        protocol="vless",
                        server=host_name,
                        server_port=port,
                        raw_outbound=outbound,
                    )
                )

    if not nodes and host_name:
        # Generic fallback if container structure is minimal
        port = _parse_int_opt(cfg.get("port")) or 51820
        tag = f"amnezia-{description}"
        nodes.append(
            _make_vpn_node(
                tag=tag,
                protocol="amneziawg",
                server=host_name,
                server_port=port,
                raw_outbound={
                    "type": "wireguard",
                    "tag": tag,
                    "server": host_name,
                    "server_port": port,
                },
            )
        )
    return nodes


def _build_tls_obj(
    server: str,
    sni: str = "",
    fp: str = "",
    alpn: list[str] | None = None,
    allow_insecure: bool | None = None,
    pbk: str = "",
    sid: str = "",
    pcs: str = "",
    vcn: str = "",
) -> dict[str, Any]:
    tls_obj: dict[str, Any] = {
        "enabled": True,
        "server_name": sni or server,
    }
    if fp:
        tls_obj["utls"] = {"enabled": True, "fingerprint": fp}
    if alpn:
        tls_obj["alpn"] = alpn
    if allow_insecure is True:
        tls_obj["insecure"] = True
    elif allow_insecure is False:
        tls_obj["insecure"] = False
    if pcs and pcs.strip():
        tls_obj["pinnedPeerCertSha256"] = pcs.strip()
    if vcn and vcn.strip():
        tls_obj["verifyPeerCertByName"] = vcn.strip()
    if pbk:
        tls_obj["reality"] = {
            "enabled": True,
            "public_key": pbk,
            "short_id": sid,
        }
    return tls_obj


def _parse_int_opt(val: Any) -> int | None:
    if val is None or str(val).strip() == "":
        return None
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def _parse_host_port(raw_ep: str, default_port: int = 51820) -> tuple[str, int]:
    ep = raw_ep.strip()
    if ep.startswith("["):
        end_br = ep.find("]")
        if end_br != -1:
            host = ep[1:end_br]
            rest = ep[end_br + 1 :].lstrip(":")
            port = _parse_int_opt(rest) or default_port
            return host, port
    if ":" in ep and ep.count(":") == 1:
        host, port_str = ep.rsplit(":", 1)
        return host.strip(), _parse_int_opt(port_str) or default_port
    return ep, default_port


def _parse_wireguard_conf(text: str, subscription_id: str = "default") -> list[VpnNode]:
    """Parse raw WireGuard / AmneziaWG INI configuration (`[Interface]` + `[Peer]`)."""
    section = ""
    iface: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    cur_peer: dict[str, str] | None = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        low = line.lower()
        if low == "[interface]":
            section = "interface"
            continue
        if low == "[peer]":
            section = "peer"
            cur_peer = {}
            peers.append(cur_peer)
            continue
        if "=" not in line:
            continue
        key, val = [p.strip() for p in line.split("=", 1)]
        lkey = key.lower()
        if section == "interface":
            iface[lkey] = val
        elif section == "peer" and cur_peer is not None:
            cur_peer[lkey] = val

    priv_key = iface.get("privatekey", "")
    if not priv_key or not peers:
        return []

    first_peer = peers[0]
    server, port = _parse_host_port(first_peer.get("endpoint", ""), 51820)
    if not server:
        return []

    addrs = [a.strip() for a in iface.get("address", "10.0.0.2/32").split(",") if a.strip()]
    is_awg = any(k in iface for k in ("jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"))
    proto = "amneziawg" if is_awg else "wireguard"
    tag = f"{proto}-{server}"

    outbound: dict[str, Any] = {
        "type": "wireguard",
        "tag": tag,
        "server": server,
        "server_port": port,
        "local_address": addrs or ["10.0.0.2/32"],
        "private_key": priv_key,
        "peer_public_key": first_peer.get("publickey", ""),
    }
    mtu = _parse_int_opt(iface.get("mtu"))
    if mtu:
        outbound["mtu"] = mtu
    if first_peer.get("presharedkey"):
        outbound["pre_shared_key"] = first_peer["presharedkey"]
    if first_peer.get("allowedips"):
        outbound["allowed_ips"] = [x.strip() for x in first_peer["allowedips"].split(",") if x.strip()]
    for awg_k in ("jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"):
        iv = _parse_int_opt(iface.get(awg_k))
        if iv is not None:
            outbound[awg_k] = iv

    return [
        _make_vpn_node(
            tag=tag,
            protocol=proto,
            server=server,
            server_port=port,
            raw_outbound=outbound,
            subscription_id=subscription_id,
        )
    ]


def _parse_clash_yaml_proxies(data: dict[str, Any], subscription_id: str = "default") -> list[VpnNode]:
    """Parse Clash / Mihomo YAML `proxies:` entries into sing-box outbounds."""
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        return []

    nodes: list[VpnNode] = []
    seen_tags: set[str] = set()
    for idx, p in enumerate(proxies):
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("type") or "").strip().lower()
        if ptype in _FORBIDDEN_OUTBOUND_TYPES:
            continue
        server = str(p.get("server") or "").strip()
        port = _parse_int_opt(p.get("port")) or 443
        tag = str(p.get("name") or f"{ptype}-{idx}").strip()
        if not server or not ptype:
            continue

        pcs_c, vcn_c = _extract_xray_tls_verify(p)
        if (not pcs_c or not vcn_c) and isinstance(p.get("tls-opts"), dict):
            opt_pcs, opt_vcn = _extract_xray_tls_verify(p["tls-opts"])
            pcs_c = pcs_c or opt_pcs
            vcn_c = vcn_c or opt_vcn
        outbound: dict[str, Any] | None = None
        out_proto = ptype

        if ptype == "vless":
            uuid = str(p.get("uuid") or "").strip()
            if not uuid:
                continue
            outbound = {"type": "vless", "tag": tag, "server": server, "server_port": port, "uuid": uuid}
            if p.get("flow"):
                outbound["flow"] = str(p["flow"])
            if p.get("packet-encoding"):
                outbound["packet_encoding"] = str(p["packet-encoding"])
            ropts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
            if p.get("tls") or ropts:
                outbound["tls"] = _build_tls_obj(
                    server,
                    sni=str(p.get("servername") or p.get("sni") or server),
                    fp=str(p.get("client-fingerprint") or ("chrome" if ropts else "")),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                    pbk=str(ropts.get("public-key") or ""),
                    sid=str(ropts.get("short-id") or ""),
                    pcs=pcs_c,
                    vcn=vcn_c,
                )
            net = str(p.get("network") or "tcp").lower()
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
            ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            _apply_v2ray_transport(
                outbound,
                net_type=net,
                host=str(ws_headers.get("Host") or ws_headers.get("host") or server),
                path=str(ws_opts.get("path") or "/"),
                service_name=str(grpc_opts.get("grpc-service-name") or ""),
            )
        elif ptype == "vmess":
            uuid = str(p.get("uuid") or "").strip()
            if not uuid:
                continue
            outbound = {
                "type": "vmess",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "security": str(p.get("cipher") or "auto"),
                "alter_id": _parse_int_opt(p.get("alterId")) or 0,
            }
            if p.get("tls"):
                outbound["tls"] = _build_tls_obj(
                    server,
                    sni=str(p.get("servername") or p.get("sni") or server),
                    fp=str(p.get("client-fingerprint") or ""),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                    pcs=pcs_c,
                    vcn=vcn_c,
                )
            net = str(p.get("network") or "tcp").lower()
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
            ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            _apply_v2ray_transport(
                outbound,
                net_type=net,
                host=str(ws_headers.get("Host") or ws_headers.get("host") or server),
                path=str(ws_opts.get("path") or "/"),
                service_name=str(grpc_opts.get("grpc-service-name") or ""),
            )
        elif ptype == "trojan":
            ropts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
            outbound = {
                "type": "trojan",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": str(p.get("password") or ""),
                "tls": _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    fp=str(p.get("client-fingerprint") or ""),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                    pbk=str(ropts.get("public-key") or ""),
                    sid=str(ropts.get("short-id") or ""),
                    pcs=pcs_c,
                    vcn=vcn_c,
                ),
            }
            net = str(p.get("network") or "tcp").lower()
            ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
            grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
            ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            _apply_v2ray_transport(
                outbound,
                net_type=net,
                host=str(ws_headers.get("Host") or ws_headers.get("host") or server),
                path=str(ws_opts.get("path") or "/"),
                service_name=str(grpc_opts.get("grpc-service-name") or ""),
            )
        elif ptype == "ss":
            out_proto = "shadowsocks"
            outbound = {
                "type": "shadowsocks",
                "tag": tag,
                "server": server,
                "server_port": port,
                "method": str(p.get("cipher") or "chacha20-ietf-poly1305"),
                "password": str(p.get("password") or ""),
            }
        elif ptype == "hysteria2":
            outbound = {
                "type": "hysteria2",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": str(p.get("password") or ""),
                "tls": _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                ),
            }
            if p.get("ports"):
                raw_ports = [x.strip().replace("-", ":") for x in str(p["ports"]).split(",") if x.strip()]
                if raw_ports:
                    outbound.pop("server_port", None)
                    outbound["server_ports"] = raw_ports
            if p.get("obfs"):
                outbound["obfs"] = {
                    "type": str(p["obfs"]),
                    "password": str(p.get("obfs-password") or ""),
                }
        elif ptype == "hysteria":
            outbound = {
                "type": "hysteria",
                "tag": tag,
                "server": server,
                "server_port": port,
                "auth_str": str(p.get("auth-str") or p.get("auth_str") or ""),
                "up_mbps": _parse_int_opt(p.get("up")) or 50,
                "down_mbps": _parse_int_opt(p.get("down")) or 100,
                "tls": _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                ),
            }
        elif ptype == "tuic":
            outbound = {
                "type": "tuic",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": str(p.get("uuid") or ""),
                "password": str(p.get("password") or ""),
                "congestion_control": str(p.get("congestion-controller") or "bbr"),
                "tls": _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                ),
            }
        elif ptype == "anytls":
            outbound = {
                "type": "anytls",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": str(p.get("password") or ""),
                "tls": _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    fp=str(p.get("client-fingerprint") or ""),
                    alpn=_parse_alpn(p.get("alpn")),
                    allow_insecure=_extract_allow_insecure(p),
                ),
            }
        elif ptype == "wireguard":
            awg_opts = p.get("amnezia-wg-option") if isinstance(p.get("amnezia-wg-option"), dict) else {}
            is_awg = bool(awg_opts)
            out_proto = "amneziawg" if is_awg else "wireguard"
            ip_v4 = str(p.get("ip") or "10.0.0.2").strip()
            if "/" not in ip_v4:
                ip_v4 += "/32"
            outbound = {
                "type": "wireguard",
                "tag": tag,
                "server": server,
                "server_port": port,
                "local_address": [ip_v4],
                "private_key": str(p.get("private-key") or ""),
                "peer_public_key": str(p.get("public-key") or ""),
            }
            mtu_val = _parse_int_opt(p.get("mtu"))
            if mtu_val is not None:
                outbound["mtu"] = mtu_val
            if p.get("reserved"):
                outbound["reserved"] = p["reserved"]
            for ak, av in awg_opts.items():
                iv = _parse_int_opt(av)
                if iv is not None:
                    outbound[str(ak).lower()] = iv
        elif ptype in ("socks5", "socks"):
            out_proto = "socks"
            outbound = {"type": "socks", "tag": tag, "server": server, "server_port": port, "version": "5"}
            if p.get("username"):
                outbound["username"] = str(p["username"])
            if p.get("password"):
                outbound["password"] = str(p["password"])
        elif ptype == "http":
            outbound = {"type": "http", "tag": tag, "server": server, "server_port": port}
            if p.get("username"):
                outbound["username"] = str(p["username"])
            if p.get("password"):
                outbound["password"] = str(p["password"])
            if p.get("tls"):
                outbound["tls"] = _build_tls_obj(
                    server,
                    sni=str(p.get("sni") or server),
                    allow_insecure=_extract_allow_insecure(p),
                )

        if outbound is None:
            continue
        tag = _dedup_tag(tag, seen_tags, idx)
        outbound["tag"] = tag
        nodes.append(
            _make_vpn_node(
                tag=tag,
                protocol=out_proto,
                server=server,
                server_port=port,
                raw_outbound=outbound,
                subscription_id=subscription_id,
            )
        )
    return nodes


def parse_single_uri(uri: str, index: int = 0) -> VpnNode | None:
    """Parse a single vless://, vmess://, trojan://, ss://, hy://, hy2://, tuic://, anytls://, shadowtls://, naive+https://, wireguard://, awg://, socks5://, http://, ssh://, or vpn:// link."""
    uri = uri.strip()
    if not uri or uri.startswith("#"):
        return None

    if uri.startswith("vpn://"):
        amnezia_nodes = decode_amnezia_vpn_uri(uri)
        return amnezia_nodes[0] if amnezia_nodes else None

    if uri.startswith("vmess://"):
        body = uri[len("vmess://") :]
        frag = ""
        if "#" in body:
            body, raw_frag = body.split("#", 1)
            frag = urllib.parse.unquote(raw_frag).strip()
        if "?" in body:
            body = body.split("?", 1)[0]
        raw = base64.b64decode(_pad_b64(body)).decode("utf-8", errors="replace")
        data = json.loads(raw)
        server = str(data.get("add") or "").strip()
        if not server:
            return None
        port = _parse_int_opt(data.get("port")) or 443
        tag = str(data.get("ps") or "").strip() or frag or f"vmess-{index}"
        outbound: dict[str, Any] = {
            "type": "vmess",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": str(data.get("id") or ""),
            "security": str(data.get("scy") or "auto"),
            "alter_id": _parse_int_opt(data.get("aid")) or 0,
        }
        tls_flag = str(data.get("tls") or "").strip().lower()
        if tls_flag in ("tls", "1", "true"):
            pcs_vm, vcn_vm = _extract_xray_tls_verify(data)
            outbound["tls"] = _build_tls_obj(
                server,
                sni=str(data.get("sni") or data.get("host") or server),
                fp=str(data.get("fp") or "").strip(),
                alpn=_parse_alpn(data.get("alpn")),
                allow_insecure=_extract_allow_insecure(data),
                pcs=pcs_vm,
                vcn=vcn_vm,
            )
        _apply_v2ray_transport(
            outbound,
            net_type=str(data.get("net") or "tcp"),
            host=str(data.get("host") or data.get("sni") or server),
            path=str(data.get("path") or "/"),
            service_name=str(data.get("serviceName") or data.get("path") or ""),
        )
        return _make_vpn_node(tag=tag, protocol="vmess", server=server, server_port=port, raw_outbound=outbound)

    parsed = urllib.parse.urlsplit(uri)
    scheme = parsed.scheme.lower()
    supported_schemes = (
        "vless",
        "trojan",
        "ss",
        "hy",
        "hysteria",
        "hy2",
        "hysteria2",
        "tuic",
        "anytls",
        "shadowtls",
        "naive+https",
        "naive+quic",
        "wireguard",
        "wg",
        "awg",
        "socks",
        "socks5",
        "socks4",
        "socks4a",
        "http",
        "https",
    )
    if scheme not in supported_schemes:
        return None

    qs = urllib.parse.parse_qs(parsed.query)
    raw_frag = urllib.parse.unquote(parsed.fragment).strip() if parsed.fragment else ""
    tag = raw_frag or f"{scheme}-{index}"
    server = parsed.hostname or ""
    raw_port: int | None = None
    authority_port_spec = ""
    try:
        raw_port = parsed.port
    except ValueError:
        # Handle authority port ranges like hy2://pass@host:20000-30000 without crashing urlsplit.port
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        if hostport.startswith("["):
            end_br = hostport.find("]")
            if end_br != -1:
                authority_port_spec = hostport[end_br + 1 :].lstrip(":").strip()
        elif ":" in hostport:
            authority_port_spec = hostport.rsplit(":", 1)[1].strip()
    port = raw_port or 443
    user = urllib.parse.unquote(parsed.username or "")
    password_part = urllib.parse.unquote(parsed.password or "")
    full_secret = f"{user}:{password_part}" if password_part else user
    allow_insecure = _extract_allow_insecure(qs)
    pcs_qs, vcn_qs = _extract_xray_tls_verify(qs)
    alpn_list = _parse_alpn(qs.get("alpn", [""])[0])

    if scheme == "vless":
        if not server:
            return None
        outbound = {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": user,
        }
        flow = qs.get("flow", [""])[0]
        if flow:
            outbound["flow"] = flow
        encryption = (qs.get("encryption", [""])[0] or "").strip()
        if encryption and encryption.lower() != "none":
            outbound["encryption"] = encryption
        pkt_enc = qs.get("packetEncoding", qs.get("packet_encoding", [""]))[0]
        if pkt_enc:
            outbound["packet_encoding"] = pkt_enc
        security = qs.get("security", [""])[0].lower()
        if security in ("tls", "reality"):
            outbound["tls"] = _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                fp=qs.get("fp", [""])[0] or ("chrome" if security == "reality" else ""),
                alpn=alpn_list,
                allow_insecure=allow_insecure,
                pbk=qs.get("pbk", [""])[0] if security == "reality" else "",
                sid=qs.get("sid", [""])[0] if security == "reality" else "",
                pcs=pcs_qs,
                vcn=vcn_qs,
            )
        net_type = qs.get("type", ["tcp"])[0]
        net_low = net_type.strip().lower()
        raw_host = (qs.get("host", [""])[0] or "").strip()
        raw_path = (qs.get("path", [""])[0] or "").strip()
        if net_low in ("xhttp", "splithttp"):
            xhttp_mode = (qs.get("mode", [""])[0] or "").strip()
            xhttp_extra: dict[str, Any] | None = None
            extra_raw = (qs.get("extra", [""])[0] or "").strip()
            if extra_raw:
                try:
                    parsed_extra = json.loads(extra_raw)
                    if isinstance(parsed_extra, dict):
                        xhttp_extra = parsed_extra
                except (ValueError, TypeError):
                    xhttp_extra = None
            _apply_v2ray_transport(
                outbound,
                net_type=net_type,
                host=raw_host,
                path=raw_path,
                service_name=qs.get("serviceName", [""])[0],
                mode=xhttp_mode,
                extra=xhttp_extra,
            )
        else:
            _apply_v2ray_transport(
                outbound,
                net_type=net_type,
                host=raw_host or server,
                path=raw_path or "/",
                service_name=qs.get("serviceName", [""])[0],
            )
        return _make_vpn_node(tag=tag, protocol="vless", server=server, server_port=port, raw_outbound=outbound)

    if scheme == "trojan":
        if not server:
            return None
        security = qs.get("security", ["tls"])[0].lower()
        pbk = qs.get("pbk", [""])[0] if security == "reality" else ""
        sid = qs.get("sid", [""])[0] if security == "reality" else ""
        fp = qs.get("fp", [""])[0] or ("chrome" if security == "reality" else "")
        outbound = {
            "type": "trojan",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": full_secret,
            "tls": _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                fp=fp,
                alpn=alpn_list,
                allow_insecure=allow_insecure,
                pbk=pbk,
                sid=sid,
                pcs=pcs_qs,
                vcn=vcn_qs,
            ),
        }
        _apply_v2ray_transport(
            outbound,
            net_type=qs.get("type", ["tcp"])[0],
            host=qs.get("host", [server])[0] or server,
            path=qs.get("path", ["/"])[0] or "/",
            service_name=qs.get("serviceName", [""])[0],
        )
        return _make_vpn_node(tag=tag, protocol="trojan", server=server, server_port=port, raw_outbound=outbound)

    if scheme in ("hy2", "hysteria2"):
        if not server:
            return None
        tls_obj: dict[str, Any] = {
            "enabled": True,
            "server_name": qs.get("sni", [server])[0] or server,
        }
        if allow_insecure is not None:
            tls_obj["insecure"] = allow_insecure
        if alpn_list:
            tls_obj["alpn"] = alpn_list
        outbound = {
            "type": "hysteria2",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": full_secret,
            "tls": tls_obj,
        }
        mport = qs.get("mport", [""])[0].strip() or authority_port_spec
        if mport:
            ports_list: list[str] = []
            for p_item in mport.split(","):
                p_clean = p_item.strip()
                if not p_clean:
                    continue
                if "-" in p_clean:
                    ports_list.append(p_clean.replace("-", ":", 1))
                elif ":" in p_clean:
                    ports_list.append(p_clean)
                elif p_clean.isdigit():
                    ports_list.append(f"{p_clean}:{p_clean}")
            if ports_list:
                outbound.pop("server_port", None)
                outbound["server_ports"] = ports_list
                if raw_port is None:
                    first_p = _parse_int_opt(ports_list[0].split(":", 1)[0])
                    if first_p:
                        port = first_p
        hop_interval = qs.get("hop_interval", qs.get("hopInterval", [""]))[0].strip()
        if hop_interval:
            outbound["hop_interval"] = hop_interval
        up_mbps = _parse_int_opt(qs.get("upmbps", qs.get("up_mbps", [""]))[0])
        down_mbps = _parse_int_opt(qs.get("downmbps", qs.get("down_mbps", [""]))[0])
        if up_mbps:
            outbound["up_mbps"] = up_mbps
        if down_mbps:
            outbound["down_mbps"] = down_mbps
        obfs_type = qs.get("obfs", [""])[0].strip()
        obfs_pwd = qs.get("obfs-password", qs.get("obfs_password", [""]))[0].strip()
        if obfs_type and obfs_type != "none":
            outbound["obfs"] = {"type": obfs_type, "password": obfs_pwd}
        return _make_vpn_node(tag=tag, protocol="hysteria2", server=server, server_port=port, raw_outbound=outbound)

    if scheme in ("hy", "hysteria"):
        if not server:
            return None
        up_mbps = _parse_int_opt(qs.get("upmbps", [""])[0]) or 50
        down_mbps = _parse_int_opt(qs.get("downmbps", [""])[0]) or 100
        auth_str = qs.get("auth", [full_secret])[0]
        sni = qs.get("peer", qs.get("sni", [server]))[0] or server
        outbound = {
            "type": "hysteria",
            "tag": tag,
            "server": server,
            "server_port": port,
            "auth_str": auth_str,
            "up_mbps": up_mbps,
            "down_mbps": down_mbps,
            "tls": _build_tls_obj(server, sni=sni, alpn=alpn_list, allow_insecure=allow_insecure),
        }
        obfs_val = qs.get("obfsParam", qs.get("obfs", [""]))[0]
        if obfs_val and obfs_val != "xplus":
            outbound["obfs"] = obfs_val
        return _make_vpn_node(tag=tag, protocol="hysteria", server=server, server_port=port, raw_outbound=outbound)

    if scheme == "ss":
        method = "chacha20-ietf-poly1305"
        password = user
        if not user and not password_part and "@" not in parsed.netloc and parsed.netloc:
            try:
                decoded_netloc = base64.b64decode(_pad_b64(parsed.netloc)).decode("utf-8")
                if "@" in decoded_netloc:
                    userinfo, hostport = decoded_netloc.rsplit("@", 1)
                    if ":" in userinfo:
                        method, password = userinfo.split(":", 1)
                    server, port = _parse_host_port(hostport, 443)
                else:
                    server = ""
            except Exception:
                server = ""
        elif password_part:
            method = user
            password = password_part
        elif ":" not in user and user:
            try:
                decoded_user = base64.b64decode(_pad_b64(user)).decode("utf-8")
                if ":" in decoded_user:
                    method, password = decoded_user.split(":", 1)
            except Exception:
                pass
        elif ":" in user:
            method, password = user.split(":", 1)
        if not server:
            return None
        outbound = {
            "type": "shadowsocks",
            "tag": tag,
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }
        return _make_vpn_node(tag=tag, protocol="shadowsocks", server=server, server_port=port, raw_outbound=outbound)

    if scheme == "tuic":
        if not server:
            return None
        outbound = {
            "type": "tuic",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": user,
            "password": password_part,
            "congestion_control": qs.get("congestion_control", ["bbr"])[0],
            "tls": _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                alpn=alpn_list,
                allow_insecure=allow_insecure,
            ),
        }
        udp_relay = qs.get("udp_relay_mode", qs.get("udp-relay-mode", [""]))[0].strip()
        if udp_relay:
            outbound["udp_relay_mode"] = udp_relay
        if _is_truthy_flag(qs.get("zero_rtt_handshake", qs.get("reduce_rtt", ["0"]))[0]):
            outbound["zero_rtt_handshake"] = True
        heartbeat = qs.get("heartbeat", [""])[0].strip()
        if heartbeat:
            outbound["heartbeat"] = heartbeat
        return _make_vpn_node(tag=tag, protocol="tuic", server=server, server_port=port, raw_outbound=outbound)

    if scheme == "anytls":
        if not server:
            return None
        outbound = {
            "type": "anytls",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": full_secret,
            "tls": _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                fp=qs.get("fp", [""])[0],
                alpn=alpn_list,
                allow_insecure=allow_insecure,
            ),
        }
        for key in ("idle_session_check_interval", "idle_session_timeout"):
            val = qs.get(key, [""])[0].strip()
            if val:
                outbound[key] = val
        min_idle = _parse_int_opt(qs.get("min_idle_session", [""])[0])
        if min_idle is not None:
            outbound["min_idle_session"] = min_idle
        return _make_vpn_node(tag=tag, protocol="anytls", server=server, server_port=port, raw_outbound=outbound)

    if scheme == "shadowtls":
        password = full_secret
        version = _parse_int_opt(qs.get("version", qs.get("v", ["3"]))[0]) or 3
        sni = qs.get("sni", qs.get("host", [server]))[0] or server
        if not user and not password_part and "@" not in parsed.netloc and parsed.netloc:
            try:
                decoded_b64 = base64.b64decode(_pad_b64(parsed.netloc.split("?", 1)[0])).decode("utf-8")
                st_data = json.loads(decoded_b64)
                if isinstance(st_data, dict):
                    server = str(st_data.get("server") or st_data.get("host") or "").strip()
                    port = _parse_int_opt(st_data.get("port")) or 443
                    password = str(st_data.get("password") or password)
                    version = _parse_int_opt(st_data.get("version")) or version
                    sni = str(st_data.get("sni") or server)
            except Exception:
                pass
        if not server:
            return None
        outbound = {
            "type": "shadowtls",
            "tag": tag,
            "server": server,
            "server_port": port,
            "version": version,
            "password": password,
            "tls": _build_tls_obj(
                server,
                sni=sni,
                fp=qs.get("fp", [""])[0],
                alpn=alpn_list,
                allow_insecure=allow_insecure,
            ),
        }
        return _make_vpn_node(tag=tag, protocol="shadowtls", server=server, server_port=port, raw_outbound=outbound)

    if scheme in ("naive+https", "naive+quic"):
        if not server:
            return None
        outbound = {
            "type": "naive",
            "tag": tag,
            "server": server,
            "server_port": port,
            "username": user,
            "password": password_part,
            "tls": _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                allow_insecure=allow_insecure,
            ),
        }
        if scheme == "naive+quic":
            outbound["quic"] = True
        return _make_vpn_node(tag=tag, protocol="naive", server=server, server_port=port, raw_outbound=outbound)

    if scheme in ("wireguard", "wg", "awg"):
        if not server:
            return None
        wg_port = raw_port or 51820
        priv_key = user
        raw_addrs = [a.strip() for a in qs.get("address", ["10.0.0.2/32"])[0].split(",") if a.strip()]
        addrs = [
            (a if "/" in a else (f"{a}/128" if ":" in a else f"{a}/32"))
            for a in raw_addrs
        ]
        pub_key = qs.get("publickey", qs.get("public_key", [""]))[0].strip()
        awg_params: dict[str, int] = {}
        for ak in ("jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"):
            iv = _parse_int_opt(qs.get(ak, qs.get(ak.capitalize(), [""]))[0])
            if iv is not None:
                awg_params[ak] = iv
        proto = "amneziawg" if (scheme == "awg" or awg_params) else "wireguard"
        outbound = {
            "type": "wireguard",
            "tag": tag,
            "server": server,
            "server_port": wg_port,
            "local_address": addrs or ["10.0.0.2/32"],
            "private_key": priv_key,
            "peer_public_key": pub_key,
        }
        mtu = _parse_int_opt(qs.get("mtu", [""])[0])
        if mtu:
            outbound["mtu"] = mtu
        psk = qs.get("presharedkey", qs.get("pre_shared_key", [""]))[0].strip()
        if psk:
            outbound["pre_shared_key"] = psk
        reserved = qs.get("reserved", [""])[0].strip()
        if reserved:
            if "," in reserved:
                outbound["reserved"] = [int(x.strip()) for x in reserved.split(",") if x.strip().isdigit()]
            else:
                outbound["reserved"] = reserved
        outbound.update(awg_params)
        return _make_vpn_node(tag=tag, protocol=proto, server=server, server_port=wg_port, raw_outbound=outbound)

    if scheme in ("socks", "socks5", "socks4", "socks4a"):
        socks_port = raw_port or 1080
        socks_user = user
        socks_pass = password_part
        if not user and not password_part and "@" not in parsed.netloc and parsed.netloc:
            try:
                dec = base64.b64decode(_pad_b64(parsed.netloc)).decode("utf-8")
                if "@" in dec:
                    up, hp = dec.rsplit("@", 1)
                    if ":" in up:
                        socks_user, socks_pass = up.split(":", 1)
                    server, socks_port = _parse_host_port(hp, 1080)
            except Exception:
                pass
        elif socks_user and not socks_pass and ":" not in socks_user:
            try:
                dec = base64.b64decode(_pad_b64(socks_user)).decode("utf-8")
                if ":" in dec:
                    socks_user, socks_pass = dec.split(":", 1)
            except Exception:
                pass
        if not server:
            return None
        ver = "4a" if scheme == "socks4a" else ("4" if scheme == "socks4" else "5")
        outbound = {
            "type": "socks",
            "tag": tag,
            "server": server,
            "server_port": socks_port,
            "version": ver,
        }
        if socks_user:
            outbound["username"] = socks_user
        if socks_pass:
            outbound["password"] = socks_pass
        return _make_vpn_node(tag=tag, protocol="socks", server=server, server_port=socks_port, raw_outbound=outbound)

    if scheme in ("http", "https"):
        if not server:
            return None
        http_port = raw_port or (443 if scheme == "https" else 8080)
        outbound = {
            "type": "http",
            "tag": tag,
            "server": server,
            "server_port": http_port,
        }
        if user:
            outbound["username"] = user
        if password_part:
            outbound["password"] = password_part
        if scheme == "https":
            outbound["tls"] = _build_tls_obj(
                server,
                sni=qs.get("sni", [server])[0] or server,
                allow_insecure=allow_insecure,
            )
        return _make_vpn_node(tag=tag, protocol="http", server=server, server_port=http_port, raw_outbound=outbound)

    return None


def _append_deduped_xray_nodes(
    extracted: list[VpnNode],
    nodes: list[VpnNode],
    seen_tags: set[str],
    subscription_id: str,
    suffix_hint: int | str,
) -> None:
    """Assign subscription_id and deduplicate tags when appending Xray-extracted nodes."""
    for n in extracted:
        n.subscription_id = subscription_id
        tag = _dedup_tag(n.tag, seen_tags, suffix_hint)
        n.tag = tag
        n.raw_outbound["tag"] = tag
        nodes.append(n)


def _strip_leading_comment_lines(text: str) -> str:
    """Drop leading empty lines and `#`-prefixed metadata lines (e.g. `#profile-title:`)."""
    lines = text.lstrip("\ufeff").splitlines()
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        break
    return "\n".join(lines[idx:]).strip()


def _parse_json_subscription(text: str, subscription_id: str) -> list[VpnNode] | None:
    """Parse Sing-box JSON or Xray/Happ JSON array/object; return None if not valid JSON."""
    if not text.startswith(("{", "[")):
        return None
    try:
        data = json.loads(text)
    except Exception:
        return None

    nodes: list[VpnNode] = []
    seen_json_tags: set[str] = set()
    if isinstance(data, list):
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            # Support native sing-box outbound objects directly inside a JSON array (strict allowlist).
            ob_type = str(item.get("type") or "").strip().lower()
            if ob_type in ALLOWED_SUBSCRIPTION_OUTBOUND_TYPES and ob_type not in _FORBIDDEN_OUTBOUND_TYPES and item.get("server"):
                server = str(item.get("server") or "").strip()
                port = _parse_int_opt(item.get("server_port")) or 443
                raw_tag = str(item.get("tag") or item.get("remarks") or f"{ob_type}-{idx}").strip()
                tag = _dedup_tag(raw_tag, seen_json_tags, idx)
                ob_copy = sanitize_outbound_dict(item, _root_tag=tag.lower())
                _normalize_outbound_tls_insecure(ob_copy)
                ob_copy["type"] = ob_type
                ob_copy["tag"] = tag
                nodes.append(
                    _make_vpn_node(
                        tag=tag,
                        protocol=ob_type,
                        server=server,
                        server_port=port,
                        raw_outbound=ob_copy,
                        subscription_id=subscription_id,
                    )
                )
                continue
            remarks = str(item.get("remarks") or "").strip()
            extracted = _extract_xray_last_config_outbounds(
                item,
                base_tag=remarks,
                default_server="",
                first_only=True,
                prefer_base_tag=True,
                fallback_tag=f"xray-{idx}",
            )
            _append_deduped_xray_nodes(extracted, nodes, seen_json_tags, subscription_id, idx)
        return _filter_placeholder_nodes(nodes)

    if isinstance(data, dict):
        outbounds = data.get("outbounds") or []
        endpoints = data.get("endpoints") or []
        for idx, ob in enumerate(outbounds):
            if not isinstance(ob, dict):
                continue
            ob_type = str(ob.get("type") or "").strip().lower()
            if ob_type not in ALLOWED_SUBSCRIPTION_OUTBOUND_TYPES or ob_type in _FORBIDDEN_OUTBOUND_TYPES:
                continue
            server = str(ob.get("server") or "")
            port = _parse_int_opt(ob.get("server_port")) or 443
            tag = _dedup_tag(str(ob.get("tag") or f"{ob_type}-{idx}"), seen_json_tags, idx)
            ob_copy = sanitize_outbound_dict(ob, _root_tag=tag.lower())
            _normalize_outbound_tls_insecure(ob_copy)
            ob_copy["type"] = ob_type
            ob_copy["tag"] = tag
            nodes.append(
                _make_vpn_node(
                    tag=tag,
                    protocol=ob_type,
                    server=server,
                    server_port=port,
                    raw_outbound=ob_copy,
                    subscription_id=subscription_id,
                )
            )
        for idx, ep in enumerate(endpoints):
            if not isinstance(ep, dict):
                continue
            ep_type = str(ep.get("type") or "").strip().lower()
            if ep_type not in ALLOWED_SUBSCRIPTION_ENDPOINT_TYPES or ep_type in _FORBIDDEN_OUTBOUND_TYPES:
                continue
            peers = ep.get("peers") or []
            first_peer = peers[0] if isinstance(peers, list) and peers and isinstance(peers[0], dict) else {}
            server = str(first_peer.get("address") or ep.get("server") or "")
            port = _parse_int_opt(first_peer.get("port") or ep.get("server_port")) or 51820
            tag = _dedup_tag(str(ep.get("tag") or f"wireguard-ep-{idx}"), seen_json_tags, idx)
            ep_copy = sanitize_outbound_dict(ep, _root_tag=tag.lower())
            ep_copy["type"] = ep_type
            ep_copy["tag"] = tag
            nodes.append(
                _make_vpn_node(
                    tag=tag,
                    protocol="wireguard",
                    server=server,
                    server_port=port,
                    raw_outbound=ep_copy,
                    subscription_id=subscription_id,
                )
            )
        if not nodes and isinstance(data.get("outbounds"), list):
            remarks = str(data.get("remarks") or "").strip()
            extracted = _extract_xray_last_config_outbounds(
                data,
                base_tag=remarks,
                default_server="",
                first_only=False,
                prefer_base_tag=False,
                fallback_tag="xray",
            )
            _append_deduped_xray_nodes(extracted, nodes, seen_json_tags, subscription_id, 0)
        return _filter_placeholder_nodes(nodes)

    return None


def parse_subscription_payload(payload: str, subscription_id: str = "default") -> list[VpnNode]:
    """Parse subscription text (raw URI lines, base64 URI list, WireGuard/AWG .conf, Clash YAML, Amnezia vpn://, Sing-box JSON, or Xray JSON)."""
    raw_text = payload.lstrip("\ufeff").strip()
    if not raw_text:
        return []
    if "\n" not in raw_text and "\r" not in raw_text:
        low_raw = raw_text.lower()
        if low_raw.startswith(_DEEPLINK_PREFIXES):
            raw_text = _unwrap_subscription_deeplink(raw_text)
            low_raw = raw_text.lower()
        if low_raw.startswith("happ://") and not low_raw.startswith("happ://add/"):
            raise ValueError(_HAPP_ENCRYPTED_LINK_ERROR)

    text = _strip_leading_comment_lines(raw_text)
    if not text:
        return []

    # 1. Check if it's Sing-box JSON config or Xray/Happ JSON array/object
    json_nodes = _parse_json_subscription(text, subscription_id)
    if json_nodes is not None:
        return json_nodes

    # 1b. Raw WireGuard / AmneziaWG INI configuration
    low_text = text.lower()
    if "[interface]" in low_text and "[peer]" in low_text:
        wg_nodes = _parse_wireguard_conf(text, subscription_id=subscription_id)
        if wg_nodes:
            return _filter_placeholder_nodes(wg_nodes)

    # 1c. Clash / Mihomo YAML subscription
    if "proxies:" in low_text:
        yaml_nodes: list[VpnNode] = []
        try:
            yaml_data = yaml.safe_load(text)
            if isinstance(yaml_data, dict) and isinstance(yaml_data.get("proxies"), list):
                yaml_nodes = _parse_clash_yaml_proxies(yaml_data, subscription_id=subscription_id)
        except Exception:
            yaml_nodes = []
        if yaml_nodes:
            return _filter_placeholder_nodes(yaml_nodes)

    # 2. If not starting with a known scheme, try base64 decoding (Happ / V2Ray subscription format)
    known_prefixes = (
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hy://",
        "hysteria://",
        "hy2://",
        "hysteria2://",
        "tuic://",
        "anytls://",
        "shadowtls://",
        "naive+https://",
        "naive+quic://",
        "wireguard://",
        "wg://",
        "awg://",
        "socks://",
        "socks5://",
        "socks4://",
        "socks4a://",
        "vpn://",
    )
    if not any(text.lower().startswith(p) for p in known_prefixes):
        try:
            decoded = base64.b64decode(_pad_b64(text)).decode("utf-8", errors="replace").lstrip("\ufeff")
            decoded_body = _strip_leading_comment_lines(decoded)
            decoded_low = decoded_body.lower()
            if "\n" not in decoded_body and "\r" not in decoded_body and decoded_low.startswith("happ://") and not decoded_low.startswith("happ://add/"):
                raise ValueError(_HAPP_ENCRYPTED_LINK_ERROR)
            decoded_json_nodes = _parse_json_subscription(decoded_body, subscription_id)
            if decoded_json_nodes is not None:
                return decoded_json_nodes
            if "[interface]" in decoded_low and "[peer]" in decoded_low:
                wg_nodes = _parse_wireguard_conf(decoded_body, subscription_id=subscription_id)
                if wg_nodes:
                    return _filter_placeholder_nodes(wg_nodes)
            if "proxies:" in decoded_low:
                yaml_nodes = []
                try:
                    yaml_data = yaml.safe_load(decoded_body)
                    if isinstance(yaml_data, dict) and isinstance(yaml_data.get("proxies"), list):
                        yaml_nodes = _parse_clash_yaml_proxies(yaml_data, subscription_id=subscription_id)
                except Exception:
                    yaml_nodes = []
                if yaml_nodes:
                    return _filter_placeholder_nodes(yaml_nodes)
            if any(p in decoded_low for p in known_prefixes):
                text = decoded_body
        except ValueError:
            raise
        except Exception:
            pass

    # 3. Parse line by line (isolate malformed URIs so one broken line never drops a subscription)
    nodes = []
    placeholders: list[VpnNode] = []
    seen_tags: set[str] = set()
    for idx, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            if line.startswith("vpn://"):
                decoded_nodes = decode_amnezia_vpn_uri(line)
            else:
                single = parse_single_uri(line, index=idx)
                decoded_nodes = [single] if single else []
        except Exception:
            continue
        for n in decoded_nodes:
            if is_placeholder_node(n):
                placeholders.append(n)
                continue
            n.subscription_id = subscription_id
            n.tag = _dedup_tag(n.tag, seen_tags, idx)
            n.raw_outbound["tag"] = n.tag
            nodes.append(n)
    if not nodes and placeholders:
        msg = _extract_placeholder_message(placeholders)
        if msg:
            raise ValueError(f"Панель вернула сообщение: {msg}")
    return nodes


_FORBIDDEN_SUBSCRIPTION_SCHEMES: frozenset[str] = frozenset(
    {
        "file",
        "javascript",
        "vbscript",
        "data",
        "blob",
        "about",
        "ftp",
        "ftps",
        "gopher",
        "ldap",
        "ldaps",
        "dict",
        "mailto",
        "ms-msdt",
        "search-ms",
    }
)
_SCHEME_PREFIX_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_DEEPLINK_PREFIXES: tuple[str, ...] = (
    "happ://add/",
    "v2raytun://import/",
    "hiddify://import/",
    "streisand://import/",
    "sing-box://import-remote-profile",
)


def validate_subscription_input(raw_input: str) -> str:
    """Reject null bytes, forbidden URI schemes, and CRLF injection in subscription URLs/deeplinks."""
    raw = str(raw_input or "")
    if "\x00" in raw:
        raise ValueError("Недопустимый управляющий символ в ссылке подписки")
    val = raw.strip()
    if not val:
        return val

    def _check_scheme(line: str) -> None:
        m = _SCHEME_PREFIX_RE.match(line.strip())
        if m and m.group(1).lower() in _FORBIDDEN_SUBSCRIPTION_SCHEMES:
            raise ValueError(f"Запрещённая схема URL подписки: {m.group(1).lower()}://")

    _check_scheme(val)
    low = val.lower()
    for prefix in ("happ://add/", "v2raytun://import/", "hiddify://import/", "streisand://import/"):
        if low.startswith(prefix):
            inner = val[len(prefix) :].strip()
            if inner.lower().startswith(("http%3a", "https%3a", "file%3a", "javascript%3a", "data%3a", "ftp%3a")):
                inner = urllib.parse.unquote(inner)
            if "\r" in inner or "\n" in inner or "\x00" in inner:
                raise ValueError("Недопустимый перевод строки в URL подписки")
            _check_scheme(inner)
    if low.startswith("sing-box://import-remote-profile"):
        if "\r" in val or "\n" in val:
            raise ValueError("Недопустимый перевод строки в URL подписки")
        parsed_dl = urllib.parse.urlsplit(val)
        qs_dl = urllib.parse.parse_qs(parsed_dl.query)
        target_dl = qs_dl.get("url", [""])[0].strip()
        if target_dl:
            if "\r" in target_dl or "\n" in target_dl or "\x00" in target_dl:
                raise ValueError("Недопустимый управляющий символ в ссылке подписки")
            _check_scheme(target_dl)
    if "\r" in val or "\n" in val:
        non_empty = [ln.strip() for ln in val.splitlines() if ln.strip()]
        for ln in non_empty:
            _check_scheme(ln)
        if non_empty:
            first = non_empty[0]
            first_low = first.lower()
            if first_low.startswith(_DEEPLINK_PREFIXES):
                raise ValueError("Недопустимый перевод строки в URL подписки")
            if first_low.startswith(("http://", "https://")):
                parsed_first = urllib.parse.urlsplit(first)
                if "@" not in parsed_first.netloc:
                    raise ValueError("Недопустимый перевод строки в URL подписки")
    return val


def _unwrap_subscription_deeplink(raw_input: str) -> str:
    val = validate_subscription_input(raw_input)
    low = val.lower()
    for prefix in ("happ://add/", "v2raytun://import/", "hiddify://import/", "streisand://import/"):
        if low.startswith(prefix):
            inner = val[len(prefix) :].strip()
            if inner.lower().startswith(("http%3a", "https%3a")):
                inner = urllib.parse.unquote(inner)
            if "\r" in inner or "\n" in inner or "\x00" in inner:
                raise ValueError("Недопустимый управляющий символ в ссылке подписки")
            inner = validate_subscription_input(inner)
            if inner.lower().startswith("happ://"):
                raise ValueError(_HAPP_ENCRYPTED_LINK_ERROR)
            return inner
    if low.startswith("happ://"):
        raise ValueError(_HAPP_ENCRYPTED_LINK_ERROR)
    if low.startswith("sing-box://import-remote-profile"):
        parsed = urllib.parse.urlsplit(val)
        qs = urllib.parse.parse_qs(parsed.query)
        target_url = qs.get("url", [""])[0].strip()
        if target_url:
            if "\r" in target_url or "\n" in target_url or "\x00" in target_url:
                raise ValueError("Недопустимый управляющий символ в ссылке подписки")
            target_url = validate_subscription_input(target_url)
            if target_url.lower().startswith("happ://"):
                raise ValueError(_HAPP_ENCRYPTED_LINK_ERROR)
            return target_url
    return val


_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip().strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_non_public_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None and _is_non_public_ip(str(addr.sixtofour)):
            return True
        if addr.teredo is not None:
            if _is_non_public_ip(str(addr.teredo[0])) or _is_non_public_ip(str(addr.teredo[1])):
                return True
        if addr in _NAT64_WELL_KNOWN_NET or bool(getattr(addr, "is_site_local", False)):
            return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def _validate_remote_subscription_url(url: str, *, resolve_dns: bool = True) -> None:
    """Reject SSRF targets (private, loopback, link-local, localhost, unresolved DNS) and control chars fail-closed."""
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("Invalid control character or whitespace in subscription URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported subscription scheme: {parsed.scheme}")
    host = (parsed.hostname or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        raise ValueError("Empty subscription host")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError(f"Blocked local subscription target: {host}")
    if _is_non_public_ip(host):
        raise ValueError(f"Blocked non-public subscription IP: {host}")
    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Failed to resolve subscription host {host}: {exc}") from exc
        if not infos:
            raise ValueError(f"Empty DNS resolution for subscription host: {host}")
        for _fam, _tp, _pr, _cn, sockaddr in infos:
            ip_part = str(sockaddr[0]).split("%", 1)[0]
            if _is_non_public_ip(ip_part):
                raise ValueError(f"Blocked non-public subscription target IP {ip_part} for {host}")


def _looks_like_html_payload(text: str) -> bool:
    head = (text or "").lstrip()[:512].lower()
    if not head:
        return True
    return head.startswith(("<!doctype html", "<html", "<?xml")) or any(
        marker in head for marker in ("<html", "<head>", "<title>", "cloudflare", "just a moment...")
    )


def _parse_profile_update_interval(headers: httpx.Headers | Any) -> float | None:
    raw = None
    try:
        raw = headers.get("Profile-Update-Interval") or headers.get("profile-update-interval")
    except Exception:
        raw = None
    if raw is None:
        return None
    try:
        hours = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if hours <= 0:
        return None
    return max(1.0, min(168.0, hours))


def compute_nodes_connection_hash(nodes: Sequence[VpnNode | dict[str, Any]]) -> str:
    """Compute canonical SHA-256 hash over enabled non-placeholder node connection parameters."""
    canonical: list[dict[str, Any]] = []
    for raw in nodes:
        d = raw.model_dump(mode="json") if isinstance(raw, VpnNode) else dict(raw)
        if not bool(d.get("enabled", True)) or is_placeholder_node(d):
            continue
        canonical.append(
            {
                "tag": str(d.get("tag") or "").strip(),
                "protocol": str(d.get("protocol") or "").strip().lower(),
                "server": str(d.get("server") or "").strip().lower(),
                "server_port": int(d.get("server_port") or 0),
                "raw_outbound": d.get("raw_outbound") if isinstance(d.get("raw_outbound"), dict) else {},
            }
        )
    canonical.sort(key=lambda item: (item["tag"], item["server"], item["server_port"], item["protocol"]))
    payload = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def derive_subscription_id(url_or_uri: str, existing_subs: Sequence[dict[str, Any]] | None = None) -> str:
    """Return existing sub_id if URL/URI is already saved (unwrapping deeplinks), else a stable unique sub_<hash> ID."""
    raw = str(url_or_uri or "").strip()
    norm = _unwrap_subscription_deeplink(raw)
    for s in existing_subs or ():
        existing_raw = str(s.get("url_or_uri") or "").strip()
        if (existing_raw == raw or _unwrap_subscription_deeplink(existing_raw) == norm) and str(s.get("id") or "").strip():
            return str(s["id"]).strip()
    return f"sub_{hashlib.sha1(norm.encode('utf-8')).hexdigest()[:10]}"


def derive_subscription_name(url_or_uri: str, explicit_name: str = "") -> str:
    """Derive a concise human-readable alias for a subscription URL or inline URI."""
    clean_name = str(explicit_name or "").strip()
    if clean_name:
        return clean_name[:40]
    unwrapped = _unwrap_subscription_deeplink(str(url_or_uri or "").strip())
    low = unwrapped.lower()
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(unwrapped)
        return (parsed.hostname or "subscription")[:40]
    if "://" in unwrapped:
        parsed = urllib.parse.urlsplit(unwrapped)
        frag = urllib.parse.unquote(parsed.fragment or "").strip()
        if frag:
            return frag[:40]
        if parsed.hostname:
            return f"{parsed.scheme}:{parsed.hostname}"[:40]
    return "manual"


def node_dedup_key(node: VpnNode | dict[str, Any]) -> tuple[Any, ...]:
    """Return canonical tuple for deduplication without collapsing distinct nodes on the same relay server:port."""
    if isinstance(node, VpnNode):
        raw_ob = node.raw_outbound if isinstance(node.raw_outbound, dict) else {}
        server = str(node.server or raw_ob.get("server") or "").strip().lower()
        raw_port = node.server_port
        proto = str(node.protocol or "").strip().lower()
        disp = str(node.display_name or node.tag or "").strip().lower()
        node_transport = str(node.transport or "").strip().lower()
    else:
        raw_ob = node.get("raw_outbound") if isinstance(node.get("raw_outbound"), dict) else {}
        server = str(node.get("server") or raw_ob.get("server") or "").strip().lower()
        raw_port = node.get("server_port") if node.get("server_port") is not None else raw_ob.get("server_port")
        proto = str(node.get("protocol") or "").strip().lower()
        disp = str(node.get("display_name") or node.get("tag") or "").strip().lower()
        node_transport = str(node.get("transport") or "").strip().lower()
    try:
        port = int(raw_port or 0)
    except (TypeError, ValueError):
        port = 0
    cred = str(
        raw_ob.get("uuid")
        or raw_ob.get("id")
        or raw_ob.get("password")
        or raw_ob.get("private_key")
        or raw_ob.get("auth")
        or ""
    ).strip().lower()
    if not cred:
        user = str(raw_ob.get("username") or "").strip().lower()
        pwd = str(raw_ob.get("password") or "").strip().lower()
        cred = f"{user}:{pwd}" if (user or pwd) else proto
    tls_obj = raw_ob.get("tls") if isinstance(raw_ob.get("tls"), dict) else {}
    sni = str(tls_obj.get("server_name") or "").strip().lower()
    reality_obj = tls_obj.get("reality") if isinstance(tls_obj.get("reality"), dict) else {}
    if reality_obj.get("enabled"):
        security_key = f"reality:{str(reality_obj.get('public_key') or '').strip()}:{str(reality_obj.get('short_id') or '').strip().lower()}"
    elif tls_obj.get("enabled"):
        security_key = "tls"
    else:
        security_key = "none"
    tr_obj = raw_ob.get("transport") if isinstance(raw_ob.get("transport"), dict) else {}
    tr_type = str(tr_obj.get("type") or node_transport or "").strip().lower()
    path_or_svc = str(tr_obj.get("path") or tr_obj.get("service_name") or tr_obj.get("host") or "").strip().lower()
    flow = str(raw_ob.get("flow") or "").strip().lower()
    return (server, port, proto, cred, sni, path_or_svc, flow, tr_type, security_key, disp)


def _get_device_hwid() -> str:
    env_hwid = os.environ.get("NETDOCTOR_HWID", "").strip()
    if env_hwid:
        return env_hwid
    seed = ""
    try:
        import winreg  # type: ignore[import-not-found]
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            seed = str(val or "").strip()
    except Exception:
        seed = ""
    if not seed:
        seed = f"{uuid.getnode()}:{platform.node()}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _subscription_request_headers(user_agent: str) -> dict[str, str]:
    return {
        "User-Agent": user_agent,
        "x-hwid": _get_device_hwid(),
        "x-device-os": "Windows",
        "x-ver-os": platform.version() or "10.0",
        "x-device-model": "PC",
    }


async def _fetch_via_client(
    url_or_uri: str,
    *,
    subscription_id: str,
    timeout: float,
    proxy_url: str | None = None,
) -> tuple[list[VpnNode], float | None]:
    client_ref: list[httpx.AsyncClient] = []

    async def _guard_request(request: httpx.Request) -> None:
        is_mock = bool(client_ref and isinstance(getattr(client_ref[0], "_transport", None), httpx.MockTransport))
        _validate_remote_subscription_url(str(request.url), resolve_dns=not is_mock)

    client_kw: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": True,
        "trust_env": False,
        "event_hooks": {"request": [_guard_request]},
    }
    if proxy_url:
        client_kw["proxy"] = proxy_url

    last_resp: httpx.Response | None = None
    last_parse_error: ValueError | None = None
    last_network_error: Exception | None = None
    saw_html_or_empty = False
    best_nodes: list[VpnNode] = []
    best_interval: float | None = None
    prev_body_hash: str | None = None
    async with httpx.AsyncClient(**client_kw) as client:
        client_ref.append(client)
        for user_agent in _SUBSCRIPTION_USER_AGENTS:
            resp: httpx.Response | None = None
            for hdrs in (_subscription_request_headers(user_agent), {"User-Agent": user_agent}):
                try:
                    resp = await client.get(url_or_uri, headers=hdrs)
                except ValueError as val_exc:
                    if "Blocked" in str(val_exc):
                        raise
                    last_parse_error = val_exc
                    resp = None
                    break
                except httpx.HTTPError as net_exc:
                    last_network_error = net_exc
                    resp = None
                    break
                if resp.status_code not in (400, 403, 406, 415, 422):
                    break
                # Retry once with minimal User-Agent only if panel/WAF rejected x-hwid headers
            if resp is None:
                continue
            last_resp = resp
            if len(resp.content) > _MAX_SUBSCRIPTION_RESPONSE_BYTES:
                raise ValueError("Ответ подписки превышает лимит 10 МБ")
            if resp.is_success:
                body = resp.text or ""
                if not body.strip():
                    saw_html_or_empty = True
                    continue
                body_hash = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
                if prev_body_hash is not None and body_hash == prev_body_hash and best_nodes:
                    # Static endpoint ignores User-Agent; stop early instead of redundant fetches.
                    break
                prev_body_hash = body_hash
                try:
                    nodes = parse_subscription_payload(body, subscription_id=subscription_id)
                except ValueError as exc:
                    last_parse_error = exc
                    continue
                if nodes:
                    if len(nodes) > len(best_nodes):
                        best_nodes = nodes
                        best_interval = _parse_profile_update_interval(resp.headers)
                    is_sb_dict = False
                    stripped_body = body.lstrip("\ufeff").strip()
                    if stripped_body.startswith("{"):
                        try:
                            parsed_obj = json.loads(stripped_body)
                            is_sb_dict = isinstance(parsed_obj, dict) and isinstance(parsed_obj.get("outbounds"), list)
                        except Exception:
                            is_sb_dict = False
                    if user_agent != "sing-box/1.14.4" and len(best_nodes) >= 2 and not is_sb_dict:
                        return best_nodes, best_interval
                    continue
                if _looks_like_html_payload(body):
                    saw_html_or_empty = True
    if best_nodes:
        return best_nodes, best_interval
    if last_parse_error is not None:
        raise last_parse_error
    if last_resp is not None and not last_resp.is_success:
        err_body = (last_resp.text or "").strip()
        if err_body:
            panel_msg = ""
            try:
                err_json = json.loads(err_body.lstrip("\ufeff"))
                if isinstance(err_json, dict):
                    for key in ("detail", "message", "error", "msg"):
                        val = err_json.get(key)
                        if isinstance(val, str) and val.strip():
                            panel_msg = val.strip()
                            break
            except Exception:
                pass
            if not panel_msg:
                try:
                    parse_subscription_payload(err_body, subscription_id=subscription_id)
                except ValueError as p_exc:
                    panel_msg = str(p_exc)
            if panel_msg:
                raise ValueError(f"HTTP {last_resp.status_code}: {urllib.parse.unquote(panel_msg)}")
        raise ValueError(f"Сервер подписки вернул HTTP {last_resp.status_code}")
    if saw_html_or_empty:
        raise ValueError("Сервер вернул HTML-страницу или пустой ответ вместо списка серверов")
    if last_network_error is not None:
        if isinstance(last_network_error, httpx.TimeoutException):
            raise ValueError("Таймаут загрузки подписки. Проверьте ссылку и доступность сервера.")
        detail = str(last_network_error).strip() or type(last_network_error).__name__
        raise ValueError(f"Не удалось подключиться к серверу подписки: {detail}")
    raise ValueError("Не удалось распознать формат подписки: в ответе 0 валидных нод")


async def fetch_subscription_with_meta(
    url_or_uri: str,
    subscription_id: str = "default",
    timeout: float = 10.0,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Fetch subscription with metadata, validation, and optional local-proxy fallback on direct error."""
    unwrapped = _unwrap_subscription_deeplink(url_or_uri)
    if "\n" in unwrapped or "\r" in unwrapped:
        return {
            "nodes": parse_subscription_payload(unwrapped, subscription_id=subscription_id),
            "profile_update_interval_hours": None,
            "transport_used": "inline",
        }

    is_http_url = unwrapped.lower().startswith(("http://", "https://"))
    if is_http_url:
        parsed_http = urllib.parse.urlsplit(unwrapped)
        if "@" in parsed_http.netloc:
            return {
                "nodes": parse_subscription_payload(unwrapped, subscription_id=subscription_id),
                "profile_update_interval_hours": None,
                "transport_used": "inline",
            }
        _validate_remote_subscription_url(unwrapped, resolve_dns=False)
        direct_exc: Exception | None = None
        try:
            nodes, interval_h = await _fetch_via_client(
                unwrapped,
                subscription_id=subscription_id,
                timeout=timeout,
                proxy_url=None,
            )
            return {
                "nodes": nodes,
                "profile_update_interval_hours": interval_h,
                "transport_used": "direct",
            }
        except Exception as exc:
            direct_exc = exc
            if isinstance(exc, ValueError) and "Blocked" in str(exc):
                raise

        if proxy_url:
            try:
                nodes, interval_h = await _fetch_via_client(
                    unwrapped,
                    subscription_id=subscription_id,
                    timeout=timeout,
                    proxy_url=proxy_url,
                )
                return {
                    "nodes": nodes,
                    "profile_update_interval_hours": interval_h,
                    "transport_used": "proxy",
                }
            except Exception as proxy_exc:
                raise proxy_exc from direct_exc
        assert direct_exc is not None
        raise direct_exc

    return {
        "nodes": parse_subscription_payload(unwrapped, subscription_id=subscription_id),
        "profile_update_interval_hours": None,
        "transport_used": "inline",
    }


async def fetch_subscription(
    url_or_uri: str,
    subscription_id: str = "default",
    timeout: float = 10.0,
    proxy_url: str | None = None,
) -> list[VpnNode]:
    """Fetch a remote subscription URL (preferring native Sing-box JSON, falling back to Happ/Clash) or parse an inline URI/config."""
    res = await fetch_subscription_with_meta(
        url_or_uri,
        subscription_id=subscription_id,
        timeout=timeout,
        proxy_url=proxy_url,
    )
    return list(res["nodes"])


_ORIG_FETCH_SUBSCRIPTION = fetch_subscription


async def refresh_all_subscriptions(
    storage: Any,
    timeout: float = 10.0,
    *,
    proxy_url: str | None = None,
    sub_ids: set[str] | None = None,
    return_details: bool = False,
) -> dict[str, Any]:
    """Atomically refresh selected/all VPN subscriptions, preserving manual nodes and detecting param changes."""
    results: dict[str, int] = {}
    details: dict[str, dict[str, Any]] = {}
    any_params_changed = False
    now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    for sub in storage.get_subscriptions():
        sub_id = str(sub["id"])
        if sub_ids is not None and sub_id not in sub_ids:
            continue
        url_or_uri = str(sub["url_or_uri"] or "")
        existing_nodes = [old for old in (sub.get("nodes") or []) if isinstance(old, dict)]
        existing_by_tag: dict[str, tuple[int, bool]] = {}
        existing_by_ep: dict[tuple[str, int, str], tuple[int, bool]] = {}
        for old in existing_nodes:
            try:
                prio = int(old.get("priority") if old.get("priority") is not None else 100)
            except (TypeError, ValueError):
                prio = 100
            en = bool(old.get("enabled", True))
            old_tag = str(old.get("tag") or "").strip()
            if old_tag:
                existing_by_tag[old_tag] = (prio, en)
            old_srv = str(old.get("server") or "").strip().lower()
            try:
                old_port = int(old.get("server_port") or 0)
            except (TypeError, ValueError):
                old_port = 0
            old_proto = str(old.get("protocol") or "").strip().lower()
            if old_srv and old_port:
                existing_by_ep[(old_srv, old_port, old_proto)] = (prio, en)

        old_hash = str(sub.get("nodes_hash") or "") or compute_nodes_connection_hash(existing_nodes)
        interval_h: float | None = sub.get("update_interval_hours")
        transport_used = "direct"
        try:
            if fetch_subscription is not _ORIG_FETCH_SUBSCRIPTION:
                nodes = await fetch_subscription(url_or_uri, subscription_id=sub_id, timeout=timeout)
            else:
                meta = await fetch_subscription_with_meta(
                    url_or_uri,
                    subscription_id=sub_id,
                    timeout=timeout,
                    proxy_url=proxy_url,
                )
                nodes = list(meta["nodes"])
                if meta.get("profile_update_interval_hours") is not None:
                    interval_h = meta["profile_update_interval_hours"]
                transport_used = str(meta.get("transport_used") or "direct")
        except Exception as exc:
            err_msg = str(exc).strip()[:160] or type(exc).__name__
            if hasattr(storage, "record_subscription_refresh_attempt"):
                storage.record_subscription_refresh_attempt(sub_id, status=f"error: {err_msg}", attempted_at=now_iso)
            results[sub_id] = 0
            details[sub_id] = {"ok": False, "count": 0, "changed": False, "error": err_msg}
            continue

        if not nodes:
            if hasattr(storage, "record_subscription_refresh_attempt"):
                storage.record_subscription_refresh_attempt(sub_id, status="error: empty", attempted_at=now_iso)
            results[sub_id] = 0
            details[sub_id] = {"ok": False, "count": 0, "changed": False, "error": "empty"}
            continue

        nodes = [n for n in nodes if not is_placeholder_node(n)]
        if hasattr(storage, "purge_placeholder_subscription_nodes"):
            storage.purge_placeholder_subscription_nodes()
        if not nodes:
            if hasattr(storage, "record_subscription_refresh_attempt"):
                storage.record_subscription_refresh_attempt(sub_id, status="error: empty", attempted_at=now_iso)
            results[sub_id] = 0
            details[sub_id] = {"ok": False, "count": 0, "changed": False, "error": "empty"}
            continue

        for n in nodes:
            clean_tag = str(n.tag or "").strip()
            ep_key = (
                str(n.server or "").strip().lower(),
                int(n.server_port or 0),
                str(n.protocol or "").strip().lower(),
            )
            matched = existing_by_tag.get(clean_tag) or existing_by_ep.get(ep_key)
            if matched is not None:
                n.priority, n.enabled = matched

        new_hash = compute_nodes_connection_hash(nodes)
        params_changed = (not existing_nodes) or (new_hash != old_hash)
        if params_changed:
            any_params_changed = True
            if hasattr(storage, "clear_vpn_node_health_for_tags"):
                old_by_tag = {str(o.get("tag") or "").strip(): o for o in existing_nodes if o.get("tag")}
                changed_tags: list[str] = []
                for n in nodes:
                    t = str(n.tag or "").strip()
                    if not t:
                        continue
                    prev = old_by_tag.get(t)
                    if prev is None or compute_nodes_connection_hash([prev]) != compute_nodes_connection_hash([n]):
                        changed_tags.append(t)
                if changed_tags:
                    storage.clear_vpn_node_health_for_tags(changed_tags)

        storage.save_subscription(
            sub_id=sub_id,
            url_or_uri=url_or_uri,
            nodes=[n.model_dump(mode="json") for n in nodes],
            update_interval_hours=interval_h,
            last_status="ok",
            last_attempt_at=now_iso,
            nodes_hash=new_hash,
        )
        results[sub_id] = len(nodes)
        details[sub_id] = {
            "ok": True,
            "count": len(nodes),
            "changed": params_changed,
            "transport": transport_used,
            "update_interval_hours": interval_h,
        }
    if return_details:
        return {"counts": results, "changed": any_params_changed, "details": details}
    return results
