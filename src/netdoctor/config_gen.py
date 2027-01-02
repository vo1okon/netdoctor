"""Config generator for winws2 (profiles + hostlists + circular catch-all) and sing-box (TUN, DoH DNS, multi-VPN urltest/selector, tg-ws-proxy, Clash API)."""

from __future__ import annotations

import concurrent.futures
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import struct
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, NamedTuple

import dns.resolver
import psutil

from netdoctor.core.bundles import (
    GAME_DOWNLOAD_CDN_DOMAINS,
    KERNEL_ANTICHEAT_PROCESSES_LOW,
    load_bundles,
    resolve_auto_escalated_bundle_rules,
)
from netdoctor.core.domain_utils import is_ip_address, normalize_host
from netdoctor.core.geo_region import is_valid_geoip_srs, normalize_country_code
from netdoctor.core.services import (
    AI_FAIL_CLOSED_EXCLUDED_DOMAINS,
    get_ai_cluster_domains,
    get_cdn_domain_expansions,
    get_cluster_raw_tcp_rules,
    get_companion_domains,
    get_direct_cdn_domains,
    get_dpi_primary_domains,
    get_geo_vpn_domains,
    get_locked_session_roots,
    get_quic_reject_domains,
    get_ru_direct_domains,
    is_dpi_primary_domain,
    load_service_catalog,
    resolve_offload_target,
)
from netdoctor.self_exclusion import (
    DEFAULT_BYPASS_PROCESSES,
    INFRA_PROCESS_NAMES,
    PROTECTED_UNLOCKER_PROCESSES,
    TG_WS_PROXY_PATH_REGEX,
    TG_WS_PROXY_PROCESSES,
    extract_vpn_node_targets,
    extract_xray_server_targets,
    is_self_excluded_process,
)
from datetime import datetime, timezone
from netdoctor.models import Decision, Protocol, Strategy, VpnNode, parse_iso_utc

logger = logging.getLogger(__name__)
from netdoctor.vpn import (
    _FORBIDDEN_OUTBOUND_TYPES,
    _NON_ROUTABLE_IP_NETS,
    _SYSTEM_DETOUR_TAGS,
    infer_node_region,
    is_placeholder_node,
    sanitize_outbound_dict,
)

_ALLOWED_SINGBOX_NODE_TYPES: frozenset[str] = frozenset({
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "amneziawg",
    "anytls",
    "shadowtls",
    "naive",
    "socks",
    "http",
})
_ALLOWED_TRANSPORT_TYPES: frozenset[str] = frozenset({"http", "ws", "quic", "grpc", "httpupgrade"})


def _validate_singbox_node_outbound(ob: dict[str, Any], *, is_endpoint: bool = False) -> str | None:
    """Return error string if a single VPN outbound/endpoint is structurally invalid, else None."""
    ob_type = str(ob.get("type") or "").strip().lower()
    if not ob_type or ob_type in _FORBIDDEN_OUTBOUND_TYPES or ob_type not in _ALLOWED_SINGBOX_NODE_TYPES:
        return f"disallowed type {ob_type!r}"
    if is_endpoint and ob_type == "wireguard":
        if not str(ob.get("private_key") or "").strip():
            return "wireguard missing private_key"
        peers = ob.get("peers")
        if not isinstance(peers, list) or not peers:
            return "wireguard missing peers"
        for peer in peers:
            if not isinstance(peer, dict):
                return "wireguard invalid peer"
            if not str(peer.get("address") or "").strip() or not str(peer.get("public_key") or "").strip():
                return "wireguard peer missing address or public_key"
            if peer.get("port") is not None:
                try:
                    pp = int(peer["port"])
                except (TypeError, ValueError):
                    return "wireguard peer invalid port"
                if pp <= 0 or pp > 65535:
                    return "wireguard peer port out of range"
        return None
    if not str(ob.get("server") or "").strip():
        return "missing server"
    if ob.get("server_port") is not None:
        try:
            sp = int(ob["server_port"])
        except (TypeError, ValueError):
            return "invalid server_port"
        if sp <= 0 or sp > 65535:
            return "server_port out of range"
        ob["server_port"] = sp
    if ob_type in ("vless", "vmess", "tuic") and not str(ob.get("uuid") or "").strip():
        return f"{ob_type} missing uuid"
    if ob_type in ("trojan", "anytls") and not str(ob.get("password") or "").strip():
        return f"{ob_type} missing password"
    if ob_type == "shadowsocks" and (
        not str(ob.get("method") or "").strip() or not str(ob.get("password") or "").strip()
    ):
        return "shadowsocks missing method or password"
    if ob.get("tls") is not None and not isinstance(ob.get("tls"), dict):
        return "invalid tls field"
    tr = ob.get("transport")
    if tr is not None:
        if not isinstance(tr, dict):
            return "invalid transport field"
        tt = str(tr.get("type") or "").strip().lower()
        if not tt or tt not in _ALLOWED_TRANSPORT_TYPES:
            return f"unsupported transport type {tt!r}"
    return None

_log = logging.getLogger(__name__)

KNOWN_BLOBS: dict[str, str] = {
    "quic_google": "@files/quic_initial_www_google_com.bin",
    "tls_google": "@files/tls_clienthello_www_google_com.bin",
    "tls_max": "@files/tls_clienthello_max_ru.bin",
    "http_max": "@files/tls_clienthello_max_ru.bin",
    "tls_4pda": "@files/tls_clienthello_4pda_to.bin",
    "stun2": "@files/stun2.bin",
    "stun_pat": "@files/stun.bin",
    "fake_stun_as_tls": "@files/stun.bin",
    "discord_active": "@files/ACTIVE_DISCORD_UDP.bin",
    "game_active": "@files/ACTIVE_GAME_UDP.bin",
    "tls_vk": "@files/tls_clienthello_vk_com.bin",
    "tls_sber": "@files/tls_clienthello_sberbank_ru.bin",
    "tls_gosuslugi": "@files/tls_clienthello_gosuslugi_ru.bin",
    "tls_iana": "@files/tls_clienthello_iana_org.bin",
    "tls_sferum": "@files/tls_clienthello_www_sferum_ru.bin",
    "tls_sochi": "@files/tls_clienthello_sochi_park.bin",
    "tls_5ka": "@files/tls_clienthello_5ka_ru.bin",
    "tls_awswaf": "@files/tls_clienthello_awswaf_com.bin",
    "tls_steam": "@files/tls_clienthello_steamstatic_com.bin",
    "tls_steam_chat": "@files/tls_clienthello_steam_chat_com.bin",
    "tls_teamspeak": "@files/tls_clienthello_teamspeak_com.bin",
    "tls_vk_kyber": "@files/tls_clienthello_vk_com_kyber.bin",
    "quic_rutube": "@files/quic_initial_rutube_ru.bin",
    "quic_5ka": "@files/quic_initial_5ka_ru.bin",
    "quic_lemana": "@files/quic_initial_lemana_pro.bin",
    "quic_vk": "@files/quic_initial_vk_com.bin",
    "quic_4pda": "@files/quic_initial_4pda_to.bin",
    "zero256": "@files/zero_256.bin",
    "zero64": "0x" + ("00" * 64),
    "fake_zero64": "0x" + ("00" * 64),
    "fake_default_udp": "0x" + ("00" * 16),
}

QUIC_HOSTLIST_DOMAINS: tuple[str, ...] = get_quic_reject_domains()

TELEGRAM_CIDRS: tuple[str, ...] = (
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "91.105.192.0/23",
    "149.154.160.0/20",
    "185.76.151.0/24",
    "95.161.64.0/20",
    "2001:b28:f23c::/48",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2a0a:f280::/32",
)

TELEGRAM_PROCESSES: tuple[str, ...] = ("Telegram.exe", "AyuGram.exe", "Unigram.exe")
TELEGRAM_DOMAINS: tuple[str, ...] = ("telegram.org", "t.me", "tdesktop.com", "telegra.ph", "telesco.pe")

# Upstream Cloudflare WS & Telegram DC CIDRs used by tg-ws-proxy in mtproto mode
TG_WS_CLOUDFLARE_CIDRS: tuple[str, ...] = (
    "188.114.96.0/22",
    "172.67.0.0/16",
    "104.16.0.0/13",
    "104.24.0.0/14",
)
TG_WS_UPSTREAM_CIDRS: tuple[str, ...] = tuple(dict.fromkeys([*TELEGRAM_CIDRS, *TG_WS_CLOUDFLARE_CIDRS]))


def _is_tg_ws_fronting_host(domain: str) -> bool:
    """Return True for web.telegram.org and its kws*.web.telegram.org WS fronting subdomains."""
    low = _norm_domain(domain)
    return low == "web.telegram.org" or low.endswith(".web.telegram.org")

CDN_DOMAIN_EXPANSIONS: dict[str, tuple[str, ...]] = get_cdn_domain_expansions()


def _default_ascii_stage_dir() -> Path | None:
    """Return an ASCII, space-free runtime staging directory for Cygwin winws2 when 8.3 names are disabled."""
    cands: list[Path] = []
    if os.name == "nt":
        prog_data = (os.environ.get("ProgramData") or r"C:\ProgramData").strip()
        if prog_data:
            cands.append(Path(prog_data) / "Netdoctor" / "run")
        pub_dir = (os.environ.get("PUBLIC") or r"C:\Users\Public").strip()
        if pub_dir:
            cands.append(Path(pub_dir) / "Netdoctor" / "run")
    cands.append(Path(tempfile.gettempdir()) / "netdoctor_run")
    for cand in cands:
        cand_str = str(cand)
        if not cand_str.isascii() or " " in cand_str:
            continue
        try:
            cand.mkdir(parents=True, exist_ok=True)
            return cand
        except OSError:
            continue
    return None


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    """Atomically write raw bytes via a unique temp file (pid + tid + random) and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.{os.urandom(4).hex()}.tmp"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _staged_ascii_path_for(src: Path, stage_dir: Path | None = None) -> Path | None:
    """Compute the deterministic ASCII/space-free staged path for `src` without copying."""
    target_dir = Path(stage_dir) if stage_dir is not None else _default_ascii_stage_dir()
    if target_dir is None:
        return None
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        src_resolved = src.resolve()
    except OSError:
        return None
    digest = hashlib.sha1(str(src_resolved).encode("utf-8")).hexdigest()[:10]
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", src_resolved.stem).strip("_") or "file"
    safe_suffix = re.sub(r"[^A-Za-z0-9.]+", "", src_resolved.suffix)
    return target_dir / f"{digest}_{safe_stem[:32]}{safe_suffix[:16]}"


def _sync_staged_ascii_copy_atomic(
    src: Path,
    data: bytes,
    *,
    stage_dir: Path | None = None,
) -> Path | None:
    """Atomically mirror `data` to the ASCII staged copy when `src` contains non-ASCII chars or spaces."""
    try:
        raw = str(src.resolve())
    except OSError:
        raw = str(src)
    if raw.isascii() and " " not in raw:
        return None
    dst = _staged_ascii_path_for(src, stage_dir=stage_dir)
    if dst is None:
        return None
    try:
        if dst.is_file() and dst.read_bytes() == data:
            return dst
    except OSError:
        pass
    try:
        _write_bytes_atomic(dst, data)
        return dst
    except OSError:
        return None


def _stage_ascii_runtime_file(src: Path, stage_dir: Path | None = None) -> Path | None:
    """Copy `src` to an ASCII/space-free path deterministically, updating only when size or mtime changes."""
    if not src.is_file():
        return None
    dst = _staged_ascii_path_for(src, stage_dir=stage_dir)
    if dst is None:
        return None
    try:
        src_resolved = src.resolve()
        src_stat = src_resolved.stat()
    except OSError:
        return None
    try:
        if dst.is_file():
            dst_stat = dst.stat()
            if dst_stat.st_size == src_stat.st_size and dst_stat.st_mtime_ns == src_stat.st_mtime_ns:
                return dst
        _write_bytes_atomic(dst, src_resolved.read_bytes())
        try:
            os.utime(dst, ns=(src_stat.st_atime_ns, src_stat.st_mtime_ns))
        except OSError:
            pass
        return dst
    except OSError:
        return None


def to_cygwin_safe_path(
    path: Path,
    base_dir: Path | None = None,
    *,
    stage_dir: Path | None = None,
) -> str:
    """Return a Cygwin-safe path (relative inside base_dir, 8.3 short, /root_rel, or ASCII staged copy)."""
    resolved = path.resolve()
    base_resolved = base_dir.resolve() if base_dir is not None else None
    if base_resolved is not None:
        try:
            rel = resolved.relative_to(base_resolved).as_posix()
            if rel.isascii() and " " not in rel:
                return rel
        except ValueError:
            pass
    raw = str(resolved)
    if os.name == "nt" and (not raw.isascii() or " " in raw) and resolved.exists():
        try:
            get_short = ctypes.windll.kernel32.GetShortPathNameW  # type: ignore[attr-defined]
            buf = ctypes.create_unicode_buffer(32768)
            n = get_short(raw, buf, len(buf))
            if n and buf.value:
                short_posix = Path(buf.value).as_posix()
                if short_posix.isascii() and " " not in short_posix:
                    return short_posix
        except Exception:  # noqa: BLE001
            pass
    # Fallback when 8.3 names are disabled on a non-ASCII volume: Cygwin mounts '<root>' as '/' when cygwin1.dll is in '<root>/bin'
    if (
        (not raw.isascii() or " " in raw)
        and base_resolved is not None
        and base_resolved.name.lower() == "bin"
        and (base_resolved / "cygwin1.dll").is_file()
    ):
        try:
            root_rel = resolved.relative_to(base_resolved.parent).as_posix()
            if root_rel.isascii() and " " not in root_rel:
                return f"/{root_rel}"
        except ValueError:
            pass
    if (not raw.isascii() or " " in raw) and resolved.is_file():
        staged = _stage_ascii_runtime_file(resolved, stage_dir=stage_dir)
        if staged is not None:
            staged_str = staged.as_posix()
            if staged_str.isascii() and " " not in staged_str:
                return staged_str
    return resolved.as_posix()


_VIRTUAL_IFACE_KEYWORDS: tuple[str, ...] = (
    "sing-tun",
    "wintun",
    "tako-tun",
    "netdoctor-tun",
    "wireguard",
    "tap-windows",
    "openvpn",
    "radmin",
    "tailscale",
    "zerotier",
    "loopback",
    "bluetooth",
    "hyper-v",
    "vethernet",
    "wsl",
    "vmware",
    "virtualbox",
    "vbox",
    "cloudflare",
    "warp",
    "kaspersky",
    "adguard",
    "hamachi",
    "nekobox",
    "clash",
    "outline",
    "happ",
    "v2ray",
)


def detect_host_ipv6_available() -> bool:
    """Return True if an UP physical interface currently has a global unicast IPv6 address."""
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface_name, iface_addrs in addrs.items():
            st = stats.get(iface_name)
            if not st or not st.isup:
                continue
            low_name = iface_name.lower()
            if any(kw in low_name for kw in _VIRTUAL_IFACE_KEYWORDS) or "tun" in low_name:
                continue
            for a in iface_addrs:
                if a.family != socket.AF_INET6:
                    continue
                ip_s = str(a.address or "").split("%", 1)[0].strip()
                if not ip_s:
                    continue
                try:
                    addr = ipaddress.ip_address(ip_s)
                except ValueError:
                    continue
                if (
                    addr.version == 6
                    and addr.is_global
                    and not addr.is_private
                    and not addr.is_link_local
                    and not addr.is_loopback
                ):
                    return True
    except Exception:
        return False
    return False


_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _safe_child_path(base_dir: Path, filename: str, *ids: str) -> Path | None:
    """Return base_dir/filename only if every id is a plain tag and the result stays inside base_dir."""
    if not all(isinstance(i, str) and _SAFE_TAG_RE.fullmatch(i) for i in ids):
        return None
    target = Path(base_dir) / filename
    try:
        if not target.resolve().is_relative_to(Path(base_dir).resolve()):
            return None
    except (OSError, ValueError):
        return None
    return target


def _write_text_if_changed(path: Path, text: str) -> bool:
    """Write UTF-8 text to `path` only when content changed, preventing winws2 hostlist reload storms."""
    try:
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    path.write_text(text, encoding="utf-8")
    return True


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wintypes.DWORD),
        ("dwForwardMask", wintypes.DWORD),
        ("dwForwardPolicy", wintypes.DWORD),
        ("dwForwardNextHop", wintypes.DWORD),
        ("dwForwardIfIndex", wintypes.DWORD),
        ("dwForwardType", wintypes.DWORD),
        ("dwForwardProto", wintypes.DWORD),
        ("dwForwardAge", wintypes.DWORD),
        ("dwForwardNextHopAS", wintypes.DWORD),
        ("dwForwardMetric1", wintypes.DWORD),
        ("dwForwardMetric2", wintypes.DWORD),
        ("dwForwardMetric3", wintypes.DWORD),
        ("dwForwardMetric4", wintypes.DWORD),
        ("dwForwardMetric5", wintypes.DWORD),
    ]


class _MIB_IFROW(ctypes.Structure):
    _fields_ = [
        ("wszName", wintypes.WCHAR * 256),
        ("dwIndex", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
        ("dwMtu", wintypes.DWORD),
        ("dwSpeed", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAdminStatus", wintypes.DWORD),
        ("dwOperStatus", wintypes.DWORD),
        ("dwLastChange", wintypes.DWORD),
        ("dwInOctets", wintypes.DWORD),
        ("dwInUcastPkts", wintypes.DWORD),
        ("dwInNUcastPkts", wintypes.DWORD),
        ("dwInDiscards", wintypes.DWORD),
        ("dwInErrors", wintypes.DWORD),
        ("dwInUnknownProtos", wintypes.DWORD),
        ("dwOutOctets", wintypes.DWORD),
        ("dwOutUcastPkts", wintypes.DWORD),
        ("dwOutNUcastPkts", wintypes.DWORD),
        ("dwOutDiscards", wintypes.DWORD),
        ("dwOutErrors", wintypes.DWORD),
        ("dwOutQLen", wintypes.DWORD),
        ("dwDescrLen", wintypes.DWORD),
        ("bDescr", ctypes.c_char * 256),
    ]


def detect_physical_egress_route() -> tuple[int | None, str]:
    """Return (ifIndex, next_hop) of the active physical IPv4 default gateway, excluding TUN/virtual adapters."""
    if os.name != "nt":
        return None, ""
    try:
        iphlpapi = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
        size = wintypes.DWORD(0)
        iphlpapi.GetIpForwardTable(None, ctypes.byref(size), True)
        if size.value < 4:
            return None, ""
        buf = (ctypes.c_byte * size.value)()
        if iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), True) != 0:
            return None, ""

        num_entries = struct.unpack_from("<I", buf, 0)[0]
        row_size = ctypes.sizeof(_MIB_IPFORWARDROW)
        candidates: list[tuple[int, int, int, str]] = []
        for idx in range(num_entries):
            offset = 4 + idx * row_size
            if offset + row_size > size.value:
                break
            row = _MIB_IPFORWARDROW.from_buffer(buf, offset)
            if row.dwForwardDest != 0 or row.dwForwardMask != 0 or row.dwForwardNextHop == 0:
                continue
            if_idx = int(row.dwForwardIfIndex)
            if if_idx <= 0:
                continue
            nexthop = socket.inet_ntoa(struct.pack("<I", row.dwForwardNextHop))
            if nexthop.startswith(("0.", "127.", "172.19.0.")):
                continue

            if_row = _MIB_IFROW()
            if_row.dwIndex = if_idx
            if_rc = iphlpapi.GetIfEntry(ctypes.byref(if_row))
            if if_rc == 0:
                if int(if_row.dwType) in (24, 131) or int(if_row.dwOperStatus) < 4:
                    continue
                descr_len = min(int(if_row.dwDescrLen), 256)
                descr = bytes(if_row.bDescr[:descr_len]).rstrip(b"\x00").decode("mbcs", errors="replace").lower()
                if any(kw in descr for kw in _VIRTUAL_IFACE_KEYWORDS):
                    continue

            candidates.append((0 if if_rc == 0 else 1, int(row.dwForwardMetric1), if_idx, nexthop))

        if not candidates:
            return None, ""
        candidates.sort()
        _, _, best_if_idx, best_nexthop = candidates[0]
        return best_if_idx, best_nexthop
    except Exception:  # noqa: BLE001
        return None, ""


def detect_physical_egress_iface() -> int | None:
    """Return Windows interface index (ifIndex) of the primary physical uplink adapter."""
    return detect_physical_egress_route()[0]

_BLOB_REF_RE = re.compile(r"(?:blob|seqovl_pattern)=([A-Za-z0-9_]+)")


def _resolve_blob_value(name: str, files_dir: Path, validate_files: bool) -> str:
    val = KNOWN_BLOBS[name]
    if not (validate_files and val.startswith("@files/")):
        return val
    target = files_dir / val[len("@files/") :]
    if target.is_file() and target.stat().st_size > 0:
        return val

    if name.startswith(("tls", "http")):
        fallback = "@files/tls_clienthello_www_google_com.bin"
    elif name.startswith("quic") or name == "fake_dbankcloud":
        fallback = "@files/quic_initial_www_google_com.bin"
    elif name in ("discord_active", "game_active") or "stun" in name:
        fallback = "@files/stun.bin"
    else:
        fallback = "@files/zero_256.bin"

    fb_target = files_dir / fallback[len("@files/") :]
    if fb_target.is_file() and fb_target.stat().st_size > 0:
        return fallback
    return "0x" + ("00" * 64)


def extract_blob_args(args: list[str], bin_dir: str | Path | None = None) -> list[str]:
    """Return sorted --blob=... definitions for any KNOWN_BLOBS referenced in winws2 args."""
    needed: set[str] = set()
    for tok in args:
        if "--lua-desync=" in tok:
            for match in _BLOB_REF_RE.finditer(tok):
                name = match.group(1)
                if name in KNOWN_BLOBS:
                    needed.add(name)
    files_dir = (Path(bin_dir) if bin_dir is not None else Path("bin")) / "files"
    validate_files = files_dir.is_dir()
    return [f"--blob={name}:{_resolve_blob_value(name, files_dir, validate_files)}" for name in sorted(needed)]


def _is_ip_address(value: str) -> bool:
    return is_ip_address(value)


def _is_targeted_auto_demotion(d: Decision) -> bool:
    """Return True for unpinned per-subdomain auto-demotion/offloaded decisions."""
    if bool(getattr(d, "pinned", False)):
        return False
    strat_low = str(getattr(d, "strategy_id", None) or "").strip().lower()
    src_low = str(getattr(d, "source", None) or "").strip().lower()
    status_low = str(getattr(d, "status", None) or "").strip().lower()
    return strat_low == "auto_demotion" or src_low == "auto_demotion" or status_low == "offloaded"


_VPN_DNS_LOCK = threading.Lock()
_VPN_DNS_CACHE: dict[str, tuple[list[str], float]] = {}


def clear_vpn_dns_cache() -> None:
    """Invalidate cached VPN server hostname resolutions."""
    with _VPN_DNS_LOCK:
        _VPN_DNS_CACHE.clear()


def _resolve_single_hostname(srv: str) -> list[str]:
    if "." not in srv:
        ips: set[str] = set()
        try:
            infos = socket.getaddrinfo(srv, None)
            for _family, _type, _proto, _canonname, sockaddr in infos:
                ip_part = str(sockaddr[0]).split("%", 1)[0]
                ipaddress.ip_address(ip_part)
                ips.add(ip_part)
        except (socket.gaierror, OSError, ValueError):
            return []
        return sorted(ips)

    from netdoctor.probes import order_system_nameservers, record_system_nameserver_winner

    def _collect_ips_from_resolver(
        res: dns.resolver.Resolver,
        record_winner: list[str] | None = None,
    ) -> tuple[list[str], bool]:
        """Return (sorted_ip_list, nxdomain_hit) across A and AAAA queries."""
        ips: set[str] = set()
        nx_hit = False
        for rdtype in ("A", "AAAA"):
            try:
                ans = res.resolve(srv, rdtype)
                if record_winner:
                    record_system_nameserver_winner(record_winner, str(getattr(ans, "nameserver", "") or ""))
                for r in ans:
                    ip_str = str(getattr(r, "address", "") or "").strip().strip("[]")
                    if ip_str and _is_ip_address(ip_str):
                        ips.add(ip_str)
            except dns.resolver.NXDOMAIN:
                nx_hit = True
            except (
                dns.resolver.NoAnswer,
                dns.resolver.LifetimeTimeout,
                dns.resolver.NoNameservers,
                OSError,
                ValueError,
            ):
                continue
        return sorted(ips), nx_hit

    try:
        resolver = dns.resolver.Resolver()
        ordered_ns = order_system_nameservers([str(ns) for ns in (resolver.nameservers or [])])
        if ordered_ns:
            resolver.nameservers = ordered_ns
        resolver.timeout = 0.6
        resolver.lifetime = 1.5
        sys_ips, _sys_nx = _collect_ips_from_resolver(resolver, record_winner=ordered_ns)
        if sys_ips:
            return sys_ips
    except (
        dns.resolver.NoNameservers,
        OSError,
        ValueError,
    ):
        pass

    # System DNS timed out, had no answer, or returned poisoned NXDOMAIN — fallback to public resolvers
    pub_resolver = dns.resolver.Resolver(configure=False)
    pub_resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    pub_resolver.timeout = 0.6
    pub_resolver.lifetime = 1.5
    pub_ips, nx = _collect_ips_from_resolver(pub_resolver)
    if pub_ips:
        return pub_ips
    if nx:
        return []

    try:
        infos = socket.getaddrinfo(srv, None)
        fallback_ips = {
            str(sockaddr[0]).split("%", 1)[0]
            for _f, _t, _p, _c, sockaddr in infos
            if _is_ip_address(str(sockaddr[0]).split("%", 1)[0])
        }
        return sorted(fallback_ips)
    except (socket.gaierror, OSError):
        return []


def resolve_vpn_ips(raw_servers: list[str] | None) -> list[str]:
    """Resolve VPN server entries (IPs, CIDRs, or hostnames) into deduplicated IP/CIDR strings."""
    resolved: set[str] = set()
    hostnames: list[str] = []
    seen_hosts: set[str] = set()
    for raw in raw_servers or []:
        srv = raw.strip()
        if not srv:
            continue
        unbracketed = srv.strip("[]")
        try:
            ipaddress.ip_address(unbracketed)
            resolved.add(unbracketed)
            continue
        except ValueError:
            pass
        if "/" in srv:
            host_part, prefix_part = srv.split("/", 1)
            cidr_cand = f"{host_part.strip('[]')}/{prefix_part}"
            try:
                ipaddress.ip_network(cidr_cand, strict=False)
                resolved.add(cidr_cand)
                continue
            except ValueError:
                pass
        key = unbracketed.lower()
        if key not in seen_hosts:
            seen_hosts.add(key)
            hostnames.append(unbracketed)

    if not hostnames:
        return sorted(resolved)

    now = time.monotonic()
    to_resolve: list[str] = []
    with _VPN_DNS_LOCK:
        for host in hostnames:
            cached = _VPN_DNS_CACHE.get(host.lower())
            if cached is not None and cached[1] > now:
                resolved.update(cached[0])
            else:
                to_resolve.append(host)

    if to_resolve:
        if len(to_resolve) == 1:
            results = [_resolve_single_hostname(to_resolve[0])]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(to_resolve))) as pool:
                results = list(pool.map(_resolve_single_hostname, to_resolve))
        done_now = time.monotonic()
        with _VPN_DNS_LOCK:
            if len(_VPN_DNS_CACHE) > 256:
                _VPN_DNS_CACHE.clear()
            for host, ips in zip(to_resolve, results):
                ttl = 300.0 if ips else 10.0
                _VPN_DNS_CACHE[host.lower()] = (list(ips), done_now + ttl)
                resolved.update(ips)

    return sorted(resolved)


_BUILTIN_LUA_BLOBS: frozenset[str] = frozenset(
    {"fake_default_tls", "fake_default_quic", "fake_default_http", "fake_default_udp"}
)


def _blob_is_available(name: str, bin_dir: str | Path | None = None) -> bool:
    if name.lower().startswith("0x") or name in _BUILTIN_LUA_BLOBS:
        return True
    spec = KNOWN_BLOBS.get(name)
    if not spec:
        return False
    if spec.startswith("0x"):
        return True
    if bin_dir is None:
        return True
    return (Path(bin_dir) / spec.lstrip("@")).is_file()


def sanitize_second_layer_args(
    args_template: Iterable[str],
    *,
    protocol: Protocol = Protocol.TLS,
    bin_dir: str | Path | None = None,
) -> list[str]:
    """Validate 2nd-layer/router blob references against KNOWN_BLOBS and real files, falling back only when missing."""
    default_blob = "quic_google" if protocol == Protocol.QUIC else "fake_default_tls"

    def _replace_ref(match: re.Match[str]) -> str:
        full = match.group(0)
        key = match.group(0).split("=", 1)[0]
        val = match.group(1)
        if _blob_is_available(val, bin_dir=bin_dir):
            return full
        if key == "seqovl_pattern":
            return f"{key}=0x00"
        return f"{key}={default_blob}"

    return [_BLOB_REF_RE.sub(_replace_ref, tok) for tok in args_template]


def build_second_layer_windivert_filter(
    dst_ip: str,
    port_start: int = 62000,
    port_end: int = 62999,
) -> str:
    """Build WinDivert raw filter capturing outbound+inbound TCP for dst_ip within [port_start, port_end] (so ip_autottl learns SYN-ACK TTL)."""
    clean_ip = (dst_ip or "").strip().strip("[]")
    is_v6 = ":" in clean_ip
    p1 = int(port_start)
    p2 = int(port_end)
    dst_expr = f"ipv6.DstAddr == {clean_ip}" if is_v6 else f"ip.DstAddr == {clean_ip}"
    src_expr = f"ipv6.SrcAddr == {clean_ip}" if is_v6 else f"ip.SrcAddr == {clean_ip}"
    return (
        f"(outbound and tcp and tcp.SrcPort >= {p1} and tcp.SrcPort <= {p2} and {dst_expr}) "
        f"or (inbound and tcp and tcp.DstPort >= {p1} and tcp.DstPort <= {p2} and {src_expr})"
    )


def build_main_tcp_windivert_filter(
    tcp_ports: Iterable[int] = (80, 443, 2053, 2083, 2087, 2096, 5222, 8443),
    *,
    include_in: bool = True,
    exclude_port_start: int = 62000,
    exclude_port_end: int = 62999,
    exclude_ips: Iterable[str] | None = None,
) -> str:
    """Build main winws2-tcp WinDivert filter ignoring probe SrcPort window and VPN server IPs."""
    ports = sorted({int(p) for p in tcp_ports if 1 <= int(p) <= 65535})
    out_ports = " or ".join(f"tcp.DstPort == {p}" for p in ports)
    out_part = (
        f"(outbound and tcp and ({out_ports}) "
        f"and (tcp.SrcPort < {int(exclude_port_start)} or tcp.SrcPort > {int(exclude_port_end)}))"
    )
    if include_in:
        in_port_tuple = tuple(int(p) for p in tcp_ports if int(p) != 25565) or (80, 443)
        in_ports = " or ".join(f"tcp.SrcPort == {p}" for p in in_port_tuple)
        in_part = (
            f"(inbound and tcp and ({in_ports}) "
            f"and (tcp.DstPort < {int(exclude_port_start)} or tcp.DstPort > {int(exclude_port_end)}))"
        )
        base_filter = f"{out_part} or {in_part}"
    else:
        base_filter = out_part

    v4_ips: list[str] = []
    v6_ips: list[str] = []
    for raw_ip in sorted({str(x or "").strip().strip("[]") for x in (exclude_ips or ()) if x}):
        if not raw_ip or "/" in raw_ip:
            continue
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            continue
        if addr.version == 4 and len(v4_ips) < 64:
            v4_ips.append(str(addr))
        elif addr.version == 6 and len(v6_ips) < 16:
            v6_ips.append(str(addr))
    ip_clauses: list[str] = []
    if v4_ips:
        ip_clauses.append("(not ip or (" + " and ".join(f"remoteAddr != {ip}" for ip in v4_ips) + "))")
    if v6_ips:
        ip_clauses.append("(not ipv6 or (" + " and ".join(f"remoteAddr != {ip}" for ip in v6_ips) + "))")
    if ip_clauses:
        return f"({base_filter}) and " + " and ".join(ip_clauses)
    return base_filter


def write_probe_dispatcher_lua(configs_dir: str | Path) -> Path:
    """Write compact Lua dispatcher mapping probe SrcPort -> :strategy=N (keeping syn_only on pure SYN)."""
    cfg_dir = Path(configs_dir)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    lua_path = cfg_dir / "netdoctor_probe_dispatch.lua"
    script = """-- Auto-generated SrcPort -> strategy dispatcher for isolated 2nd-layer probing
function netdoctor_port_dispatch(ctx, desync)
\torchestrate(ctx, desync)
\tif not desync.dis or not desync.dis.tcp then
\t\tplan_clear(desync)
\t\treturn VERDICT_PASS
\tend
\tlocal is_empty = (desync.l7payload == "empty")
\tlocal is_pure_syn = (bitand(desync.dis.tcp.th_flags or 0, (TH_SYN or 2) + (TH_ACK or 16)) == (TH_SYN or 2))
\tif is_empty and not is_pure_syn then
\t\tplan_clear(desync)
\t\treturn VERDICT_PASS
\tend
\tlocal sport = tonumber(desync.dis.tcp.th_sport) or 0
\tlocal target_strat = nil
\tlocal raw_map = desync.arg and desync.arg.map or ""
\tfor pair in string.gmatch(raw_map, "([^,;]+)") do
\t\tlocal p_str, s_str = string.match(pair, "^(%d+)[=%-](%d+)$")
\t\tif p_str and tonumber(p_str) == sport then
\t\t\ttarget_strat = tonumber(s_str)
\t\t\tbreak
\t\tend
\tend
\tif not target_strat then
\t\tplan_clear(desync)
\t\treturn VERDICT_PASS
\tend
\tlocal verdict = VERDICT_PASS
\twhile true do
\t\tlocal instance = plan_instance_pop(desync)
\t\tif not instance then break end
\t\tif instance.arg.strategy and tonumber(instance.arg.strategy) == target_strat then
\t\t\tlocal syn_only = (instance.arg.syn_only == "1")
\t\t\tif (is_empty and syn_only) or (not is_empty and not syn_only) then
\t\t\t\tverdict = plan_instance_execute(desync, verdict, instance)
\t\t\tend
\t\tend
\tend
\treturn verdict
end
"""
    _write_text_if_changed(lua_path, script)
    return lua_path


def is_cdn_safe_default_strategy(strat: Strategy) -> bool:
    """Return True for pure in-order multisplit TLS strategies safe as slot-1 default on strict CDNs."""
    if strat.protocol != Protocol.TLS or not strat.args_template:
        return False
    joined = " ".join(strat.args_template).lower()
    if "multisplit" not in joined:
        return False
    return not any(tok in joined for tok in ("fake:", "fakedsplit", "hostfakesplit", "multidisorder", "seqovl="))


def build_dpi_palette(
    strategies: dict[str, Strategy],
    *,
    isp_best_tls: str | None = None,
    start_index: int = 2,
) -> tuple[list[Strategy], dict[str, int]]:
    """Build deterministic decision-independent TLS DPI palette so winws2-tcp slots never shift on route updates."""
    palette_strats: list[Strategy] = []
    seen_sids: set[str] = set()

    def _add(strat: Strategy | None) -> None:
        if strat is None or strat.id in seen_sids or strat.protocol != Protocol.TLS:
            return
        if not strat.args_template or not all(t.startswith("--lua-desync=") for t in strat.args_template):
            return
        seen_sids.add(strat.id)
        palette_strats.append(strat)

    if start_index == 1:
        isp_strat = strategies.get(isp_best_tls) if isp_best_tls else None
        if isp_strat is not None and is_cdn_safe_default_strategy(isp_strat):
            _add(isp_strat)
        else:
            cdn_safe = [s for s in strategies.values() if is_cdn_safe_default_strategy(s)]
            if cdn_safe:
                cdn_safe.sort(key=lambda s: (s.tier, 0 if "midsld" in " ".join(s.args_template).lower() else 1, s.id))
                _add(cdn_safe[0])
            _add(isp_strat)
    elif isp_best_tls and isp_best_tls in strategies:
        _add(strategies[isp_best_tls])
    for s in sorted(strategies.values(), key=lambda x: (x.tier, x.id)):
        _add(s)

    palette_index: dict[str, int] = {s.id: idx for idx, s in enumerate(palette_strats, start=start_index)}
    return palette_strats, palette_index


def write_netdoctor_router_lua(
    configs_dir: str | Path,
    routes_tsv: Path,
    routes_ver: Path,
    *,
    bin_dir: str | Path = "bin",
) -> Path:
    """Write zero-restart O(1) Lua router reading dpi_routes.ver + dpi_routes.tsv on change."""
    cfg_dir = Path(configs_dir)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    lua_path = cfg_dir / "netdoctor_router.lua"
    bin_path = Path(bin_dir)
    safe_tsv = to_cygwin_safe_path(routes_tsv, base_dir=bin_path)
    safe_ver = to_cygwin_safe_path(routes_ver, base_dir=bin_path)
    tsv_escaped = safe_tsv.replace("\r", "").replace("\n", "").replace("\\", "\\\\").replace('"', '\\"')
    ver_escaped = safe_ver.replace("\r", "").replace("\n", "").replace("\\", "\\\\").replace('"', '\\"')
    script = f"""-- Auto-generated zero-restart domain -> strategy router
local _ROUTES_TSV = "{tsv_escaped}"
local _ROUTES_VER = "{ver_escaped}"
local _NETDOCTOR_ROUTES = {{}}
local _NETDOCTOR_VER = ""
local _NETDOCTOR_LAST_CHECK = 0
local _NETDOCTOR_LAST_ERR = ""

local function _router_log(msg)
\tif io and io.stderr then
\t\tio.stderr:write("netdoctor_router: " .. tostring(msg) .. "\\n")
\t\tio.stderr:flush()
\tend
end

local function _log_err_once(err_msg)
\tif _NETDOCTOR_LAST_ERR ~= err_msg then
\t\t_NETDOCTOR_LAST_ERR = err_msg
\t\t_router_log(err_msg)
\tend
end

local function _reload_routes_if_needed(force)
\tlocal now = os.time()
\tif not force and (now - _NETDOCTOR_LAST_CHECK) < 1 then
\t\treturn
\tend
\t_NETDOCTOR_LAST_CHECK = now
\tlocal vf, verr = io.open(_ROUTES_VER, "r")
\tif not vf then
\t\t_log_err_once("ERROR opening ver '" .. _ROUTES_VER .. "': " .. tostring(verr))
\t\treturn
\tend
\tlocal ver = (vf:read("*l") or ""):gsub("\\r+$", "")
\tvf:close()
\tif ver == "" or ver == _NETDOCTOR_VER then
\t\treturn
\tend
\tlocal tf, terr = io.open(_ROUTES_TSV, "r")
\tif not tf then
\t\t_log_err_once("ERROR opening tsv '" .. _ROUTES_TSV .. "': " .. tostring(terr))
\t\treturn
\tend
\tlocal fresh = {{}}
\tlocal cnt = 0
\tfor line in tf:lines() do
\t\tlocal clean = line:gsub("\\r+$", "")
\t\tlocal dom, sid = string.match(clean, "^([^\\t]+)\\t(%d+)%s*$")
\t\tif dom and sid then
\t\t\tfresh[string.lower(dom)] = tonumber(sid)
\t\t\tcnt = cnt + 1
\t\tend
\tend
\ttf:close()
\tlocal first_load = (_NETDOCTOR_VER == "")
\t_NETDOCTOR_ROUTES = fresh
\t_NETDOCTOR_VER = ver
\t_NETDOCTOR_LAST_ERR = ""
\t_router_log((first_load and "loaded " or "reloaded ") .. tostring(cnt) .. " routes (ver=" .. ver .. ") from " .. _ROUTES_TSV)
end

local function _lookup_route(host)
\tif not host or host == "" then return nil end
\tlocal cur = string.lower(host)
\twhile cur and cur ~= "" do
\t\tlocal sid = _NETDOCTOR_ROUTES[cur]
\t\tif sid ~= nil then return sid end
\t\tlocal dot = string.find(cur, ".", 1, true)
\t\tif not dot then break end
\t\tcur = string.sub(cur, dot + 1)
\tend
\treturn nil
end

_reload_routes_if_needed(true)

function netdoctor_router(ctx, desync)
\torchestrate(ctx, desync)
\tif desync.dis and desync.dis.tcp then
\t\tlocal sp = tonumber(desync.dis.tcp.th_sport) or 0
\t\tlocal dp = tonumber(desync.dis.tcp.th_dport) or 0
\t\tif (sp >= 62000 and sp <= 62999) or (dp >= 62000 and dp <= 62999) then
\t\t\tplan_clear(desync)
\t\t\treturn VERDICT_PASS
\t\tend
\tend
\t_reload_routes_if_needed(false)
\tlocal host = desync.track and desync.track.hostname or nil
\tlocal chosen = _lookup_route(host)
\tif chosen == 0 then
\t\tplan_clear(desync)
\t\treturn VERDICT_PASS
\tend
\tif not chosen then
\t\tif not desync.track then
\t\t\tplan_clear(desync)
\t\t\treturn VERDICT_PASS
\t\tend
\t\tlocal hrec = automate_host_record(desync)
\t\tif not hrec then
\t\t\tplan_clear(desync)
\t\t\treturn VERDICT_PASS
\t\tend
\t\tif not hrec.nstrategy then hrec.nstrategy = 1 end
\t\tlocal crec = automate_conn_record(desync)
\t\tif crec and automate_failure_check(desync, hrec, crec) then
\t\t\tlocal max_s = tonumber(desync.arg and desync.arg.max_strategy) or 1
\t\t\tif max_s > 0 then
\t\t\t\threc.nstrategy = (hrec.nstrategy % max_s) + 1
\t\t\tend
\t\tend
\t\tchosen = hrec.nstrategy
\tend
\tlocal verdict = VERDICT_PASS
\twhile true do
\t\tlocal instance = plan_instance_pop(desync)
\t\tif not instance then break end
\t\tif instance.arg.strategy and tonumber(instance.arg.strategy) == chosen then
\t\t\tverdict = plan_instance_execute(desync, verdict, instance)
\t\tend
\tend
\treturn verdict
end
"""
    _write_text_if_changed(lua_path, script)
    return lua_path


_DPI_ROUTE_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$")


def _sanitize_dpi_route_domain(raw: Any) -> str | None:
    """Strictly validate a domain key before writing to dpi_routes.tsv (blocks tabs, CR/LF, spaces, NUL)."""
    if not isinstance(raw, str):
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    clean = raw.lower()
    if not clean or ".." in clean or clean.startswith(".") or clean.endswith("."):
        return None
    if not _DPI_ROUTE_DOMAIN_RE.fullmatch(clean):
        return None
    return clean


def update_dpi_routes_atomic(
    configs_dir: str | Path,
    routes: dict[str, int],
    *,
    stage_dir: Path | None = None,
) -> tuple[Path, Path, str]:
    """Atomically write LF-only ASCII dpi_routes.tsv and dpi_routes.ver (and staged ASCII copies) via os.replace."""
    cfg_dir = Path(configs_dir)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    tsv_path = cfg_dir / "dpi_routes.tsv"
    ver_path = cfg_dir / "dpi_routes.ver"

    sanitized: list[tuple[str, int]] = []
    for dom, idx in sorted(routes.items(), key=lambda kv: str(kv[0])):
        safe_dom = _sanitize_dpi_route_domain(dom)
        if safe_dom is None:
            logger.warning("Skipping invalid dpi_routes.tsv domain entry: %r", dom)
            continue
        if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0:
            logger.warning("Skipping invalid dpi_routes.tsv slot for %r: %r", safe_dom, idx)
            continue
        sanitized.append((safe_dom, idx))

    lines = [f"{dom}\t{idx}" for dom, idx in sanitized]
    tsv_body = ("\n".join(lines) + "\n") if lines else ""
    # Write raw LF bytes so Cygwin Lua io.open never sees trailing CR on Windows.
    tsv_bytes = tsv_body.encode("ascii", errors="ignore")
    if tsv_path.is_file() and ver_path.is_file():
        try:
            if hashlib.sha256(tsv_path.read_bytes()).digest() == hashlib.sha256(tsv_bytes).digest():
                existing_ver_bytes = ver_path.read_bytes()
                existing_ver = existing_ver_bytes.decode("ascii", errors="ignore").strip()
                if existing_ver:
                    # Strictly sync staged .tsv before staged .ver when path is non-ASCII/has spaces.
                    _sync_staged_ascii_copy_atomic(tsv_path, tsv_bytes, stage_dir=stage_dir)
                    _sync_staged_ascii_copy_atomic(ver_path, existing_ver_bytes, stage_dir=stage_dir)
                    return tsv_path, ver_path, existing_ver
        except OSError:
            pass
    version_token = f"{time.time_ns()}_{os.urandom(4).hex()}"
    ver_bytes = (version_token + "\n").encode("ascii", errors="ignore")

    _write_bytes_atomic(tsv_path, tsv_bytes)
    _sync_staged_ascii_copy_atomic(tsv_path, tsv_bytes, stage_dir=stage_dir)
    _write_bytes_atomic(ver_path, ver_bytes)
    _sync_staged_ascii_copy_atomic(ver_path, ver_bytes, stage_dir=stage_dir)
    return tsv_path, ver_path, version_token


def bump_dpi_routes_ver_atomic(
    configs_dir: str | Path,
    *,
    stage_dir: Path | None = None,
) -> str | None:
    """Atomically bump dpi_routes.ver (and staged ASCII copies) if dpi_routes.tsv exists."""
    cfg_dir = Path(configs_dir)
    tsv_path = cfg_dir / "dpi_routes.tsv"
    if not tsv_path.is_file():
        return None
    ver_path = cfg_dir / "dpi_routes.ver"
    version_token = f"{time.time_ns()}_{os.urandom(4).hex()}"
    ver_bytes = (version_token + "\n").encode("ascii", errors="ignore")
    try:
        tsv_bytes = tsv_path.read_bytes()
    except OSError:
        tsv_bytes = None
    # Strictly sync staged .tsv before staged .ver when path is non-ASCII/has spaces.
    if tsv_bytes is not None:
        _sync_staged_ascii_copy_atomic(tsv_path, tsv_bytes, stage_dir=stage_dir)
    _write_bytes_atomic(ver_path, ver_bytes)
    _sync_staged_ascii_copy_atomic(ver_path, ver_bytes, stage_dir=stage_dir)
    return version_token


def build_dpi_routes_and_palette(
    decisions: list[Decision],
    strategies: dict[str, Strategy],
    *,
    isp_best_tls: str | None = None,
    default_on_dpi: bool = False,
    exclude_domains: list[str] | None = None,
    dns_infra_domains: list[str] | None = None,
    bundle_pass_domains: list[str] | None = None,
    bundle_dpi_domains: list[str] | None = None,
    vpn_server_hosts: list[str] | None = None,
    existing_palette_index: dict[str, int] | None = None,
    is_vpn_first: bool = False,
    country_cc: str | None = None,
    geo_services_mode: str = "auto_region",
) -> tuple[list[Strategy], dict[str, int], dict[str, int], int]:
    """Single source of truth for winws2 TCP palette slots and `dpi_routes.tsv` map."""
    start_index = 1 if default_on_dpi else 2
    palette_strats, palette_index = build_dpi_palette(
        strategies,
        isp_best_tls=isp_best_tls,
        start_index=start_index,
    )
    if existing_palette_index and min(existing_palette_index.values(), default=0) == start_index:
        valid_existing = {
            sid: slot for sid, slot in existing_palette_index.items() if sid in palette_index and slot >= start_index
        }
        if valid_existing:
            palette_index = dict(valid_existing)
            # Keep already-running slots stable; only add new strategies without colliding.
            used_slots = set(palette_index.values())
            for sid, slot in build_dpi_palette(strategies, isp_best_tls=isp_best_tls, start_index=start_index)[1].items():
                if sid not in palette_index and slot not in used_slots:
                    palette_index[sid] = slot
                    used_slots.add(slot)

    bundle_dpi_low = {
        (dom or "").strip().lower()
        for dom in (bundle_dpi_domains or ())
        if dom and dom.strip()
    }

    def _is_stale_failed_dpi(d: Decision) -> bool:
        if d.layer != "dpi" or getattr(d, "pinned", False) or int(getattr(d, "consecutive_fails", 0) or 0) <= 0:
            return False
        updated_dt = parse_iso_utc(d.updated_at)
        return updated_dt is None or (datetime.now(timezone.utc) - updated_dt).total_seconds() >= d.ttl_sec

    eff_geo_mode_dpi = str(geo_services_mode or "auto_region").strip().lower()
    geo_vpn_excl: set[str] = set()
    if is_vpn_first and eff_geo_mode_dpi != "direct":
        geo_vpn_excl = {
            _norm_domain(d)
            for d in get_geo_vpn_domains(
                country_cc=country_cc,
                ignore_country=(eff_geo_mode_dpi == "always_vpn"),
            )
            if _norm_domain(d)
        }
    pinned_direct_or_dpi_doms: set[str] = {
        _norm_domain(d.domain)
        for d in decisions
        if d.status in ("active", "offloaded")
        and d.protocol != Protocol.QUIC
        and d.layer in ("dpi", "direct")
        and bool(getattr(d, "pinned", False))
        and _norm_domain(d.domain)
    }

    def _is_geo_vpn_unpinned(dom: str) -> bool:
        d_low = _norm_domain(dom)
        if not d_low or not geo_vpn_excl:
            return False
        if not any(d_low == gv or d_low.endswith("." + gv) for gv in geo_vpn_excl):
            return False
        return not any(d_low == pd or d_low.endswith("." + pd) for pd in pinned_direct_or_dpi_doms)

    dpi_explicit_low = {
        (d.domain or "").strip().lower()
        for d in decisions
        if d.layer == "dpi"
        and d.protocol != Protocol.QUIC
        and d.status in ("active", "offloaded")
        and d.domain
        and not _is_stale_failed_dpi(d)
        and not _is_geo_vpn_unpinned(d.domain)
    }
    vpn_cluster_doms: set[str] = set()
    for d in decisions:
        dom = (d.domain or "").strip().lower()
        if d.layer == "vpn" and d.protocol != Protocol.QUIC and d.status in ("active", "offloaded") and dom:
            vpn_cluster_doms.add(dom)
    # Never strip explicit DPI or direct_dpi bundle domains from dpi_routes.tsv.
    vpn_cluster_doms -= (bundle_dpi_low | dpi_explicit_low)

    def _is_vpn_dom(dom: str) -> bool:
        return dom in vpn_cluster_doms or _is_geo_vpn_unpinned(dom)

    default_dpi_idx = next(iter(palette_index.values()), start_index)
    routes: dict[str, int] = {}
    explicit_pass_doms: set[str] = set()
    pinned_dpi_doms: set[str] = set()
    targeted_demotion_doms: set[str] = set()
    stale_dpi_primary_doms: set[str] = set()
    for d in decisions:
        dom = (d.domain or "").strip().lower()
        if not dom or _is_vpn_dom(dom):
            continue
        if d.layer == "dpi" and d.status in ("active", "offloaded") and not _is_stale_failed_dpi(d):
            if d.protocol == Protocol.QUIC:
                continue
            # Degrade deleted/obsolete strategy_id from old SQLite DBs to default_dpi_idx instead of dropping the domain.
            routes[dom] = palette_index[d.strategy_id] if d.strategy_id in palette_index else default_dpi_idx
            if bool(getattr(d, "pinned", False)):
                pinned_dpi_doms.add(dom)
            if _is_targeted_auto_demotion(d):
                targeted_demotion_doms.add(dom)
            else:
                targeted_demotion_doms.discard(dom)
        elif d.layer == "dpi" and d.status in ("active", "offloaded") and _is_stale_failed_dpi(d) and is_dpi_primary_domain(dom):
            stale_dpi_primary_doms.add(dom)
        elif d.layer in ("direct", "dns") and d.status in ("active", "offloaded"):
            if d.layer == "direct" and not getattr(d, "pinned", False) and is_dpi_primary_domain(dom):
                continue
            routes[dom] = 0
            explicit_pass_doms.add(dom)
            targeted_demotion_doms.discard(dom)
    for raw_srv in vpn_server_hosts or ():
        srv_clean = (raw_srv or "").strip().lower()
        if srv_clean and "." in srv_clean and "/" not in srv_clean and not _is_ip_address(srv_clean):
            routes[srv_clean] = 0
    excl_low = {d.strip().lower() for d in (exclude_domains or ()) if d and d.strip()}
    for dom in exclude_domains or ():
        d_clean = (dom or "").strip().lower()
        if d_clean and not _is_vpn_dom(d_clean):
            routes.setdefault(d_clean, 0)
    for dom in dns_infra_domains or ():
        d_clean = (dom or "").strip().lower()
        if d_clean and not _is_vpn_dom(d_clean):
            routes.setdefault(d_clean, 0)
    game_cdn_pass_set = {d.strip().lower().lstrip(".") for d in GAME_DOWNLOAD_CDN_DOMAINS if d}
    for dom in bundle_pass_domains or ():
        b_dom = (dom or "").strip().lower()
        if not b_dom or _is_vpn_dom(b_dom):
            continue
        if b_dom in game_cdn_pass_set:
            has_pinned_sub = False
            for r_dom, r_sid in list(routes.items()):
                if (r_dom == b_dom or r_dom.endswith("." + b_dom)) and r_sid > 0:
                    if r_dom in pinned_dpi_doms:
                        has_pinned_sub = True
                    else:
                        routes[r_dom] = 0
                        explicit_pass_doms.add(r_dom)
            if not has_pinned_sub:
                routes[b_dom] = 0
            explicit_pass_doms.add(b_dom)
            continue
        if any((r_dom == b_dom or r_dom.endswith("." + b_dom)) and r_sid > 0 for r_dom, r_sid in routes.items()):
            continue
        routes.setdefault(b_dom, 0)
    for dom in stale_dpi_primary_doms:
        if dom and not _is_vpn_dom(dom) and dom not in explicit_pass_doms:
            routes.setdefault(dom, default_dpi_idx)
    for dom in bundle_dpi_domains or ():
        d_clean = (dom or "").strip().lower()
        if d_clean and not _is_vpn_dom(d_clean) and d_clean not in explicit_pass_doms:
            routes.setdefault(d_clean, default_dpi_idx)
    if default_on_dpi:
        for ru_dom in get_ru_direct_domains():
            r_clean = (ru_dom or "").strip().lower()
            if not r_clean or _is_vpn_dom(r_clean):
                continue
            if any((r_dom == r_clean or r_dom.endswith("." + r_clean)) and r_sid > 0 for r_dom, r_sid in routes.items()):
                continue
            routes.setdefault(r_clean, 0)
    for dom, sid in list(routes.items()):
        if sid > 0 and dom not in targeted_demotion_doms:
            for comp_dom in get_companion_domains(dom):
                if (
                    not _is_vpn_dom(comp_dom)
                    and comp_dom not in explicit_pass_doms
                    and routes.get(comp_dom, 0) == 0
                    and comp_dom not in excl_low
                ):
                    routes[comp_dom] = sid
    for _cl in load_service_catalog().get("clusters") or ():
        if not _cl.get("atomic_cluster"):
            continue
        _primaries = [str(d).strip().lower() for d in (_cl.get("domains") or ()) if str(d).strip()]
        _members = tuple(
            dict.fromkeys(
                str(d).strip().lower()
                for d in (*(_cl.get("domains") or ()), *(_cl.get("companion_domains") or ()))
                if str(d).strip()
            )
        )
        if not _members:
            continue
        _lead_dom = (
            next(
                (
                    d
                    for d in _primaries
                    if d in pinned_dpi_doms and routes.get(d, 0) > 0
                ),
                None,
            )
            or next(
                (
                    d
                    for d in _members
                    if d in pinned_dpi_doms and routes.get(d, 0) > 0
                ),
                None,
            )
            or next(
                (
                    d
                    for d in _primaries
                    if routes.get(d, 0) > 0 and d not in targeted_demotion_doms
                ),
                None,
            )
            or next(
                (
                    d
                    for d in _members
                    if routes.get(d, 0) > 0 and d not in targeted_demotion_doms
                ),
                None,
            )
            or next(
                (
                    d
                    for d in _members
                    if routes.get(d, 0) > 0
                ),
                None,
            )
        )
        if not _lead_dom:
            continue
        _lead_sid = routes[_lead_dom]
        _member_set = set(_members)
        for _m in _members:
            if (
                _m == _lead_dom
                or _is_vpn_dom(_m)
                or _m in explicit_pass_doms
                or _m in excl_low
                or _m in pinned_dpi_doms
            ):
                continue
            routes[_m] = _lead_sid
        for _r_dom, _r_sid in list(routes.items()):
            if (
                _r_sid <= 0
                or _r_dom in _member_set
                or _r_dom in pinned_dpi_doms
                or _r_dom in explicit_pass_doms
                or _r_dom in excl_low
                or _is_vpn_dom(_r_dom)
            ):
                continue
            if any(_r_dom.endswith("." + _m) for _m in _members):
                routes[_r_dom] = _lead_sid
    return palette_strats, palette_index, routes, start_index


def generate_winws2_tcp_config(
    decisions: list[Decision],
    strategies: dict[str, Strategy],
    lists_dir: str | Path,
    *,
    configs_dir: str | Path | None = None,
    vpn_server_ips: list[str] | None = None,
    iface: int | None = None,
    exclude_domains: list[str] | None = None,
    enable_telegram_ipset: bool = True,
    isp_best_tls: str | None = None,
    bundle_pass_domains: list[str] | None = None,
    bundle_dpi_domains: list[str] | None = None,
    bin_dir: str | Path = "bin",
    dns_infra_ips: list[str] | None = None,
    dns_infra_domains: list[str] | None = None,
    xray_config_path: str | Path | None = None,
    default_on_dpi: bool = False,
    is_vpn_first: bool = False,
    country_cc: str | None = None,
    geo_services_mode: str = "auto_region",
) -> tuple[list[str], dict[str, int], dict[str, int]]:
    """Generate zero-restart winws2-tcp args (TCP 80/443, Lua hot-reload router, no SrcPort 62000-62999)."""
    lists_path = Path(lists_dir)
    lists_path.mkdir(parents=True, exist_ok=True)
    cfg_dir = Path(configs_dir) if configs_dir is not None else (lists_path.parent / "configs")
    cfg_dir.mkdir(parents=True, exist_ok=True)
    bin_path = Path(bin_dir)

    eff_xray_path = Path(xray_config_path) if xray_config_path is not None else (cfg_dir / "xray.json")
    xray_hosts, xray_ips = extract_xray_server_targets(eff_xray_path)
    vpn_only_raw = [*(vpn_server_ips or []), *sorted(xray_hosts), *sorted(xray_ips)]

    palette_strats, palette_index, routes, _ = build_dpi_routes_and_palette(
        decisions,
        strategies,
        isp_best_tls=isp_best_tls,
        default_on_dpi=default_on_dpi,
        exclude_domains=exclude_domains,
        dns_infra_domains=dns_infra_domains,
        bundle_pass_domains=bundle_pass_domains,
        bundle_dpi_domains=bundle_dpi_domains,
        vpn_server_hosts=vpn_only_raw,
        is_vpn_first=is_vpn_first,
        country_cc=country_cc,
        geo_services_mode=geo_services_mode,
    )

    cf_ipset_path = next(
        (
            cand
            for cand in (lists_path / "zapret2" / "cloudflare-ipset.txt", lists_path / "cloudflare-ipset.txt")
            if cand.is_file() and cand.stat().st_size > 0
        ),
        None,
    )
    win_tcp_ports = (
        (80, 443, 2053, 2083, 2087, 2096, 5222, 8443, 25565)
        if cf_ipset_path is not None
        else (80, 443, 2053, 2083, 2087, 2096, 5222, 8443)
    )

    resolved_vpn_only_ips = resolve_vpn_ips(vpn_only_raw)
    tsv_path, ver_path, _ = update_dpi_routes_atomic(cfg_dir, routes)
    router_lua = write_netdoctor_router_lua(cfg_dir, tsv_path, ver_path, bin_dir=bin_path)
    tcp_filter_path = cfg_dir / "windivert_main_tcp.txt"
    _write_text_if_changed(
        tcp_filter_path,
        build_main_tcp_windivert_filter(tcp_ports=win_tcp_ports, exclude_ips=resolved_vpn_only_ips) + "\n",
    )

    combined_exclude_ips = [*vpn_only_raw, *(dns_infra_ips or [])]
    resolved_vpn_ips = resolve_vpn_ips(combined_exclude_ips)
    exclude_ipset_path = lists_path / "exclude_vpn_ips.txt"
    _write_text_if_changed(
        exclude_ipset_path,
        ("\n".join(resolved_vpn_ips) + "\n") if resolved_vpn_ips else "# No VPN server IPs configured\n",
    )

    args: list[str] = [
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
        "--lua-init=@lua/zapret-auto.lua",
        f"--lua-init=@{to_cygwin_safe_path(router_lua, base_dir=bin_path)}",
        "--ctrack-disable=0",
        "--ipcache-lifetime=8400",
        "--ipcache-hostname=1",
        f"--wf-raw-part=@{to_cygwin_safe_path(tcp_filter_path, base_dir=bin_path)}",
    ]
    if iface is not None:
        args.append(f"--wf-iface={iface}")

    args.extend(
        [
            "--filter-tcp=80,443,2053,2083,2087,2096,5222,8443",
            "--filter-l7=tls,http",
            "--payload=tls_client_hello,http_req",
        ]
    )
    if resolved_vpn_ips:
        args.append(f"--ipset-exclude={to_cygwin_safe_path(exclude_ipset_path, base_dir=bin_path)}")
    if default_on_dpi and palette_strats:
        max_strategy = len(palette_strats)
        args.append(f"--lua-desync=netdoctor_router:fails=2:time=60:retrans=2:nld=2:max_strategy={max_strategy}")
        for idx, strat in enumerate(palette_strats, start=1):
            safe_toks = sanitize_second_layer_args(strat.args_template, protocol=Protocol.TLS, bin_dir=bin_path)
            for tok in safe_toks:
                args.append(f"{tok}:strategy={idx}")
    else:
        max_strategy = 1 + len(palette_strats)
        args.append(f"--lua-desync=netdoctor_router:fails=2:time=60:retrans=2:nld=2:max_strategy={max_strategy}")
        args.append("--lua-desync=pass:strategy=1")
        for idx, strat in enumerate(palette_strats, start=2):
            safe_toks = sanitize_second_layer_args(strat.args_template, protocol=Protocol.TLS, bin_dir=bin_path)
            for tok in safe_toks:
                args.append(f"{tok}:strategy={idx}")

    if enable_telegram_ipset:
        tg_ipset_path = lists_path / "ipset-telegram.txt"
        if not tg_ipset_path.is_file() or tg_ipset_path.stat().st_size == 0:
            _write_text_if_changed(tg_ipset_path, "\n".join(TELEGRAM_CIDRS) + "\n")
        tg_args = [
            "--new",
            "--filter-tcp=80,443,5222",
            f"--ipset={to_cygwin_safe_path(tg_ipset_path, base_dir=bin_path)}",
        ]
        if resolved_vpn_ips:
            tg_args.append(f"--ipset-exclude={to_cygwin_safe_path(exclude_ipset_path, base_dir=bin_path)}")
        tg_args.extend(
            [
                "--payload=all",
                "--lua-desync=fake:blob=fake_default_tls:tcp_ack=-66000:tcp_ts_up:repeats=6",
                "--lua-desync=fakedsplit:pos=midsld:pattern=0x00:tcp_ack=-66000:tcp_ts_up:repeats=6",
            ]
        )
        args.extend(tg_args)

    if cf_ipset_path is not None:
        # Support raw non-443 Cloudflare Spectrum game TCP (e.g. Hypixel 25565) without VPN or global port capture
        args.extend(
            [
                "--new",
                "--filter-tcp=25565",
                f"--ipset={to_cygwin_safe_path(cf_ipset_path, base_dir=bin_path)}",
                *(
                    [f"--ipset-exclude={to_cygwin_safe_path(exclude_ipset_path, base_dir=bin_path)}"]
                    if resolved_vpn_ips
                    else []
                ),
                "--out-range=-d8",
                "--lua-desync=send:repeats=2",
                "--lua-desync=syndata:blob=tls_google",
                "--lua-desync=pktmod:tcp_flags_unset=ack",
            ]
        )

    blob_args = extract_blob_args(args, bin_dir=bin_dir)
    if blob_args:
        insert_idx = sum(1 for a in args if a.startswith("--lua-init="))
        args[insert_idx:insert_idx] = blob_args

    return args, palette_index, routes


def generate_winws2_udp_config(
    decisions: list[Decision],
    strategies: dict[str, Strategy],
    lists_dir: str | Path,
    *,
    vpn_server_ips: list[str] | None = None,
    iface: int | None = None,
    exclude_domains: list[str] | None = None,
    bin_dir: str | Path = "bin",
    dns_infra_ips: list[str] | None = None,
    enable_game_udp_first_packet: bool = False,
    configs_dir: str | Path | None = None,
    xray_config_path: str | Path | None = None,
) -> list[str]:
    """Generate isolated winws2-udp args (Discord voice + QUIC, plus optional first-packet-only game UDP)."""
    lists_path = Path(lists_dir)
    lists_path.mkdir(parents=True, exist_ok=True)
    cfg_dir = Path(configs_dir) if configs_dir is not None else (lists_path.parent / "configs")
    eff_xray_path = Path(xray_config_path) if xray_config_path is not None else (cfg_dir / "xray.json")
    xray_hosts, xray_ips = extract_xray_server_targets(eff_xray_path)

    combined_exclude_ips = [*(vpn_server_ips or []), *sorted(xray_hosts), *sorted(xray_ips), *(dns_infra_ips or [])]
    resolved_vpn_ips = sorted(set(resolve_vpn_ips(combined_exclude_ips)) | set(_WINWS2_UDP_LAN_EXCLUDE_CIDRS))
    exclude_ipset_path = lists_path / "exclude_vpn_ips.txt"
    _write_text_if_changed(
        exclude_ipset_path,
        "\n".join(resolved_vpn_ips) + "\n",
    )

    args: list[str] = [
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
        "--lua-init=@lua/zapret-auto.lua",
        "--ctrack-disable=0",
        "--ipcache-lifetime=8400",
        "--ipcache-hostname=1",
        "--wf-udp-out=443,1024-65535" if enable_game_udp_first_packet else "--wf-udp-out=443,19294-19344,50000-50100",
        "--wf-udp-in=19294-19344,50000-50100",
    ]
    if iface is not None:
        args.append(f"--wf-iface={iface}")

    excluded_set = {d.strip().lower() for d in (exclude_domains or ()) if d and d.strip()}
    quic_grouped: dict[str, list[str]] = {}
    for d in decisions:
        if d.protocol == Protocol.QUIC and d.layer == "dpi" and d.status in ("active", "offloaded") and d.strategy_id in strategies:
            dom = (d.domain or "").strip().lower()
            if dom and dom not in excluded_set:
                quic_grouped.setdefault(d.strategy_id, []).append(dom)

    profile_count = 0
    for sid, doms in sorted(quic_grouped.items()):
        strat = strategies[sid]
        if not strat.args_template:
            continue
        list_file = _safe_child_path(lists_path, f"{sid}_udp.txt", sid)
        if list_file is None:
            logger.warning("Skipping QUIC hostlist with unsafe strategy id: %r", sid)
            continue
        _write_text_if_changed(list_file, "\n".join(sorted(set(doms))) + "\n")
        if profile_count > 0:
            args.append("--new")
        args.extend(
            [
                "--filter-udp=443",
                "--filter-l7=quic",
                f"--hostlist={to_cygwin_safe_path(list_file, base_dir=Path(bin_dir))}",
            ]
        )
        if resolved_vpn_ips:
            args.append(f"--ipset-exclude={to_cygwin_safe_path(exclude_ipset_path, base_dir=Path(bin_dir))}")
        args.extend(sanitize_second_layer_args(strat.args_template, protocol=Protocol.QUIC, bin_dir=bin_dir))
        profile_count += 1

    exclude_arg = (
        f"--ipset-exclude={to_cygwin_safe_path(exclude_ipset_path, base_dir=Path(bin_dir))}"
        if resolved_vpn_ips
        else None
    )
    if profile_count > 0:
        args.append("--new")
    args.append("--filter-udp=19294-19344,50000-50100")
    args.append("--filter-l7=discord,stun")
    if exclude_arg:
        args.append(exclude_arg)
    args.extend(
        [
            "--out-range=-n4",
            "--in-range=-n2",
            "--payload=all",
            "--lua-desync=circular:fails=1:udp_out=3:udp_in=0",
            "--lua-desync=fake:blob=discord_active:repeats=6:strategy=1",
            "--lua-desync=fake:blob=discord_active:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:repeats=8:strategy=2",
            "--lua-desync=fake:blob=fake_default_quic:repeats=10:strategy=3",
            "--lua-desync=fake:blob=zero64:repeats=6:strategy=3",
            "--lua-desync=fake:blob=quic_google:ip_ttl=5:ip6_ttl=5:repeats=10:strategy=4",
            "--lua-desync=fake:blob=stun_pat:repeats=6:strategy=5",
            "--lua-desync=fake:blob=zero64:repeats=6:strategy=5",
            "--lua-desync=fake:blob=fake_default_quic:repeats=11:ip_autottl=2,3-20:ip6_autottl=2,3-20:strategy=6",
            "--lua-desync=pass:strategy=7",
        ]
    )

    if enable_game_udp_first_packet:
        game_ipset_path = _build_game_udp_ipset(lists_path, cfg_dir)
        args.append("--new")
        args.append(f"--filter-udp={_GAME_UDP_FILTER_PORTS}")
        args.append(f"--ipset={to_cygwin_safe_path(game_ipset_path, base_dir=Path(bin_dir))}")
        if exclude_arg:
            args.append(exclude_arg)
        args.extend(
            [
                "--out-range=-d1",
                "--payload=all",
                "--lua-desync=fake:blob=game_active:ip_ttl=5:ip6_ttl=5:repeats=4:payload=~empty,quic_initial,wireguard_initiation,dht,discord_ip_discovery,stun",
            ]
        )

    blob_args = extract_blob_args(args, bin_dir=bin_dir)
    if blob_args:
        insert_idx = sum(1 for a in args if a.startswith("--lua-init="))
        args[insert_idx:insert_idx] = blob_args
    return args


_AMNEZIAWG_KEYS = ("jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4")


def _resolve_host_ipv4(host: str) -> str | None:
    clean = (host or "").strip().strip("[]")
    if not clean:
        return None
    if _is_ip_address(clean):
        return clean
    try:
        infos = socket.getaddrinfo(clean, None, socket.AF_INET)
        for _fam, _tp, _pr, _cn, sockaddr in infos:
            ip_part = str(sockaddr[0]).split("%", 1)[0]
            if _is_ip_address(ip_part):
                return ip_part
    except (socket.gaierror, OSError):
        pass
    ips = resolve_vpn_ips([clean])
    v4 = [ip for ip in ips if ":" not in ip]
    return v4[0] if v4 else (ips[0] if ips else None)


def _build_singbox_dns_server_entry(
    tag: str,
    server: str,
    dns_type: str = "https",
    doh_path: str = "/dns-query",
    tls_sni: str | None = None,
    server_port: int | None = None,
) -> dict[str, Any]:
    if dns_type == "udp":
        return {
            "type": "udp",
            "tag": tag,
            "server": server,
            "server_port": int(server_port or 53),
        }
    entry: dict[str, Any] = {
        "type": "https",
        "tag": tag,
        "server": server,
        "server_port": int(server_port or 443),
        "path": doh_path or "/dns-query",
    }
    if server and not _is_ip_address(server):
        entry["domain_resolver"] = "dns-local"
    if tls_sni and not _is_ip_address(tls_sni):
        entry["tls"] = {"enabled": True, "server_name": tls_sni}
    return entry


def _build_wireguard_endpoint(
    raw_outbound: dict[str, Any],
    node: VpnNode,
    extended_core: bool,
    domain_resolver: str = "dns-local",
    valid_dns_tags: set[str] | None = None,
) -> dict[str, Any]:
    """Convert a legacy WireGuard/AmneziaWG outbound dict into sing-box 1.12+/1.14+ endpoint schema."""
    ob = dict(raw_outbound)
    raw_addr = ob.get("address") or ob.get("local_address") or ["10.8.1.2/32"]
    wg_address = [raw_addr] if isinstance(raw_addr, str) else list(raw_addr)
    if isinstance(ob.get("peers"), list) and ob["peers"]:
        peers: list[dict[str, Any]] = []
        needs_domain_resolver = False
        for peer in ob["peers"]:
            if not isinstance(peer, dict):
                continue
            p_copy = dict(peer)
            if not p_copy.get("allowed_ips"):
                p_copy["allowed_ips"] = ["0.0.0.0/0", "::/0"]
            addr = str(p_copy.get("address") or "").strip()
            if addr and not _is_ip_address(addr):
                needs_domain_resolver = True
            peers.append(p_copy)
        ep: dict[str, Any] = {
            "type": "wireguard",
            "tag": str(ob.get("tag") or node.tag),
            "address": wg_address,
            "private_key": str(ob.get("private_key") or ""),
            "peers": peers,
        }
    else:
        server = str(ob.get("server") or node.server or "").strip()
        port = int(ob.get("server_port") or node.server_port or 51820)
        peer_entry: dict[str, Any] = {
            "address": server,
            "port": port,
            "public_key": str(ob.get("peer_public_key") or ob.get("public_key") or ""),
            "allowed_ips": list(ob.get("allowed_ips") or ["0.0.0.0/0", "::/0"]),
        }
        if ob.get("reserved"):
            peer_entry["reserved"] = ob["reserved"]
        if ob.get("pre_shared_key"):
            peer_entry["pre_shared_key"] = ob["pre_shared_key"]
        ep = {
            "type": "wireguard",
            "tag": str(ob.get("tag") or node.tag),
            "address": wg_address,
            "private_key": str(ob.get("private_key") or ""),
            "peers": [peer_entry],
        }
        needs_domain_resolver = bool(server and not _is_ip_address(server))

    if ob.get("mtu"):
        ep["mtu"] = int(ob["mtu"])
    if ob.get("listen_port"):
        ep["listen_port"] = int(ob["listen_port"])
    if ob.get("domain_resolver"):
        raw_dr = ob["domain_resolver"]
        if valid_dns_tags is not None:
            dr_tag = raw_dr.get("server") if isinstance(raw_dr, dict) else raw_dr
            ep["domain_resolver"] = raw_dr if (isinstance(dr_tag, str) and dr_tag in valid_dns_tags) else domain_resolver
        else:
            ep["domain_resolver"] = raw_dr
    elif needs_domain_resolver:
        ep["domain_resolver"] = domain_resolver

    if extended_core:
        for awg_key in _AMNEZIAWG_KEYS:
            if awg_key in ob:
                ep[awg_key] = ob[awg_key]

    return ep


def _build_tailscale_endpoint(raw_outbound: dict[str, Any], node: VpnNode) -> dict[str, Any]:
    ep = dict(raw_outbound)
    ep["type"] = "tailscale"
    ep["tag"] = str(ep.get("tag") or node.tag)
    return ep


def _sanitize_tag_part(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", (value or "").strip()).strip("-")
    return cleaned or "default"


def _unique_tag(candidate: str, used_tags: set[str]) -> str:
    tag = candidate.strip() or "vpn-node"
    if tag not in used_tags:
        used_tags.add(tag)
        return tag
    suffix = 2
    while f"{tag}-{suffix}" in used_tags:
        suffix += 1
    unique = f"{tag}-{suffix}"
    used_tags.add(unique)
    return unique


# Games whose non-web sockets bypass TUN/VPN for zero-drop stability while port 80/443 mod/API traffic keeps DPI/VPN.
DEFAULT_GAME_PROCESSES: tuple[str, ...] = (
    # Sandbox / Survival / Co-op
    "javaw.exe",
    "java.exe",
    "Minecraft.exe",
    "Minecraft.Windows.exe",
    "RobloxPlayerBeta.exe",
    "RobloxStudioBeta.exe",
    "RustClient.exe",
    "DayZ_x64.exe",
    "Terraria.exe",
    "ShooterGame.exe",
    "ArkAscended.exe",
    "valheim.exe",
    "Palworld-Win64-Shipping.exe",
    "dontstarve_steam_x64.exe",
    "factorio.exe",
    "FactoryGameSteam-Win64-Shipping.exe",
    "FactoryGame-Win64-Shipping.exe",
    "ProjectZomboid64.exe",
    "7DaysToDie.exe",
    "VRising.exe",
    "enshrouded.exe",
    "ONCE_HUMAN.exe",
    "SCUM.exe",
    "Unturned.exe",
    "SoTGame.exe",
    "NMS.exe",
    "Lethal Company.exe",
    "Content Warning.exe",
    "Phasmophobia.exe",
    "Among Us.exe",
    "Goose Goose Duck.exe",
    "gmod.exe",
    "hl2.exe",
    "SonsOfTheForest.exe",
    "TheForest.exe",
    "Maine-Win64-Shipping.exe",
    "Astro-Win64-Shipping.exe",
    "FSD-Win64-Shipping.exe",
    "Risk of Rain 2.exe",
    "CoreKeeper.exe",
    "Stardew Valley.exe",
    "raft.exe",
    "Subnautica.exe",
    "Barotrauma.exe",
    "REPO.exe",
    "Schedule I.exe",
    "Peak.exe",
    # FPS / TPS / Tactical Shooters
    "cs2.exe",
    "csgo.exe",
    "VALORANT-Win64-Shipping.exe",
    "VALORANT.exe",
    "RiotClientServices.exe",
    "RainbowSix.exe",
    "RainbowSix_DX12.exe",
    "RainbowSix_Vulkan.exe",
    "RainbowSix_BE.exe",
    "BEService.exe",
    "BEService_x64.exe",
    "r5apex.exe",
    "r5apex_dx12.exe",
    "FortniteClient-Win64-Shipping.exe",
    "TslGame.exe",
    "cod.exe",
    "ModernWarfare.exe",
    "BlackOpsColdWar.exe",
    "Overwatch.exe",
    "tf_win64.exe",
    "tf.exe",
    "EscapeFromTarkov.exe",
    "EscapeFromTarkov_BE.exe",
    "UAGame.exe",
    "HuntGame.exe",
    "Discovery.exe",
    "helldivers2.exe",
    "bf2042.exe",
    "bfv.exe",
    "bf1.exe",
    "bf4.exe",
    "destiny2.exe",
    "Warframe.x64.exe",
    "HaloInfinite.exe",
    "Marvel-Win64-Shipping.exe",
    "DeltaForceClient-Win64-Shipping.exe",
    "SquadGame.exe",
    "HLL-Win64-Shipping.exe",
    "arma3_x64.exe",
    "arma3.exe",
    "ArmaReforgerSteam.exe",
    "InsurgencyClient-Win64-Shipping.exe",
    "ReadyOrNot-Win64-Shipping.exe",
    "payday2_win32_release.exe",
    "PAYDAY3Client-Win64-Shipping.exe",
    "left4dead2.exe",
    "KFGame.exe",
    "stalcraftw.exe",
    "enlisted.exe",
    "Crossout.exe",
    "GZWClientSteam-Win64-Shipping.exe",
    "Bodycam-Win64-Shipping.exe",
    "BattleBit.exe",
    "XDefiant.exe",
    "PortalWars-Win64-Shipping.exe",
    "Paladins.exe",
    "QuakeChampions.exe",
    "FragPunk.exe",
    "Strinova-Win64-Shipping.exe",
    "SCPSL.exe",
    "Splitgate2-Win64-Shipping.exe",
    "TheFirstDescendant-Win64-Shipping.exe",
    "Remnant2-Win64-Shipping.exe",
    "Back4Blood.exe",
    "wwzRetailEgs.exe",
    "Darktide.exe",
    "vermintide2_dx12.exe",
    # MOBA / Strategy
    "dota2.exe",
    "League of Legends.exe",
    "LeagueClient.exe",
    "LeagueClientUx.exe",
    "deadlock.exe",
    "Smite.exe",
    "Hemingway-Win64-Shipping.exe",
    "HeroesOfTheStorm_x64.exe",
    "SC2_x64.exe",
    "AoE2DE_s.exe",
    "RelicCardinal.exe",
    "CivilizationVI.exe",
    "CivilizationVI_DX12.exe",
    "hoi4.exe",
    "eu4.exe",
    "stellaris.exe",
    "ck3.exe",
    "RelicCoH3.exe",
    "Warhammer3.exe",
    "Warcraft III.exe",
    "AgeOfMythologyRetold_s.exe",
    "BeyondAllReason.exe",
    # MMORPG / ARPG / Gacha / Vehicles
    "Wow.exe",
    "WowClassic.exe",
    "ffxiv_dx11.exe",
    "eso64.exe",
    "Gw2-64.exe",
    "BlackDesert64.exe",
    "LOSTARK.exe",
    "NewWorld.exe",
    "TL.exe",
    "Albion-Online.exe",
    "RuneLite.exe",
    "rs2client.exe",
    "L2.exe",
    "archeage.exe",
    "PathOfExile.exe",
    "PathOfExileSteam.exe",
    "PathOfExile_x64.exe",
    "PathOfExile2.exe",
    "PathOfExile2Steam.exe",
    "Diablo IV.exe",
    "Diablo III64.exe",
    "Last Epoch.exe",
    "GenshinImpact.exe",
    "StarRail.exe",
    "ZenlessZoneZero.exe",
    "Client-Win64-Shipping.exe",
    "QRSL.exe",
    "aces.exe",
    "WorldOfTanks.exe",
    "WorldOfWarships64.exe",
    "exefile.exe",
    "StarCitizen.exe",
    "EliteDangerous64.exe",
    "MapleStory.exe",
    "metin2client.exe",
    "elementclient_64.exe",
    "Neverwinter.exe",
    "swtor.exe",
    "lotroclient64.exe",
    "DDOClient64.exe",
    # Open World / Sports / Racing / Fighting / Social / Card
    "GTA5.exe",
    "GTA5_Enhanced.exe",
    "FiveM_GTAProcess.exe",
    "FiveM_b2802_GTAProcess.exe",
    "FiveM_b2944_GTAProcess.exe",
    "FiveM_b3095_GTAProcess.exe",
    "ragemp_v.exe",
    "altv-client.exe",
    "RDR2.exe",
    "RocketLeague.exe",
    "FC24.exe",
    "FC25.exe",
    "FIFA23.exe",
    "NBA2K24.exe",
    "NBA2K25.exe",
    "ForzaHorizon5.exe",
    "acs.exe",
    "AC2-Win64-Shipping.exe",
    "BeamNG.drive.x64.exe",
    "eurotrucks2.exe",
    "amtrucks.exe",
    "SnowRunner.exe",
    "iRacingSim64DX11.exe",
    "DeadByDaylight-Win64-Shipping.exe",
    "FallGuys_client_game.exe",
    "PartyAnimals.exe",
    "MonsterHunterWorld.exe",
    "MonsterHunterRise.exe",
    "MonsterHunterWilds.exe",
    "eldenring.exe",
    "bg3.exe",
    "bg3_dx11.exe",
    "Warhammer 40000 Space Marine 2 - Retail.exe",
    "Chivalry2-Win64-Shipping.exe",
    "Mordhau-Win64-Shipping.exe",
    "ForHonor.exe",
    "NarakaBladepoint.exe",
    "Polaris-Win64-Shipping.exe",
    "StreetFighter6.exe",
    "MK12.exe",
    "Brawlhalla.exe",
    "Hearthstone.exe",
    "MTGA.exe",
    "masterduel.exe",
    "VRChat.exe",
    "RecRoom.exe",
    "PaliaClient-Win64-Shipping.exe",
    "Sky.exe",
)

_GAME_PROCESS_EXACT_LOW: frozenset[str] = frozenset(p.lower() for p in DEFAULT_GAME_PROCESSES)
_GAME_PROCESS_SUBSTR_HINTS: tuple[str, ...] = (
    "rainbowsix",
    "beservice",
    "battleye",
    "valorant",
    "riotclient",
    "cs2.exe",
    "csgo.exe",
    "r5apex",
    "fortnite",
    "tslgame",
    "tarkov",
    "overwatch",
    "helldivers",
    "warframe",
    "dota2",
    "deadlock",
    "destiny2",
    "eldenring",
    "rustclient",
    "pubg",
    "roblox",
    "minecraft",
)


def parse_process_list(raw: str | None) -> list[str]:
    """Parse a comma/newline/semicolon-separated process list into unique executable names."""
    if not raw:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for part in re.split(r"[,;\r\n]+", str(raw)):
        name = Path(part.strip().replace("\\", "/")).name.strip()
        low = name.lower()
        if name and low not in seen:
            seen.add(low)
            out.append(name)
    return out


def _get_bundle_game_processes_low() -> frozenset[str]:
    from netdoctor.core.bundles import load_bundles

    return frozenset(
        Path(str(p).strip().replace("\\", "/")).name.lower()
        for b in load_bundles()
        if b.category == "game"
        for p in b.processes
        if p
    )


def is_game_process(proc_name: str, extra_processes: Iterable[str] = ()) -> bool:
    """Return True if proc_name matches a known game/anti-cheat process or launcher."""
    low = Path((proc_name or "").strip().replace("\\", "/")).name.lower()
    if not low:
        return False
    if low in _GAME_PROCESS_EXACT_LOW or low in _get_bundle_game_processes_low():
        return True
    if any(low == str(p).strip().lower() for p in extra_processes if p):
        return True
    return any(hint in low for hint in _GAME_PROCESS_SUBSTR_HINTS)


def needs_xray_bridge(node: VpnNode | dict[str, Any]) -> bool:
    """Return True if a VLESS/Trojan node requires Xray-core sidecar bridging (Reality, xhttp/splithttp, or VLESS encryption)."""
    if isinstance(node, VpnNode):
        enabled = bool(getattr(node, "enabled", True))
        proto = str(node.protocol or "").strip().lower()
        ob = node.raw_outbound if isinstance(node.raw_outbound, dict) else {}
    elif isinstance(node, dict):
        enabled = bool(node.get("enabled", True))
        proto = str(node.get("protocol") or "").strip().lower()
        ob = node.get("raw_outbound") if isinstance(node.get("raw_outbound"), dict) else {}
    else:
        return False

    if not enabled or proto not in ("vless", "trojan") or is_placeholder_node(node):
        return False

    if proto == "vless":
        enc = str(ob.get("encryption") or "").strip().lower()
        if enc and enc != "none":
            return True

    tls = ob.get("tls")
    if isinstance(tls, dict):
        reality = tls.get("reality")
        if isinstance(reality, dict) and reality.get("enabled"):
            return True

    tr = ob.get("transport")
    if isinstance(tr, dict):
        tr_type = str(tr.get("type") or "").strip().lower()
        if tr_type in ("xhttp", "splithttp"):
            return True
    return False


def _deterministic_xray_port(
    sub_id: str,
    node_tag: str,
    *,
    base_port: int = 18100,
    span: int = 900,
) -> tuple[int, str]:
    """Return a stable (preferred_port, short_hex_id) derived from (sub_id, node_tag)."""
    digest = hashlib.sha256(f"{sub_id}\0{node_tag}".encode("utf-8")).digest()
    port = int(base_port) + (int.from_bytes(digest[:4], "big") % max(1, int(span)))
    return port, digest[:4].hex()


def _is_ip_literal(value: str) -> bool:
    """Return True if `value` is a literal IPv4 or IPv6 address."""
    cand = str(value or "").strip().strip("[]")
    if not cand:
        return False
    try:
        ipaddress.ip_address(cand)
        return True
    except ValueError:
        return False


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
_XRAY_TLS_ONLY_KEYS_LOW: frozenset[str] = _XRAY_PCS_KEYS_LOW | _XRAY_VCN_KEYS_LOW
_SINGBOX_STRIP_TLS_KEYS_LOW: frozenset[str] = _XRAY_TLS_ONLY_KEYS_LOW | {
    "allowinsecure",
    "allow_insecure",
    "skip-cert-verify",
    "skip_cert_verify",
}


def _extract_xray_tls_verify_fields(tls: dict[str, Any], ob: dict[str, Any]) -> tuple[str, str]:
    """Extract Xray 26.x pinnedPeerCertSha256 and verifyPeerCertByName from tls or outbound dicts."""
    pcs = ""
    vcn = ""
    for mapping in (tls, ob):
        if not isinstance(mapping, dict):
            continue
        for raw_k, raw_v in mapping.items():
            kl = str(raw_k).strip().lower()
            if isinstance(raw_v, (list, tuple)):
                val = ",".join(str(x).strip() for x in raw_v if str(x or "").strip())
            elif raw_v is None or isinstance(raw_v, bool):
                val = ""
            else:
                val = str(raw_v).strip()
            if not pcs and kl in _XRAY_PCS_KEYS_LOW and val:
                pcs = val
            elif not vcn and kl in _XRAY_VCN_KEYS_LOW and val:
                vcn = val
    return pcs, vcn


def _resolve_tls_allow_insecure(tls: dict[str, Any], ob: dict[str, Any], *, sni: str) -> bool:
    """Determine TLS allowInsecure/insecure: honor explicit truthy/falsy flags, else auto-enable on IP-literal SNI."""
    explicit_false = False
    for mapping in (tls, ob):
        if not isinstance(mapping, dict):
            continue
        for raw_k, raw_v in mapping.items():
            if str(raw_k).strip().lower() not in ("insecure", "allowinsecure", "allow_insecure"):
                continue
            val = raw_v[0] if isinstance(raw_v, list) and raw_v else raw_v
            if val is True or (val is not None and str(val).strip().lower() in ("1", "true", "yes")):
                return True
            if val is False or (val is not None and str(val).strip().lower() in ("0", "false", "no")):
                explicit_false = True
    if explicit_false:
        return False
    return _is_ip_literal(sni)


def generate_xray_bridge_config(
    vpn_nodes: list[VpnNode],
    *,
    output_path: str | Path | None = None,
    base_port: int = 18100,
    dns_server: str = "1.1.1.1",
    enable_byedpi: bool = False,
    port_allocator: Any | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Build Xray-core local SOCKS5 bridge config for VLESS Reality/xhttp nodes and return (config, {tag: port})."""
    used_tags: set[str] = {"direct", "vpn-auto", "vpn-select", "vpn-probe"}
    if enable_byedpi:
        used_tags.add("byedpi-out")

    inbounds: list[dict[str, Any]] = []
    xray_outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    bridge_ports: dict[str, int] = {}
    used_ports: set[int] = set()
    used_xray_ids: set[str] = set()
    port_span = 900

    for node in vpn_nodes:
        raw_tag = str(node.tag or node.raw_outbound.get("tag") or node.protocol or "vpn-node")
        unique_tag = _unique_tag(raw_tag, used_tags)
        if not needs_xray_bridge(node):
            continue

        ob = dict(node.raw_outbound) if isinstance(node.raw_outbound, dict) else {}
        server = str(ob.get("server") or node.server or "").strip()
        try:
            port = int(ob.get("server_port") or node.server_port or 443)
        except (TypeError, ValueError):
            port = 443
        proto = str(node.protocol or ob.get("type") or "vless").strip().lower()
        secret_cred = str(ob.get("password") or "").strip() if proto == "trojan" else str(ob.get("uuid") or "").strip()
        if not server or not secret_cred:
            continue

        sub_id = str(getattr(node, "subscription_id", "") or "default").strip() or "default"
        det_port, short_hex = _deterministic_xray_port(
            sub_id,
            raw_tag.strip(),
            base_port=int(base_port),
            span=port_span,
        )
        preferred_port = det_port
        step = 1
        while preferred_port in used_ports and step <= port_span:
            preferred_port = int(base_port) + ((det_port - int(base_port) + step) % port_span)
            step += 1
        if port_allocator is not None:
            if getattr(port_allocator, "_accepts_tag", False):
                socks_port = int(port_allocator(unique_tag, preferred_port, used_ports))
            else:
                socks_port = int(port_allocator(preferred_port, used_ports))
        else:
            socks_port = preferred_port
        used_ports.add(socks_port)
        bridge_ports[unique_tag] = socks_port
        xray_id = short_hex
        suffix = 2
        while xray_id in used_xray_ids:
            xray_id = f"{short_hex}-{suffix}"
            suffix += 1
        used_xray_ids.add(xray_id)
        in_tag = f"in-{xray_id}"
        out_tag = f"out-{xray_id}"

        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
            }
        )

        enc = str(ob.get("encryption") or "").strip() or "none"
        user_entry: dict[str, Any] = {"id": secret_cred, "encryption": enc}
        flow = str(ob.get("flow") or "").strip()
        if flow and proto == "vless":
            user_entry["flow"] = flow

        tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
        tr_type = str(tr.get("type") or "tcp").strip().lower()
        net_map = {
            "http": "h2",
            "h2": "h2",
            "ws": "ws",
            "grpc": "grpc",
            "httpupgrade": "httpupgrade",
            "xhttp": "xhttp",
            "splithttp": "splithttp",
        }
        xray_net = net_map.get(tr_type, "tcp")
        stream_settings: dict[str, Any] = {
            "network": xray_net,
            "sockopt": {"domainStrategy": "UseIPv4"},
        }
        if xray_net == "ws":
            ws_obj: dict[str, Any] = {"path": str(tr.get("path") or "/")}
            hdrs = tr.get("headers")
            if isinstance(hdrs, dict) and hdrs:
                ws_obj["headers"] = {str(k): str(v) for k, v in hdrs.items()}
            stream_settings["wsSettings"] = ws_obj
        elif xray_net == "grpc":
            stream_settings["grpcSettings"] = {"serviceName": str(tr.get("service_name") or "")}
        elif xray_net == "h2":
            http_obj: dict[str, Any] = {"path": str(tr.get("path") or "/")}
            h_val = tr.get("host")
            if isinstance(h_val, list):
                hosts = [str(h).strip() for h in h_val if str(h).strip()]
                if hosts:
                    http_obj["host"] = hosts
            elif isinstance(h_val, str) and h_val.strip():
                http_obj["host"] = [h.strip() for h in h_val.split(",") if h.strip()]
            stream_settings["httpSettings"] = http_obj
        elif xray_net in ("xhttp", "splithttp"):
            key = f"{xray_net}Settings"
            tr_obj: dict[str, Any] = {}
            tr_path = str(tr.get("path") or "").strip()
            if tr_path:
                tr_obj["path"] = tr_path
            h_val = tr.get("host")
            if isinstance(h_val, list):
                host_str = str(h_val[0] or "").strip() if h_val else ""
            else:
                host_str = str(h_val or "").strip()
            if host_str:
                tr_obj["host"] = host_str
            tr_mode = str(tr.get("mode") or "").strip()
            if tr_mode:
                tr_obj["mode"] = tr_mode
            tr_extra = tr.get("extra")
            if isinstance(tr_extra, str) and tr_extra.strip():
                try:
                    parsed_ex = json.loads(tr_extra)
                    tr_extra = parsed_ex if isinstance(parsed_ex, dict) else None
                except (ValueError, TypeError):
                    tr_extra = None
            if isinstance(tr_extra, dict) and tr_extra:
                tr_obj["extra"] = tr_extra
            stream_settings[key] = tr_obj
        elif xray_net == "httpupgrade":
            key = f"{xray_net}Settings"
            tr_obj_hu: dict[str, Any] = {"path": str(tr.get("path") or "/")}
            if tr.get("host"):
                h_val = tr["host"]
                tr_obj_hu["host"] = str(h_val[0]) if isinstance(h_val, list) and h_val else str(h_val)
            stream_settings[key] = tr_obj_hu

        tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
        reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
        raw_fp = str((tls.get("utls") or {}).get("fingerprint") or "").strip()
        fp = raw_fp or ("chrome" if (reality.get("enabled") or xray_net in ("xhttp", "splithttp")) else "")
        sni = str(tls.get("server_name") or server).strip() or server

        if reality.get("enabled"):
            stream_settings["security"] = "reality"
            stream_settings["realitySettings"] = {
                "serverName": sni,
                "fingerprint": fp or "chrome",
                "publicKey": str(reality.get("public_key") or ""),
                "shortId": str(reality.get("short_id") or ""),
                "spiderX": "",
            }
        elif tls.get("enabled"):
            stream_settings["security"] = "tls"
            tls_settings: dict[str, Any] = {"serverName": sni}
            if fp:
                tls_settings["fingerprint"] = fp
            alpn = tls.get("alpn")
            if isinstance(alpn, list) and alpn:
                tls_settings["alpn"] = [str(a) for a in alpn]
            # Xray 26.2.6+ removed allowInsecure; forward only pinnedPeerCertSha256 / verifyPeerCertByName.
            pcs, vcn = _extract_xray_tls_verify_fields(tls, ob)
            if pcs:
                tls_settings["pinnedPeerCertSha256"] = pcs
            if vcn:
                tls_settings["verifyPeerCertByName"] = vcn
            stream_settings["tlsSettings"] = tls_settings
        else:
            stream_settings["security"] = "none"

        if proto == "trojan":
            ob_settings: dict[str, Any] = {
                "servers": [{"address": server, "port": port, "password": secret_cred}]
            }
        else:
            ob_settings = {
                "vnext": [{"address": server, "port": port, "users": [user_entry]}]
            }
        xray_outbounds.append(
            {
                "tag": out_tag,
                "protocol": proto,
                "settings": ob_settings,
                "streamSettings": stream_settings,
            }
        )
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

    xray_dns = list(
        dict.fromkeys(
            s
            for s in (
                "localhost",
                dns_server if _is_ip_address(dns_server) else "",
                "1.1.1.1",
                "8.8.8.8",
            )
            if s
        )
    )
    cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": xray_dns},
        "inbounds": inbounds,
        "outbounds": [{"protocol": "freedom", "tag": "direct"}, *xray_outbounds],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "port": 53, "outboundTag": "direct"},
                *rules,
            ],
        },
    }
    if output_path:
        out_file = Path(output_path)
        if bridge_ports:
            _write_bytes_atomic(out_file, json.dumps(cfg, indent=2, ensure_ascii=False).encode("utf-8"))
        else:
            out_file.unlink(missing_ok=True)
    return cfg, bridge_ports


def _norm_domain(raw: str) -> str:
    return normalize_host(raw)


def _conflicts_with_ai_domains(domain: str, ai_domains: set[str]) -> bool:
    d = _norm_domain(domain)
    if not d or not ai_domains:
        return False
    return any(a == d or a.endswith("." + d) or d.endswith("." + a) for a in ai_domains)


_YOUTUBE_VPN_TRIGGERS: frozenset[str] = frozenset({
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtubei.googleapis.com",
    "youtu.be",
    "yt.be",
    "youtube.googleapis.com",
    "youtube-nocookie.com",
    "yt3.ggpht.com",
    "yt4.ggpht.com",
    "i.ytimg.com",
})
_YOUTUBE_VPN_REQUIRED: tuple[str, ...] = (
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtubei.googleapis.com",
)


def _resolve_effective_telegram_route(telegram_route: str | None, telegram_mode: str = "mtproto") -> str:
    raw = str(telegram_route or "").strip().lower()
    if raw == "dpi":
        return "ws_proxy"
    if raw in ("ws_proxy", "vpn", "direct"):
        return raw
    return "ws_proxy" if str(telegram_mode or "mtproto").strip().lower() == "mtproto" else "vpn"


def _domain_conflicts_with_set(dom: str, targets: set[str]) -> bool:
    """Return True if `dom` equals, is a subdomain of, or is a parent of any domain in `targets`."""
    d_low = _norm_domain(dom)
    if not d_low or not targets:
        return False
    if d_low in targets:
        return True
    return any(d_low.endswith("." + t) or t.endswith("." + d_low) for t in targets)


def _is_same_or_subdomain(dom: str, targets: set[str]) -> bool:
    """Return True if `dom` equals or is a subdomain of any domain in `targets` (preserves parent suffix)."""
    d_low = _norm_domain(dom)
    if not d_low or not targets:
        return False
    if d_low in targets:
        return True
    return any(d_low.endswith("." + t) for t in targets)


_WINWS2_UDP_LAN_EXCLUDE_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)

# Excludes Discord voice ranges (19294-19344, 50000-50100) so profile 2 never overlaps profile 1.
_GAME_UDP_FILTER_PORTS = "1024-19293,19345-49999,50101-65535"
_GAME_UDP_IPSET_FILES: tuple[str, ...] = (
    "ipset-amazon.txt",
    "ipset-ovh.txt",
    "ipset-roblox.txt",
    "ipset-cloudflare.txt",
    "ipset-hetzner.txt",
    "ipset-digitalocean.txt",
    "ipset-lol-euw.txt",
    "ipset-lol-ru.txt",
    "ipset-tankix.txt",
)
_GAME_UDP_CORE_AWS_CIDRS: tuple[str, ...] = ("18.156.0.0/14", "18.157.0.0/16")
_VALVE_SDR_EXCLUDE_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("155.133.0.0/16"),
    ipaddress.ip_network("146.66.0.0/16"),
    ipaddress.ip_network("162.254.0.0/16"),
)


def _subtract_ipv4_nets(
    net: ipaddress.IPv4Network,
    excludes: tuple[ipaddress.IPv4Network, ...],
) -> list[ipaddress.IPv4Network]:
    remaining = [net]
    for exc in excludes:
        next_rem: list[ipaddress.IPv4Network] = []
        for cur in remaining:
            if not cur.overlaps(exc):
                next_rem.append(cur)
            elif exc.supernet_of(cur) or cur == exc:
                continue
            else:
                next_rem.extend(cur.address_exclude(exc))
        remaining = next_rem
        if not remaining:
            break
    return remaining


def _build_game_udp_ipset(lists_path: Path, cfg_dir: Path) -> Path:
    """Build scoped game UDP ipset covering AWS/game clouds while excluding Valve SDR (CS2)."""
    cfg_dir.mkdir(parents=True, exist_ok=True)
    v4_nets: list[ipaddress.IPv4Network] = [
        ipaddress.ip_network(cidr, strict=False) for cidr in _GAME_UDP_CORE_AWS_CIDRS
    ]
    v6_nets: list[ipaddress.IPv6Network] = []
    search_dirs = (lists_path / "zapret2", lists_path)
    for fname in _GAME_UDP_IPSET_FILES:
        src = next((d / fname for d in search_dirs if (d / fname).is_file()), None)
        if src is None:
            continue
        try:
            raw_lines = src.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for raw_line in raw_lines:
            tok = raw_line.strip().split("#", 1)[0].strip()
            if not tok:
                continue
            try:
                parsed = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if isinstance(parsed, ipaddress.IPv4Network):
                v4_nets.extend(_subtract_ipv4_nets(parsed, _VALVE_SDR_EXCLUDE_NETS))
            else:
                v6_nets.append(parsed)

    collapsed_v4 = [str(n) for n in ipaddress.collapse_addresses(v4_nets)]
    collapsed_v6 = [str(n) for n in ipaddress.collapse_addresses(v6_nets)]
    out_path = cfg_dir / "game_udp_ipset.txt"
    _write_text_if_changed(out_path, "\n".join([*collapsed_v4, *collapsed_v6]) + "\n")
    return out_path


def _bundle_domains_for_vpn_processes(vpn_processes: list[str] | None) -> set[str]:
    """Collect auth & CDN domains for bundles matched by explicit per-process VPN overrides."""
    proc_lows = {
        Path(str(p or "").strip().replace("\\", "/")).name.strip().lower()
        for p in (vpn_processes or ())
        if str(p or "").strip()
    }
    if not proc_lows:
        return set()
    from netdoctor.core.bundles import load_bundles

    out: set[str] = set()
    for b in load_bundles():
        if any(Path(str(bp or "").strip().replace("\\", "/")).name.strip().lower() in proc_lows for bp in b.processes):
            for dom in (*b.auth_domains, *b.download_cdn_domains):
                nd = _norm_domain(str(dom or ""))
                if nd:
                    out.add(nd)
    return out


def _collect_singbox_domain_buckets(
    decisions: list[Decision],
    *,
    bypass_list: list[str],
    enable_byedpi: bool = False,
    smartdns_domains: list[str] | None = None,
    quic_blocked_domains: list[str] | None = None,
    catalog_map: dict[str, dict[str, Any]] | None = None,
    bundle_rules: dict[str, Any] | None = None,
    bundles: list[Any] | None = None,
    vpn_processes: list[str] | None = None,
    is_vpn_first: bool = False,
    country_cc: str | None = None,
    offload_enabled: bool = True,
    cdn_games_direct: bool = True,
    geo_services_mode: str = "auto_region",
    telegram_route: str | None = None,
    telegram_mode: str = "mtproto",
    ai_route: str = "vpn_main",
) -> dict[str, Any]:
    """Compute consistent domain buckets for both ruleset payloads and sing-box config."""
    def _is_bypassed(dom: str) -> bool:
        low = _norm_domain(dom)
        return any(low == b or low.endswith("." + b) for b in bypass_list)

    from netdoctor.orchestrators import BUILTIN_DNS_CATALOG, _LEGACY_SMARTDNS_IDS

    eff_cat = catalog_map if catalog_map is not None else {s["id"]: s for s in BUILTIN_DNS_CATALOG}

    def _is_smartdns_provider(dns_id: str) -> bool:
        if dns_id in _LEGACY_SMARTDNS_IDS:
            return True
        entry = eff_cat.get(dns_id)
        return isinstance(entry, dict) and str(entry.get("category") or "").strip().lower() == "ai_bypass"

    explicit_smartdns_input = {
        _norm_domain(d)
        for d in (smartdns_domains or [])
        if _norm_domain(d) and not _is_bypassed(d)
    }
    explicit_per_dns_raw: set[str] = set()
    for d in decisions:
        nd = _norm_domain(d.domain)
        if nd and d.layer == "dns" and isinstance(d.strategy_id, str) and d.strategy_id.startswith("dns:"):
            dns_id = d.strategy_id.split(":", 1)[1].strip()
            if dns_id and not _is_smartdns_provider(dns_id):
                explicit_per_dns_raw.add(nd)

    per_dns_domains: dict[str, list[str]] = {}
    per_dns_override_hosts: set[str] = set()
    explicit_smartdns_hosts: set[str] = set()
    smartdns_provider_domains: dict[str, list[str]] = {}
    for d in decisions:
        norm_dom = _norm_domain(d.domain)
        if not norm_dom or _is_bypassed(norm_dom):
            continue
        if d.layer == "dns" and isinstance(d.strategy_id, str):
            if d.strategy_id.startswith("smartdns:"):
                prov_id = d.strategy_id.split(":", 1)[1].strip()
                if prov_id:
                    bucket = smartdns_provider_domains.setdefault(prov_id, [])
                    for cand in (norm_dom, *get_companion_domains(norm_dom)):
                        clean_c = _norm_domain(cand)
                        if (
                            clean_c
                            and not _is_bypassed(clean_c)
                            and clean_c not in explicit_per_dns_raw
                            and clean_c not in bucket
                        ):
                            bucket.append(clean_c)
                else:
                    for cand in (norm_dom, *get_companion_domains(norm_dom)):
                        clean_c = _norm_domain(cand)
                        if clean_c and not _is_bypassed(clean_c) and clean_c not in explicit_per_dns_raw:
                            explicit_smartdns_hosts.add(clean_c)
            elif d.strategy_id == "smartdns" or (
                d.strategy_id.startswith("dns:")
                and _is_smartdns_provider(d.strategy_id.split(":", 1)[1].strip())
            ):
                for cand in (norm_dom, *get_companion_domains(norm_dom)):
                    clean_c = _norm_domain(cand)
                    if clean_c and not _is_bypassed(clean_c) and clean_c not in explicit_per_dns_raw:
                        explicit_smartdns_hosts.add(clean_c)
            elif d.strategy_id.startswith("dns:"):
                dns_id = d.strategy_id.split(":", 1)[1].strip()
                if dns_id:
                    bucket = per_dns_domains.setdefault(dns_id, [])
                    if norm_dom not in bucket:
                        bucket.append(norm_dom)
                    for comp in get_companion_domains(norm_dom):
                        clean_c = _norm_domain(comp)
                        if (
                            clean_c
                            and not _is_bypassed(clean_c)
                            and clean_c not in explicit_smartdns_input
                            and clean_c not in explicit_per_dns_raw
                            and clean_c not in bucket
                        ):
                            bucket.append(clean_c)

    if per_dns_domains:
        for dns_id, doms in per_dns_domains.items():
            if isinstance(eff_cat.get(dns_id), dict):
                per_dns_override_hosts.update(doms)

    cdn_expansions = get_cdn_domain_expansions()
    pinned_direct_domains = {
        _norm_domain(d.domain)
        for d in decisions
        if d.status in ("active", "offloaded")
        and d.protocol != Protocol.QUIC
        and d.layer in ("direct", "dpi")
        and bool(getattr(d, "pinned", False))
        and _norm_domain(d.domain)
        and not _is_bypassed(d.domain)
    }
    pinned_vpn_domains = {
        _norm_domain(d.domain)
        for d in decisions
        if d.status in ("active", "offloaded")
        and d.protocol != Protocol.QUIC
        and d.layer == "vpn"
        and bool(getattr(d, "pinned", False))
        and _norm_domain(d.domain)
        and not _is_bypassed(d.domain)
    }
    pinned_vpn_only = pinned_vpn_domains - pinned_direct_domains
    non_vpn_decided_domains = {
        _norm_domain(d.domain)
        for d in decisions
        if d.status in ("active", "offloaded")
        and d.protocol != Protocol.QUIC
        and d.layer in ("direct", "dpi")
        and _norm_domain(d.domain)
    }
    vpn_select_set: set[str] = set()
    # ByeDPI (ciadpi.exe) removed; enable_byedpi/byedpi_port kept as no-op parameters for backward compatibility.
    enable_byedpi = False
    for d in decisions:
        norm_dom = _norm_domain(d.domain)
        if d.layer == "vpn" and d.protocol != Protocol.QUIC and norm_dom and not _is_bypassed(norm_dom):
            # Only expand companions from primary cluster domains; never expand backwards
            # from a companion domain (e.g. lh3.googleusercontent.com -> youtube.com).
            expanded = [norm_dom, *cdn_expansions.get(norm_dom, ())]
            target_bucket = vpn_select_set
            for idx, dom_cand in enumerate(expanded):
                clean_cand = _norm_domain(dom_cand)
                if not clean_cand or _is_bypassed(clean_cand):
                    continue
                if idx > 0 and clean_cand in non_vpn_decided_domains:
                    continue
                target_bucket.add(clean_cand)
    # Escalate YouTube media/API cluster together so youtube.com and googlevideo.com share the same VPN path.
    if vpn_select_set & _YOUTUBE_VPN_TRIGGERS:
        for yt_dom in _YOUTUBE_VPN_REQUIRED:
            if not _is_bypassed(yt_dom):
                vpn_select_set.add(yt_dom)

    eff_ai_route_low = str(ai_route or "vpn_main").strip().lower()
    protect_google_companions = is_vpn_first and eff_ai_route_low not in ("direct", "smartdns")
    google_ai_companion_suffixes = ("gstatic.com", "googleapis.com", "googleusercontent.com")

    def _is_google_ai_companion(dom: str) -> bool:
        low = _norm_domain(dom)
        return any(low == s or low.endswith("." + s) for s in google_ai_companion_suffixes)

    eff_geo_mode = str(geo_services_mode or "auto_region").strip().lower()
    if eff_geo_mode not in ("auto_region", "always_vpn", "direct"):
        eff_geo_mode = "auto_region"
    geo_vpn_active_set: set[str] = (
        {
            _norm_domain(d)
            for d in get_geo_vpn_domains(
                country_cc=country_cc,
                ignore_country=(eff_geo_mode == "always_vpn"),
            )
            if _norm_domain(d) and not _is_bypassed(d)
        }
        if (is_vpn_first and eff_geo_mode != "direct")
        else set()
    )

    def _is_pinned_direct_or_dpi(dom: str) -> bool:
        d_low = _norm_domain(dom)
        return bool(d_low) and any(d_low == pd or d_low.endswith("." + pd) for pd in pinned_direct_domains)

    def _is_geo_vpn_unpinned_bucket(dom: str) -> bool:
        d_low = _norm_domain(dom)
        if not d_low or not geo_vpn_active_set:
            return False
        if not any(d_low == gv or d_low.endswith("." + gv) for gv in geo_vpn_active_set):
            return False
        return not _is_pinned_direct_or_dpi(d_low)

    demoted_direct_domains = {
        _norm_domain(d.domain)
        for d in decisions
        if d.layer == "direct"
        and d.status in ("active", "offloaded")
        and str(d.strategy_id or "").strip().lower() == "auto_demotion"
        and _norm_domain(d.domain)
        and not _is_bypassed(d.domain)
        and not _is_geo_vpn_unpinned_bucket(d.domain)
        and (not is_vpn_first or offload_enabled)
        and not (
            protect_google_companions
            and not bool(getattr(d, "pinned", False))
            and _is_google_ai_companion(d.domain)
        )
    }
    demoted_dpi_domains = {
        _norm_domain(d.domain)
        for d in decisions
        if d.layer == "dpi"
        and d.protocol != Protocol.QUIC
        and d.status == "offloaded"
        and bool(d.strategy_id)
        and _norm_domain(d.domain)
        and not _is_bypassed(d.domain)
        and not _is_geo_vpn_unpinned_bucket(d.domain)
        and (not is_vpn_first or offload_enabled)
        and resolve_offload_target(_norm_domain(d.domain), country_cc=country_cc).policy != "never"
    }
    direct_domains_set = {
        _norm_domain(d.domain)
        for d in decisions
        if d.layer == "direct"
        and d.status in ("active", "offloaded")
        and _norm_domain(d.domain)
        and (bool(getattr(d, "pinned", False)) or not is_dpi_primary_domain(d.domain))
        and not _is_geo_vpn_unpinned_bucket(d.domain)
        and (
            not is_vpn_first
            or bool(getattr(d, "pinned", False))
            or (
                offload_enabled
                and str(d.strategy_id or "").strip().lower() == "auto_demotion"
                and not (protect_google_companions and _is_google_ai_companion(d.domain))
            )
        )
    }
    eff_tg_route = _resolve_effective_telegram_route(telegram_route, telegram_mode)
    active_vpn_decisions = {
        _norm_domain(d.domain)
        for d in decisions
        if d.status in ("active", "offloaded")
        and d.protocol != Protocol.QUIC
        and d.layer == "vpn"
        and _norm_domain(d.domain)
        and not _is_bypassed(d.domain)
    } - pinned_direct_domains
    eff_bundles = bundles if bundles is not None else load_bundles()
    auto_esc = resolve_auto_escalated_bundle_rules(
        eff_bundles,
        decisions,
        pinned_direct_bundle_ids=set((bundle_rules or {}).get("pinned_direct_bundle_ids") or ()),
        has_usable_vpn=is_vpn_first,
    )
    auto_vpn_doms = {
        _norm_domain(d)
        for d in auto_esc["vpn_domains"]
        if _norm_domain(d) and not _is_bypassed(d)
    } - pinned_direct_domains
    bundle_tcp_vpn_doms = {
        _norm_domain(d)
        for d in (
            *((bundle_rules or {}).get("tcp_vpn_domains") or ()),
            *auto_esc["tcp_vpn_domains"],
        )
        if _norm_domain(d) and not _is_bypassed(d)
    } - pinned_direct_domains
    bundle_vpn_doms = (
        {
            _norm_domain(d)
            for d in ((bundle_rules or {}).get("vpn_domains") or ())
            if _norm_domain(d) and not _is_bypassed(d)
        }
        | auto_vpn_doms
    ) - pinned_direct_domains
    proc_vpn_bundle_doms = {
        d for d in _bundle_domains_for_vpn_processes(vpn_processes) if not _is_bypassed(d)
    }
    vpn_override_doms = (active_vpn_decisions | bundle_vpn_doms | proc_vpn_bundle_doms) - pinned_direct_domains
    direct_conflict_doms = vpn_override_doms | bundle_tcp_vpn_doms
    vpn_select_set |= vpn_override_doms
    if is_vpn_first:
        if cdn_games_direct:
            for raw_cdn_dom in get_direct_cdn_domains(country_cc=country_cc):
                cdn_dom = _norm_domain(raw_cdn_dom)
                if cdn_dom and not _is_bypassed(cdn_dom):
                    if cdn_dom not in pinned_direct_domains and _domain_conflicts_with_set(cdn_dom, direct_conflict_doms):
                        continue
                    direct_domains_set.add(cdn_dom)
        if eff_geo_mode == "direct":
            for raw_geo_dom in get_geo_vpn_domains(country_cc=country_cc, ignore_country=True):
                gv_dom = _norm_domain(raw_geo_dom)
                if gv_dom and not _is_bypassed(gv_dom):
                    direct_domains_set.add(gv_dom)
        else:
            for raw_geo_vpn_dom in get_geo_vpn_domains(
                country_cc=country_cc,
                ignore_country=(eff_geo_mode == "always_vpn"),
            ):
                gv_dom = _norm_domain(raw_geo_vpn_dom)
                if gv_dom and not _is_bypassed(gv_dom) and (
                    gv_dom not in non_vpn_decided_domains or not _is_pinned_direct_or_dpi(gv_dom)
                ):
                    vpn_select_set.add(gv_dom)
        if eff_tg_route == "vpn":
            for tg_dom in TELEGRAM_DOMAINS:
                if not _is_bypassed(tg_dom):
                    vpn_select_set.add(tg_dom)
        elif eff_tg_route == "direct":
            for tg_dom in TELEGRAM_DOMAINS:
                if not _is_bypassed(tg_dom):
                    direct_domains_set.add(tg_dom)
    direct_domains_set -= pinned_vpn_only
    direct_domains_set = {
        d
        for d in direct_domains_set
        if d in pinned_direct_domains or not _is_same_or_subdomain(d, direct_conflict_doms)
    }
    vpn_select_set -= pinned_direct_domains
    vpn_select_set -= direct_domains_set
    all_vpn_route_domains = vpn_select_set
    if per_dns_domains and all_vpn_route_domains:
        per_dns_domains = {
            dns_id: [d for d in doms if d not in all_vpn_route_domains]
            for dns_id, doms in per_dns_domains.items()
        }
        per_dns_domains = {k: v for k, v in per_dns_domains.items() if v}
        per_dns_override_hosts -= all_vpn_route_domains

    smartdns_catalog_set: set[str] = set()
    for raw_sd in smartdns_domains or []:
        sd = _norm_domain(raw_sd)
        if not sd or _is_bypassed(sd):
            continue
        smartdns_catalog_set.add(sd)
        for comp in get_companion_domains(sd):
            clean_c = _norm_domain(comp)
            if clean_c and not _is_bypassed(clean_c):
                smartdns_catalog_set.add(clean_c)

    excluded_from_smart = per_dns_override_hosts | direct_domains_set | all_vpn_route_domains
    clean_provider_domains: dict[str, list[str]] = {}
    provider_assigned_hosts: set[str] = set()
    for prov_id in sorted(smartdns_provider_domains):
        filtered = sorted(
            {
                h
                for h in smartdns_provider_domains[prov_id]
                if h not in excluded_from_smart and h not in provider_assigned_hosts
            }
        )
        if filtered:
            clean_provider_domains[prov_id] = filtered
            provider_assigned_hosts.update(filtered)

    effective_smartdns_hosts = sorted(
        (explicit_smartdns_hosts | smartdns_catalog_set)
        - excluded_from_smart
        - provider_assigned_hosts
    )
    smart_all_set = set(effective_smartdns_hosts) | explicit_smartdns_hosts | provider_assigned_hosts

    doh_set: set[str] = set()
    for d in decisions:
        norm_dom = _norm_domain(d.domain)
        if d.layer in ("dns", "dpi", "vpn") and norm_dom and not _is_bypassed(norm_dom):
            expand_cands = (norm_dom,) if _is_targeted_auto_demotion(d) else (norm_dom, *get_companion_domains(norm_dom))
            for cand in expand_cands:
                clean_c = _norm_domain(cand)
                if (
                    clean_c
                    and not _is_bypassed(clean_c)
                    and clean_c not in per_dns_override_hosts
                    and clean_c not in smart_all_set
                    and clean_c not in direct_domains_set
                ):
                    doh_set.add(clean_c)
    for dom in all_vpn_route_domains:
        if dom not in per_dns_override_hosts and dom not in smart_all_set and not _is_bypassed(dom):
            doh_set.add(dom)
    extra_doh_seeds: list[str] = list((bundle_rules or {}).get("dpi_auth_domains") or ())
    if not is_vpn_first:
        extra_doh_seeds.extend(get_dpi_primary_domains())
    for raw_ed in extra_doh_seeds:
        norm_ed = _norm_domain(str(raw_ed or ""))
        if not norm_ed or _is_bypassed(norm_ed):
            continue
        for cand in (norm_ed, *get_companion_domains(norm_ed)):
            clean_c = _norm_domain(cand)
            if (
                clean_c
                and not _is_bypassed(clean_c)
                and clean_c not in per_dns_override_hosts
                and clean_c not in smart_all_set
                and clean_c not in direct_domains_set
            ):
                doh_set.add(clean_c)

    quic_reject_set: set[str] = set()
    for d in decisions:
        norm_dom = _norm_domain(d.domain)
        if not norm_dom or _is_bypassed(norm_dom):
            continue
        if (
            getattr(d, "status", "active") in ("active", "offloaded")
            and (
                (d.protocol == Protocol.QUIC and (d.strategy_id == "quic_fallback_tcp" or d.layer in ("dpi", "vpn")))
                or d.layer in ("dpi", "vpn", "dns")
            )
        ):
            expand_cands = (norm_dom,) if _is_targeted_auto_demotion(d) else (norm_dom, *get_companion_domains(norm_dom))
            for cand in expand_cands:
                clean_c = _norm_domain(cand)
                if clean_c and not _is_bypassed(clean_c):
                    quic_reject_set.add(clean_c)
    br_quic = bundle_rules or {}
    for br_key in ("dpi_auth_domains", "vpn_domains", "tcp_vpn_domains"):
        for bd in br_quic.get(br_key) or ():
            norm_bd = _norm_domain(str(bd or ""))
            if not norm_bd or _is_bypassed(norm_bd):
                continue
            for cand in (norm_bd, *get_companion_domains(norm_bd)):
                clean_c = _norm_domain(cand)
                if clean_c and not _is_bypassed(clean_c):
                    quic_reject_set.add(clean_c)
    for bd in (*auto_esc["tcp_vpn_domains"], *auto_esc["vpn_domains"]):
        norm_bd = _norm_domain(str(bd or ""))
        if not norm_bd or _is_bypassed(norm_bd):
            continue
        for cand in (norm_bd, *get_companion_domains(norm_bd)):
            clean_c = _norm_domain(cand)
            if clean_c and not _is_bypassed(clean_c):
                quic_reject_set.add(clean_c)
    for qd in [
        *get_quic_reject_domains(country_cc=country_cc),
        *(get_quic_reject_domains() if not is_vpn_first else ()),
        *(quic_blocked_domains or []),
        *effective_smartdns_hosts,
        *provider_assigned_hosts,
    ]:
        q_clean = _norm_domain(str(qd or ""))
        if q_clean and not _is_bypassed(q_clean):
            quic_reject_set.add(q_clean)
    if not is_vpn_first:
        for yt_q in ("youtube.com", "googlevideo.com", "youtu.be", "ytimg.com"):
            if not _is_bypassed(yt_q):
                quic_reject_set.add(yt_q)

    game_auth_doms: set[str] = set()
    if is_vpn_first and any(
        d.layer == "dpi" and d.status == "active" and d.protocol != Protocol.QUIC and bool(d.strategy_id)
        for d in decisions
    ):
        from netdoctor.core.bundles import load_bundles as _load_bundles_cfg

        eff_bundles_cfg = bundles if bundles is not None else _load_bundles_cfg()
        for _b in eff_bundles_cfg:
            if str(getattr(_b, "category", "") or "").strip().lower() == "game":
                for _ad in getattr(_b, "auth_domains", ()) or ():
                    _nad = _norm_domain(str(_ad or ""))
                    if _nad:
                        game_auth_doms.add(_nad)

    def _is_game_auth_domain(dom: str) -> bool:
        return bool(game_auth_doms) and any(dom == ga or dom.endswith("." + ga) for ga in game_auth_doms)

    dpi_domains_set: set[str] = set()
    for d in decisions:
        norm_dom = _norm_domain(d.domain)
        if (
            d.layer == "dpi"
            and d.protocol != Protocol.QUIC
            and d.status in ("active", "offloaded")
            and norm_dom
            and not _is_bypassed(norm_dom)
            and not _is_geo_vpn_unpinned_bucket(norm_dom)
            and (
                not is_vpn_first
                or bool(getattr(d, "pinned", False))
                or (
                    d.status == "active"
                    and bool(d.strategy_id)
                    and _is_game_auth_domain(norm_dom)
                )
                or (
                    offload_enabled
                    and d.status == "offloaded"
                    and bool(d.strategy_id)
                    and resolve_offload_target(norm_dom, country_cc=country_cc).policy != "never"
                )
            )
        ):
            expand_cands = (norm_dom,) if _is_targeted_auto_demotion(d) else (norm_dom, *get_companion_domains(norm_dom))
            for cand in expand_cands:
                clean_c = _norm_domain(cand)
                if (
                    clean_c
                    and not _is_bypassed(clean_c)
                    and not _is_geo_vpn_unpinned_bucket(clean_c)
                    and clean_c not in all_vpn_route_domains
                ):
                    dpi_domains_set.add(clean_c)
    for raw_bd in (bundle_rules or {}).get("dpi_auth_domains") or ():
        bd = _norm_domain(str(raw_bd or ""))
        if bd and not _is_bypassed(bd) and not _is_geo_vpn_unpinned_bucket(bd) and bd not in all_vpn_route_domains:
            dpi_domains_set.add(bd)

    dpi_domains_set -= pinned_vpn_only
    if is_vpn_first:
        direct_priority = set(direct_domains_set) | set(dpi_domains_set)
        vpn_select_set -= direct_priority
        all_vpn_route_domains = vpn_select_set

    return {
        "per_dns_domains": per_dns_domains,
        "per_dns_override_hosts": per_dns_override_hosts,
        "explicit_smartdns_hosts": explicit_smartdns_hosts,
        "effective_smartdns_hosts": effective_smartdns_hosts,
        "smartdns_provider_domains": clean_provider_domains,
        "vpn_select_set": vpn_select_set,
        "all_vpn_route_domains": all_vpn_route_domains,
        "direct_domains_set": direct_domains_set,
        "dpi_domains_set": dpi_domains_set,
        "pinned_direct_domains": pinned_direct_domains,
        "pinned_vpn_domains": pinned_vpn_domains,
        "vpn_override_domains": vpn_override_doms,
        "auto_tcp_vpn_domains": bundle_tcp_vpn_doms,
        "auto_vpn_domains": auto_vpn_doms,
        "demoted_direct_domains": demoted_direct_domains,
        "demoted_dpi_domains": demoted_dpi_domains,
        "doh_domains": sorted(doh_set),
        "quic_reject_set": quic_reject_set,
    }


DEFAULT_RULESET_TAGS: tuple[str, ...] = (
    "rs-doh",
    "rs-smartdns",
    "rs-ai",
    "rs-vpn",
    "rs-direct",
    "rs-apps-direct",
    "rs-apps-vpn",
    "rs-quic-reject",
    "rs-bundles-tcp-vpn",
)


def ensure_geosite_ru_ruleset(rules_dir: str | Path) -> tuple[str, Path]:
    """Return `(format, path)` for local `geosite-ru`: prefer `.srs` binary, else atomic offline `.json` v3 fallback."""
    rdir = Path(rules_dir)
    rdir.mkdir(parents=True, exist_ok=True)
    srs_path = rdir / "geosite-ru.srs"
    if srs_path.is_file():
        try:
            if srs_path.stat().st_size > 0:
                return "binary", srs_path.resolve()
        except OSError:
            pass
    json_path = rdir / "geosite-ru.json"
    body = json.dumps(
        {"version": 3, "rules": [{"domain_suffix": list(get_ru_direct_domains())}]},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()
    write_needed = True
    if json_path.is_file():
        try:
            write_needed = hashlib.sha256(json_path.read_bytes()).hexdigest() != digest
        except OSError:
            write_needed = True
    if write_needed:
        _write_bytes_atomic(json_path, body)
    return "source", json_path.resolve()


def ensure_geosite_games_ruleset(rules_dir: str | Path) -> tuple[str, Path]:
    """Return `(format, path)` for local `geosite-category-games`: prefer `.srs` binary, else empty `.json` v3 fallback."""
    rdir = Path(rules_dir)
    rdir.mkdir(parents=True, exist_ok=True)
    srs_path = rdir / "geosite-category-games.srs"
    if srs_path.is_file():
        try:
            if srs_path.stat().st_size > 0:
                return "binary", srs_path.resolve()
        except OSError:
            pass
    json_path = rdir / "geosite-category-games.json"
    body = b'{"version":3,"rules":[]}'
    if not json_path.is_file() or json_path.read_bytes() != body:
        _write_bytes_atomic(json_path, body)
    return "source", json_path.resolve()


def write_singbox_rulesets_atomic(
    rules_dir: str | Path,
    payload: dict[str, list[dict[str, Any]]],
    *,
    prev_hashes: dict[str, str] | None = None,
) -> tuple[dict[str, Path], dict[str, str], list[str]]:
    """Atomically write local sing-box source rule_set JSON files (v3) only when content hash changes."""
    rdir = Path(rules_dir)
    rdir.mkdir(parents=True, exist_ok=True)
    merged: dict[str, list[dict[str, Any]]] = {tag: [] for tag in DEFAULT_RULESET_TAGS}
    for raw_tag, rules in (payload or {}).items():
        clean_tag = str(raw_tag or "").strip()
        if clean_tag and _SAFE_TAG_RE.fullmatch(clean_tag):
            merged[clean_tag] = list(rules or [])
        elif clean_tag:
            logger.warning("Dropping rule_set with unsafe tag: %r", clean_tag)
    # Reset stale per-provider SmartDNS rule_set files no longer in payload so fsnotify clears them.
    for existing in rdir.glob("rs-smartdns-*.json"):
        stem = existing.stem
        if stem not in merged and _SAFE_TAG_RE.fullmatch(stem):
            merged[stem] = []

    paths: dict[str, Path] = {}
    hashes: dict[str, str] = {}
    changed_tags: list[str] = []
    for clean_tag in sorted(merged.keys()):
        target = _safe_child_path(rdir, f"{clean_tag}.json", clean_tag)
        if target is None:
            continue
        body = json.dumps(
            {"version": 3, "rules": merged[clean_tag]},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(body).hexdigest()
        paths[clean_tag] = target
        hashes[clean_tag] = digest
        if target.is_file():
            if prev_hashes and prev_hashes.get(clean_tag) == digest:
                continue
            try:
                if hashlib.sha256(target.read_bytes()).hexdigest() == digest:
                    continue
            except OSError:
                pass
        _write_bytes_atomic(target, body)
        changed_tags.append(clean_tag)
    return paths, hashes, changed_tags


def build_singbox_rulesets_payload(
    decisions: list[Decision],
    *,
    bypass_domains: list[str] | None = None,
    enable_byedpi: bool = False,
    smartdns_domains: list[str] | None = None,
    bundle_rules: dict[str, Any] | None = None,
    bundles: list[Any] | None = None,
    quic_blocked_domains: list[str] | None = None,
    vpn_processes: list[str] | None = None,
    telegram_mode: str = "mtproto",
    dns_catalog: dict[str, dict[str, Any]] | None = None,
    smartdns_available: bool = True,
    has_usable_vpn: bool = True,
    routing_mode: str | None = None,
    country_cc: str | None = None,
    offload_enabled: bool = True,
    cdn_games_direct: bool = True,
    geo_services_mode: str = "auto_region",
    telegram_route: str | None = None,
    quic_policy: str = "reject",
    ai_route: str = "vpn_main",
    stack_mode: str | None = None,
    vpn_all_dead: bool = False,
    has_clean_ai_vpn: bool | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Build JSON rule lists for sing-box local source rule_set files (fsnotify zero-downtime updates)."""
    bypass_list = sorted({_norm_domain(d) for d in (bypass_domains or []) if _norm_domain(d)})
    is_vpn_first = bool(has_usable_vpn) and (str(routing_mode or "").strip().lower() not in ("no_vpn", "dpi_only"))
    eff_smartdns_avail = False if is_vpn_first else bool(smartdns_available)
    eff_tg_route = _resolve_effective_telegram_route(telegram_route, telegram_mode)
    reject_quic = str(quic_policy or "reject").strip().lower() != "allow"

    buckets = _collect_singbox_domain_buckets(
        decisions,
        bypass_list=bypass_list,
        enable_byedpi=enable_byedpi,
        smartdns_domains=smartdns_domains,
        quic_blocked_domains=quic_blocked_domains,
        catalog_map=dns_catalog,
        bundle_rules=bundle_rules,
        bundles=bundles,
        vpn_processes=vpn_processes,
        is_vpn_first=is_vpn_first,
        country_cc=country_cc,
        offload_enabled=offload_enabled,
        cdn_games_direct=cdn_games_direct,
        geo_services_mode=geo_services_mode,
        telegram_route=eff_tg_route,
        telegram_mode=telegram_mode,
        ai_route=ai_route,
    )
    vpn_select_set: set[str] = buckets["vpn_select_set"]
    direct_domains_set: set[str] = buckets["direct_domains_set"]
    dpi_domains_set: set[str] = buckets["dpi_domains_set"]
    doh_domains: list[str] = buckets["doh_domains"]
    smart_doms: list[str] = [] if is_vpn_first else buckets["effective_smartdns_hosts"]
    smart_provider_doms: dict[str, list[str]] = {} if is_vpn_first else buckets["smartdns_provider_domains"]
    quic_reject_set: set[str] = buckets["quic_reject_set"]
    if not is_vpn_first and not eff_smartdns_avail and has_usable_vpn and smart_doms:
        explicit_smart = buckets["explicit_smartdns_hosts"]
        vpn_select_set = vpn_select_set | (set(smart_doms) & explicit_smart)
        smart_doms = []

    from netdoctor.orchestrators import BUILTIN_DNS_CATALOG

    eff_cat = dns_catalog if dns_catalog is not None else {s["id"]: s for s in BUILTIN_DNS_CATALOG}
    provider_rulesets: dict[str, list[dict[str, Any]]] = {}
    for prov_id, doms in smart_provider_doms.items():
        srv = eff_cat.get(prov_id)
        prov_ok = (
            _SAFE_TAG_RE.fullmatch(str(prov_id)) is not None
            and eff_smartdns_avail
            and isinstance(srv, dict)
            and not srv.get("doh_broken")
            and srv.get("pool_enabled", True) is not False
            and srv.get("alive") is not False
            and srv.get("proxy_valid") is not False
        )
        if not _SAFE_TAG_RE.fullmatch(str(prov_id)):
            logger.warning("Ignoring SmartDNS provider with unsafe id: %r", prov_id)
            if has_usable_vpn:
                vpn_select_set = vpn_select_set | set(doms)
            continue
        if prov_ok:
            provider_rulesets[f"rs-smartdns-{prov_id}"] = [{"domain_suffix": doms}]
        else:
            provider_rulesets[f"rs-smartdns-{prov_id}"] = []
            if has_usable_vpn:
                vpn_select_set = vpn_select_set | set(doms)

    infra_low = {p.lower() for p in DEFAULT_BYPASS_PROCESSES} | set(INFRA_PROCESS_NAMES)

    def _filter_bundle_procs(raw_procs: list[str] | tuple[str, ...]) -> list[str]:
        return [
            p
            for p in raw_procs
            if Path(str(p or "").strip().replace("\\", "/")).name.strip().lower() not in infra_low
            and not is_self_excluded_process(str(p or ""))
        ]

    def _filter_bundle_domains(raw_doms: list[str] | tuple[str, ...]) -> list[str]:
        out: list[str] = []
        for d in raw_doms:
            nd = _norm_domain(str(d or ""))
            if nd and not any(nd == b or nd.endswith("." + b) for b in bypass_list):
                out.append(nd)
        return out

    br = bundle_rules or {}
    clean_direct_procs = _filter_bundle_procs(br.get("direct_processes") or [])
    direct_regexes = list(br.get("direct_path_regexes") or [])
    clean_vpn_procs = list(dict.fromkeys([*_filter_bundle_procs(vpn_processes or []), *_filter_bundle_procs(br.get("vpn_processes") or [])]))
    clean_vpn_procs_low = {p.lower() for p in clean_vpn_procs}
    clean_direct_procs = [
        p for p in clean_direct_procs
        if p.lower() in KERNEL_ANTICHEAT_PROCESSES_LOW or p.lower() not in clean_vpn_procs_low
    ]
    apps_direct_rules: list[dict[str, Any]] = []
    if clean_direct_procs:
        apps_direct_rules.append({"process_name": clean_direct_procs})
    if direct_regexes:
        apps_direct_rules.append({"process_path_regex": direct_regexes})
    vpn_regexes = list(br.get("vpn_path_regexes") or [])
    apps_vpn_rules: list[dict[str, Any]] = []
    if clean_vpn_procs:
        apps_vpn_rules.append({"process_name": clean_vpn_procs})
    if vpn_regexes:
        apps_vpn_rules.append({"process_path_regex": vpn_regexes})

    pinned_direct_only = set(buckets.get("pinned_direct_domains") or ())
    pinned_vpn_only = set(buckets.get("pinned_vpn_domains") or ()) - pinned_direct_only
    pinned_override_ai = pinned_direct_only | pinned_vpn_only
    eff_ai_route = str(ai_route or "vpn_main").strip().lower()
    if eff_ai_route == "vpn_ai":
        eff_ai_route = "vpn_main"
    eff_stack_low = str(stack_mode or "").strip().lower()
    eff_mode_low = str(routing_mode or "").strip().lower()
    eff_is_hybrid = (
        eff_stack_low == "hybrid"
        or (not eff_stack_low and eff_mode_low in ("vpn_first", "hybrid"))
    ) and eff_stack_low != "dpi_only" and eff_mode_low != "dpi_only"
    eff_has_clean_ai_vpn = bool(has_usable_vpn) if has_clean_ai_vpn is None else bool(has_clean_ai_vpn)
    ai_fail_closed = (
        eff_is_hybrid
        and (not has_usable_vpn or bool(vpn_all_dead) or not eff_has_clean_ai_vpn)
        and eff_ai_route not in ("direct", "smartdns")
    )
    ai_root_affinity_active = bool(is_vpn_first and not ai_fail_closed and eff_ai_route == "vpn_main")
    ai_doms_base = [
        d for d in (_norm_domain(x) for x in get_ai_cluster_domains(country_cc=country_cc))
        if d
        and not any(d == b or d.endswith("." + b) for b in bypass_list)
        and d not in pinned_override_ai
        and (not ai_fail_closed or d not in AI_FAIL_CLOSED_EXCLUDED_DOMAINS)
    ]
    ai_root_doms: list[str] = []
    if ai_root_affinity_active:
        locked_roots = get_locked_session_roots(
            load_service_catalog(),
            ai_route_active=True,
            country_cc=country_cc,
        )
        ai_root_doms = sorted(
            r
            for r, kind in locked_roots.items()
            if kind == "ai"
            and not any(r == b or r.endswith("." + b) for b in bypass_list)
            and r not in pinned_override_ai
        )
    ai_doms = sorted(set(ai_doms_base) | set(ai_root_doms))
    ai_doms_set = set(ai_doms)
    if ai_root_affinity_active and ai_doms:
        for ai_d in ai_doms:
            if not any(ai_d == b or ai_d.endswith("." + b) for b in bypass_list):
                quic_reject_set.add(ai_d)

    direct_cdn_set: set[str] = (
        {_norm_domain(d) for d in get_direct_cdn_domains(country_cc=country_cc) if _norm_domain(d)}
        if cdn_games_direct
        else set()
    )
    direct_preserve_set = pinned_direct_only | direct_cdn_set | dpi_domains_set

    tcp_vpn_procs = _filter_bundle_procs(br.get("tcp_vpn_processes") or [])
    tcp_vpn_regexes = list(br.get("tcp_vpn_path_regexes") or [])
    # Never let bundle-learned parent/shared domains (e.g. google.com) hijack rs-ai in route.rules.
    tcp_vpn_doms = list(
        dict.fromkeys(
            d
            for d in (
                *_filter_bundle_domains(br.get("tcp_vpn_domains") or ()),
                *sorted(buckets.get("auto_tcp_vpn_domains") or ()),
            )
            if d not in pinned_direct_only and not _conflicts_with_ai_domains(d, ai_doms_set)
        )
    )

    bundles_tcp_vpn_rules: list[dict[str, Any]] = []
    if tcp_vpn_procs:
        bundles_tcp_vpn_rules.append({"process_name": tcp_vpn_procs})
    if tcp_vpn_regexes:
        bundles_tcp_vpn_rules.append({"process_path_regex": tcp_vpn_regexes})
    if tcp_vpn_doms:
        bundles_tcp_vpn_rules.append({"domain_suffix": tcp_vpn_doms})

    rs_direct_doms = set(direct_domains_set) | set(_filter_bundle_domains(br.get("direct_domains") or []))
    if is_vpn_first:
        # Explicit DPI/direct_dpi domains bypass the VPN catch-all so winws2 handles them.
        rs_direct_doms |= (dpi_domains_set - vpn_select_set)
    eff_geo_rs = str(geo_services_mode or "auto_region").strip().lower()
    geo_vpn_rs_excl = (
        {
            _norm_domain(d)
            for d in get_geo_vpn_domains(
                country_cc=country_cc,
                ignore_country=(eff_geo_rs == "always_vpn"),
            )
            if _norm_domain(d)
        }
        if (is_vpn_first and eff_geo_rs != "direct")
        else set()
    )

    def _is_unpinned_geo_vpn_rs(dom: str) -> bool:
        if not geo_vpn_rs_excl:
            return False
        if not any(dom == gv or dom.endswith("." + gv) for gv in geo_vpn_rs_excl):
            return False
        return not any(dom == pd or dom.endswith("." + pd) for pd in pinned_direct_only)

    rs_direct_doms = {
        d for d in rs_direct_doms
        if not _is_unpinned_geo_vpn_rs(d)
        and ((d in direct_preserve_set) or not _conflicts_with_ai_domains(d, ai_doms_set))
        and not (is_vpn_first and has_usable_vpn and eff_tg_route != "direct" and _is_tg_ws_fronting_host(d))
    }

    vpn_override_doms = (
        set(buckets.get("vpn_override_domains") or ())
        | set(_filter_bundle_domains(br.get("vpn_domains") or []))
        | set(buckets.get("auto_vpn_domains") or ())
    ) - pinned_direct_only
    eff_vpn_doms = set(vpn_select_set) | set(_filter_bundle_domains(br.get("vpn_domains") or [])) | vpn_override_doms
    if eff_vpn_doms & _YOUTUBE_VPN_TRIGGERS:
        for yt_dom in _YOUTUBE_VPN_REQUIRED:
            if not any(yt_dom == b or yt_dom.endswith("." + b) for b in bypass_list):
                eff_vpn_doms.add(yt_dom)
    rs_direct_doms -= pinned_vpn_only
    rs_direct_conflict_doms = (vpn_override_doms | set(tcp_vpn_doms)) - pinned_direct_only
    rs_direct_doms = {
        d
        for d in rs_direct_doms
        if d in pinned_direct_only or not _is_same_or_subdomain(d, rs_direct_conflict_doms)
    }
    eff_vpn_doms -= rs_direct_doms
    # Keep unpinned AI domains and AI-root subdomains exclusively in rs-ai so they never get shadowed by rs-vpn.
    eff_vpn_doms = {
        d
        for d in eff_vpn_doms
        if (d in pinned_vpn_only) or not any(d == a or d.endswith("." + a) for a in ai_doms_set)
    }
    # Exact FQDN entries in rs-vpn whose parent suffix remains in rs-direct (e.g. rr2.googlevideo.com vs googlevideo.com).
    vpn_exact_override_doms = sorted(
        v for v in eff_vpn_doms if any(v != d and v.endswith("." + d) for d in rs_direct_doms)
    )
    vpn_suffix_doms = sorted(eff_vpn_doms - set(vpn_exact_override_doms))
    rs_direct_rules: list[dict[str, Any]] = (
        [{"domain_suffix": sorted(rs_direct_doms)}] if rs_direct_doms else []
    )
    rs_vpn_rules: list[dict[str, Any]] = []
    if vpn_exact_override_doms:
        rs_vpn_rules.append({"domain": vpn_exact_override_doms})
    if vpn_suffix_doms:
        rs_vpn_rules.append({"domain_suffix": vpn_suffix_doms})
    if eff_tg_route == "vpn" or (
        eff_tg_route != "direct"
        and str(telegram_mode or "mtproto").strip().lower() == "transparent"
        and ("telegram.org" in eff_vpn_doms or "t.me" in eff_vpn_doms)
    ):
        rs_vpn_rules.append({"ip_cidr": list(TELEGRAM_CIDRS)})

    # In VPN-first mode, rs-doh covers only explicit (pinned) DPI domains (RU/direct -> dns-local, foreign -> dns-vpn).
    rs_doh_doms = sorted(dpi_domains_set - eff_vpn_doms) if is_vpn_first else doh_domains

    payload: dict[str, list[dict[str, Any]]] = {
        "rs-doh": [{"domain_suffix": rs_doh_doms}] if rs_doh_doms else [],
        "rs-smartdns": [{"domain_suffix": smart_doms}] if smart_doms else [],
        "rs-ai": [{"domain_suffix": ai_doms}] if ai_doms else [],
        "rs-vpn": rs_vpn_rules,
        "rs-direct": rs_direct_rules,
        "rs-apps-direct": apps_direct_rules,
        "rs-apps-vpn": apps_vpn_rules,
        "rs-quic-reject": ([{"domain_suffix": sorted(quic_reject_set)}] if (reject_quic and quic_reject_set) else []),
        "rs-bundles-tcp-vpn": bundles_tcp_vpn_rules,
    }
    payload.update(provider_rulesets)
    return payload


def generate_singbox_config(
    decisions: list[Decision],
    vpn_nodes: list[VpnNode] | None = None,
    output_path: str | Path | None = None,
    doh_server: str = "1.1.1.1",
    enable_tun: bool = True,
    extended_core: bool = False,
    dns_type: str = "https",
    doh_path: str = "/dns-query",
    dns_catalog: dict[str, dict[str, Any]] | None = None,
    bypass_domains: list[str] | None = None,
    extra_bypass_processes: list[str] | None = None,
    clash_api_addr: str | None = "127.0.0.1:19090",
    clash_api_secret: str = "",
    quarantined_tags: set[str] | None = None,
    enable_byedpi: bool = False,
    byedpi_port: int = 10809,
    use_wireguard_endpoints: bool = False,
    extra_dns_servers_sni: bool = True,
    doh_tls_sni: str | None = None,
    tun_stack: str = "mixed",
    vpn_selection_mode: str = "auto",
    preferred_vpn_node: str | None = None,
    preferred_ai_node: str | None = None,
    clean_egress_tags: set[str] | tuple[str, ...] | list[str] | None = None,
    dirty_egress_tags: set[str] | tuple[str, ...] | list[str] | None = None,
    xray_bridge_ports: dict[str, int] | None = None,
    vpn_processes: list[str] | None = None,
    bypass_ips: list[str] | None = None,
    primary_is_smartdns: bool = False,
    smartdns_domains: list[str] | None = None,
    base_dns: dict[str, Any] | None = None,
    bundle_rules: dict[str, Any] | None = None,
    ruleset_dir: str | Path | None = None,
    write_rulesets: bool = True,
    quic_blocked_domains: list[str] | None = None,
    telegram_mode: str = "mtproto",
    tun_interface_name: str = "tako-tun",
    mixed_port: int = 2080,
    vpn_probe_port: int = 2081,
    enable_ipv6_tun: bool = True,
    smartdns_available: bool = True,
    preferred_smartdns_id: str | None = None,
    hard_blocked_tags: set[str] | None = None,
    resolved_vpn_ips: list[str] | None = None,
    xray_config_path: str | Path | None = None,
    geo_ru_tainted_tags: set[str] | tuple[str, ...] | list[str] | None = None,
    routing_mode: str | None = None,
    country_cc: str | None = None,
    geoip_local_srs_path: str | Path | None = None,
    local_country_action: str = "direct",
    default_policy: str | None = None,
    offload_enabled: bool = True,
    ai_route: str = "vpn_main",
    cdn_games_direct: bool = True,
    geo_services_mode: str = "auto_region",
    telegram_route: str | None = None,
    quic_policy: str = "reject",
    doh_port: int | None = None,
    stack_mode: str | None = None,
    vpn_sticky_ip: bool = True,
    verified_top5_tags: list[str] | tuple[str, ...] | set[str] | None = None,
    bundles: list[Any] | None = None,
) -> dict[str, Any]:
    """Generate sing-box 1.12+/1.14+ JSON configuration with 2-mode routing (VPN-first vs No-VPN DPI) and local rule_sets."""
    eff_country_cc = normalize_country_code(country_cc)
    eff_local_action = str(local_country_action or "direct").strip().lower()
    if eff_local_action not in ("direct", "vpn", "off"):
        eff_local_action = "direct"
    eff_default_policy = (
        str(default_policy).strip().lower()
        if default_policy is not None and str(default_policy).strip()
        else None
    )
    use_geoip_local = (
        eff_local_action != "off"
        and geoip_local_srs_path is not None
        and is_valid_geoip_srs(geoip_local_srs_path)
    )
    use_geosite_ru = eff_country_cc in (None, "ru")
    vpn_nodes = vpn_nodes or []
    vpn_node_hosts, vpn_node_ips = extract_vpn_node_targets(vpn_nodes)
    eff_xray_path = (
        Path(xray_config_path)
        if xray_config_path is not None
        else (Path(output_path).parent / "xray.json" if output_path is not None else None)
    )
    xray_hosts, xray_ips = extract_xray_server_targets(eff_xray_path)
    vpn_node_hosts |= xray_hosts
    vpn_node_ips |= xray_ips

    bypass_list = sorted(
        {
            d
            for d in (_norm_domain(item) for item in [*(bypass_domains or []), *vpn_node_hosts])
            if d
        }
    )

    def _is_bypassed(dom: str) -> bool:
        low = _norm_domain(dom)
        return any(low == b or low.endswith("." + b) for b in bypass_list)

    catalog_map = dns_catalog
    if catalog_map is None:
        from netdoctor.orchestrators import BUILTIN_DNS_CATALOG

        catalog_map = {s["id"]: s for s in BUILTIN_DNS_CATALOG}

    def _is_unbridged_xray_only(n: VpnNode) -> bool:
        raw_ob = n.raw_outbound if isinstance(n.raw_outbound, dict) else {}
        tr = raw_ob.get("transport")
        tr_type = str(tr.get("type") or "").strip().lower() if isinstance(tr, dict) else ""
        proto = str(n.protocol or raw_ob.get("type") or "").strip().lower()
        enc = str(raw_ob.get("encryption") or "").strip().lower() if proto == "vless" else ""
        return (tr_type in ("xhttp", "splithttp") or (proto == "vless" and enc not in ("", "none"))) and not xray_bridge_ports

    usable_vpn_nodes = [
        n
        for n in vpn_nodes
        if getattr(n, "enabled", True) and not is_placeholder_node(n) and not _is_unbridged_xray_only(n)
    ]

    def _node_is_non_ru_valid(n: VpnNode) -> bool:
        raw_ob = n.raw_outbound if isinstance(n.raw_outbound, dict) else {}
        ob_type = str(raw_ob.get("type") or n.protocol or "").strip().lower()
        proto = str(n.protocol or "").strip().lower()
        if ob_type in _FORBIDDEN_OUTBOUND_TYPES or proto in _FORBIDDEN_OUTBOUND_TYPES:
            return False
        if ob_type not in _ALLOWED_SINGBOX_NODE_TYPES:
            return False
        raw_region = getattr(n, "region", None)
        if raw_region and raw_region != "other":
            region = str(raw_region).lower()
        else:
            region = infer_node_region(getattr(n, "display_name", "") or n.tag, n.server)
        return region != "ru"

    # Fail-Closed must reflect what is actually emitted: RU-region / invalid nodes never enter vpn-auto.
    usable_vpn_nodes = [n for n in usable_vpn_nodes if _node_is_non_ru_valid(n)]
    has_usable_vpn = bool(usable_vpn_nodes)
    dead_tags = set(quarantined_tags or ()) | set(hard_blocked_tags or ())
    has_alive_vpn = any(
        str(getattr(n, "tag", "") or "").strip() not in dead_tags
        for n in usable_vpn_nodes
    )
    tainted_ru_tags = set(geo_ru_tainted_tags or ())
    has_clean_ai_vpn = any(
        (t := str(getattr(n, "tag", "") or "").strip()) not in dead_tags
        and t not in tainted_ru_tags
        for n in usable_vpn_nodes
    )
    is_vpn_first = has_usable_vpn and (str(routing_mode or "").strip().lower() not in ("no_vpn", "dpi_only"))
    vpn_first_degraded = is_vpn_first and (not has_alive_vpn)
    if vpn_first_degraded:
        _log.warning(
            "All enabled VPN nodes are dead/quarantined (0 alive); degrading vpn_first: "
            "dns.final -> dns-local and disabling TLS/HTTP VPN catch-all."
        )
    eff_ai_route = str(ai_route or "vpn_main").strip().lower()
    if eff_ai_route == "vpn_ai":
        eff_ai_route = "vpn_main"
    if eff_ai_route not in ("vpn_main", "smartdns", "direct"):
        eff_ai_route = "vpn_main"
    eff_stack_low = str(stack_mode or "").strip().lower()
    eff_mode_low = str(routing_mode or "").strip().lower()
    eff_is_hybrid = (
        eff_stack_low == "hybrid"
        or (not eff_stack_low and eff_mode_low in ("vpn_first", "hybrid"))
    ) and eff_stack_low != "dpi_only" and eff_mode_low != "dpi_only"
    ai_fail_closed = (
        eff_is_hybrid
        and (not has_usable_vpn or not has_alive_vpn or not has_clean_ai_vpn)
        and eff_ai_route not in ("direct", "smartdns")
    )
    eff_tg_route = _resolve_effective_telegram_route(telegram_route, telegram_mode)
    reject_quic = str(quic_policy or "reject").strip().lower() != "allow"
    effective_smartdns_available = (
        bool(smartdns_available) if (not is_vpn_first or eff_ai_route == "smartdns") else False
    )

    buckets = _collect_singbox_domain_buckets(
        decisions,
        bypass_list=bypass_list,
        enable_byedpi=enable_byedpi,
        smartdns_domains=smartdns_domains,
        quic_blocked_domains=quic_blocked_domains,
        catalog_map=catalog_map,
        bundle_rules=bundle_rules,
        bundles=bundles,
        vpn_processes=vpn_processes,
        is_vpn_first=is_vpn_first,
        country_cc=eff_country_cc,
        offload_enabled=offload_enabled,
        cdn_games_direct=cdn_games_direct,
        geo_services_mode=geo_services_mode,
        telegram_route=eff_tg_route,
        telegram_mode=telegram_mode,
        ai_route=ai_route,
    )
    vpn_override_doms_inline: set[str] = set(buckets.get("vpn_override_domains") or ())
    per_dns_domains: dict[str, list[str]] = buckets["per_dns_domains"]
    per_dns_override_hosts: set[str] = buckets["per_dns_override_hosts"]
    explicit_smartdns_hosts: set[str] = buckets["explicit_smartdns_hosts"]
    effective_smartdns_hosts: list[str] = [] if is_vpn_first else buckets["effective_smartdns_hosts"]
    smartdns_provider_domains: dict[str, list[str]] = {} if is_vpn_first else buckets["smartdns_provider_domains"]
    vpn_select_set: set[str] = buckets["vpn_select_set"]
    direct_domains_set: set[str] = buckets["direct_domains_set"]
    dpi_domains_set: set[str] = buckets["dpi_domains_set"]
    vpn_select_domains = sorted(vpn_select_set)
    all_vpn_route_domains = buckets["all_vpn_route_domains"]
    doh_domains: list[str] = buckets["doh_domains"]
    quic_reject_domains = sorted(buckets["quic_reject_set"])

    primary_server = (doh_server or "1.1.1.1").strip()
    primary_path = doh_path or "/dns-query"
    primary_port: int | None = int(doh_port) if doh_port is not None else None
    primary_tls_sni: str | None = (
        doh_tls_sni.strip()
        if isinstance(doh_tls_sni, str) and doh_tls_sni.strip() and not _is_ip_address(doh_tls_sni)
        else None
    )

    if primary_server.startswith(("http://", "https://")):
        parsed_primary = urllib.parse.urlparse(primary_server)
        if parsed_primary.hostname:
            primary_server = parsed_primary.hostname
        if parsed_primary.path and primary_path == "/dns-query":
            primary_path = parsed_primary.path
        if parsed_primary.port:
            primary_port = parsed_primary.port

    if dns_type == "https":
        if not _is_ip_address(primary_server):
            if not primary_tls_sni:
                primary_tls_sni = primary_server
            resolved_ip: str | None = None
            if catalog_map:
                for srv in catalog_map.values():
                    cand_url = str(srv.get("doh_url") or "")
                    if cand_url.startswith("https://"):
                        parsed_cand = urllib.parse.urlparse(cand_url)
                        if (parsed_cand.hostname or "").lower() == primary_server.lower() and _is_ip_address(
                            str(srv.get("ip") or "")
                        ):
                            resolved_ip = str(srv["ip"]).strip()
                            break
            if not resolved_ip:
                resolved_ip = _resolve_host_ipv4(primary_server)
            if resolved_ip:
                primary_server = resolved_ip
        elif extra_dns_servers_sni and not primary_tls_sni and catalog_map:
            for srv in catalog_map.values():
                if str(srv.get("ip") or "").strip() == primary_server:
                    cand_url = str(srv.get("doh_url") or "")
                    if cand_url.startswith("https://"):
                        parsed_cand = urllib.parse.urlparse(cand_url)
                        cand_path = parsed_cand.path or "/dns-query"
                        if cand_path == primary_path and parsed_cand.hostname and not _is_ip_address(parsed_cand.hostname):
                            primary_tls_sni = parsed_cand.hostname
                            break

    infra_low = {p.lower() for p in DEFAULT_BYPASS_PROCESSES} | set(INFRA_PROCESS_NAMES)
    vpn_proc_list: list[str] = []
    seen_vpn_procs: set[str] = set()
    for p in vpn_processes or []:
        clean_p = Path(str(p or "").strip().replace("\\", "/")).name.strip()
        low_p = clean_p.lower()
        if clean_p and low_p not in infra_low and not is_self_excluded_process(clean_p) and low_p not in seen_vpn_procs:
            seen_vpn_procs.add(low_p)
            vpn_proc_list.append(clean_p)

    def _build_catalog_dns_entry(
        srv: dict[str, Any],
        tag: str,
        *,
        allow_broken_doh: bool = True,
    ) -> dict[str, Any] | None:
        badges = list(srv.get("badges") or [])
        doh_url = str(srv.get("doh_url") or "")
        srv_https = ("DoH" in badges) or doh_url.startswith("https://")
        if not allow_broken_doh and bool(srv.get("doh_broken")):
            srv_https = False
        srv_path = "/dns-query"
        srv_port: int | None = None
        srv_sni: str | None = None
        parsed_host: str | None = None
        if doh_url.startswith("https://"):
            parsed = urllib.parse.urlparse(doh_url)
            if parsed.path:
                srv_path = parsed.path
            if parsed.port:
                srv_port = parsed.port
            parsed_host = parsed.hostname
            if parsed_host and not _is_ip_address(parsed_host):
                srv_sni = parsed_host

        srv_ip = str(srv.get("ip") or "").strip()
        if not _is_ip_address(srv_ip):
            host_to_resolve = srv_ip or parsed_host
            if host_to_resolve:
                if _is_ip_address(host_to_resolve):
                    srv_ip = host_to_resolve
                else:
                    if srv_https and not srv_sni:
                        srv_sni = host_to_resolve
                    cat_ip: str | None = None
                    for cat_srv in (catalog_map or {}).values():
                        cat_url = str(cat_srv.get("doh_url") or "")
                        if cat_url.startswith("https://"):
                            parsed_cat = urllib.parse.urlparse(cat_url)
                            if (parsed_cat.hostname or "").lower() == host_to_resolve.lower() and _is_ip_address(
                                str(cat_srv.get("ip") or "")
                            ):
                                cat_ip = str(cat_srv["ip"]).strip()
                                break
                    srv_ip = cat_ip or _resolve_host_ipv4(host_to_resolve) or ""
        if not srv_ip:
            return None
        if not extra_dns_servers_sni and parsed_host is None:
            srv_sni = None
        return _build_singbox_dns_server_entry(
            tag=tag,
            server=srv_ip,
            dns_type="https" if srv_https else "udp",
            doh_path=srv_path,
            tls_sni=srv_sni if srv_https else None,
            server_port=srv_port,
        )

    # 1. DNS configuration (Split-DNS by default: dns.final == "dns-local")
    # Never place an ai_bypass/smartdns or (when unfiltered exists) filtered server into dns-doh automatically.
    from netdoctor.orchestrators import is_filtered_dns_server, is_smartdns_server

    primary_dns_entry: dict[str, Any] | None = None
    if primary_is_smartdns:
        cand_list: list[dict[str, Any]] = []
        if isinstance(base_dns, dict):
            cand_list.append(base_dns)
        cand_list.extend(catalog_map.values())
        unfiltered_cands = [
            c for c in cand_list
            if isinstance(c, dict)
            and not is_smartdns_server(c)
            and not is_filtered_dns_server(c)
            and not c.get("doh_broken")
            and str(c.get("doh_url") or "").strip().startswith("https://")
        ]
        fallback_cands = [
            c for c in cand_list
            if isinstance(c, dict)
            and not is_smartdns_server(c)
            and not c.get("doh_broken")
            and str(c.get("doh_url") or "").strip().startswith("https://")
        ]
        for cand_srv in [*unfiltered_cands, *fallback_cands]:
            primary_dns_entry = _build_catalog_dns_entry(cand_srv, "dns-doh", allow_broken_doh=False)
            if primary_dns_entry is not None:
                break
    if primary_dns_entry is None:
        primary_dns_entry = _build_singbox_dns_server_entry(
            tag="dns-doh",
            server=primary_server,
            dns_type=dns_type,
            doh_path=primary_path,
            tls_sni=primary_tls_sni,
            server_port=primary_port,
        )
    dns_servers: list[dict[str, Any]] = [
        primary_dns_entry,
        {"type": "local", "tag": "dns-local"},
    ]
    vpn_dns_tag = "dns-doh"
    vpn_outbound_resolver = "dns-doh"
    def _same_dns_endpoint(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
        if not isinstance(a, dict) or not isinstance(b, dict):
            return False
        return {k: v for k, v in a.items() if k != "tag"} == {k: v for k, v in b.items() if k != "tag"}

    base_entry: dict[str, Any] | None = None
    if isinstance(base_dns, dict) and str(base_dns.get("category") or "").strip().lower() != "ai_bypass":
        base_entry = _build_catalog_dns_entry(base_dns, "dns-base", allow_broken_doh=False)
    base_matches_primary = _same_dns_endpoint(base_entry, primary_dns_entry)
    if base_entry is not None and not base_matches_primary:
        dns_servers.append(base_entry)
        vpn_outbound_resolver = "dns-base"
    elif base_entry is not None:
        vpn_outbound_resolver = "dns-doh"
    else:
        vpn_outbound_resolver = "dns-local"

    _RU_DNS_SERVERS = {"195.208.4.1", "195.208.5.1"}

    def _is_ru_resolver(entry: dict[str, Any] | None) -> bool:
        if not isinstance(entry, dict):
            return False
        srv = str(entry.get("server") or "").strip()
        sni = str((entry.get("tls") or {}).get("server_name") or "").strip().lower()
        return srv in _RU_DNS_SERVERS or sni.endswith(".ru")

    if has_usable_vpn:
        vpn_dns_base = base_entry if (base_entry is not None and not _is_ru_resolver(base_entry)) else (
            primary_dns_entry if not _is_ru_resolver(primary_dns_entry) else None
        )
        if vpn_dns_base is not None:
            dns_vpn_entry = dict(vpn_dns_base)
            dns_vpn_entry["tag"] = "dns-vpn"
            dns_vpn_entry["detour"] = "vpn-select"
        else:
            dns_vpn_entry = {
                "type": "https",
                "tag": "dns-vpn",
                "server": "1.1.1.1",
                "path": "/dns-query",
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                "detour": "vpn-select",
            }
        dns_servers.append(dns_vpn_entry)
        vpn_dns_tag = "dns-doh" if vpn_first_degraded else "dns-vpn"
    elif base_entry is not None and not base_matches_primary:
        vpn_dns_tag = "dns-base"
    elif base_entry is not None:
        vpn_dns_tag = "dns-doh"
    else:
        vpn_dns_tag = "dns-local"

    dns_rules: list[dict[str, Any]] = []
    use_local_rulesets = ruleset_dir is not None and str(ruleset_dir).strip() != ""
    rs_dir = Path(ruleset_dir).resolve() if use_local_rulesets else None

    if bypass_list:
        dns_rules.append(
            {
                "domain_suffix": bypass_list,
                "server": "dns-local",
            }
        )

    protected_dns_procs = list(dict.fromkeys([*PROTECTED_UNLOCKER_PROCESSES, *(extra_bypass_processes or [])]))
    if protected_dns_procs:
        dns_rules.append(
            {
                "process_name": protected_dns_procs,
                "server": "dns-local",
            }
        )

    def _with_vpn_dns_strategy(rule: dict[str, Any]) -> dict[str, Any]:
        # Per-rule `strategy` is deprecated in sing-box 1.14+; global dns.strategy handles IPv4-only.
        return rule

    smartdns_server_tag: str | None = None
    smartdns_provider_tags: dict[str, str] = {}
    dead_smartdns_provider_domains: list[str] = []
    fallback_per_dns_domains: list[str] = []
    dead_smartdns_per_dns_domains: list[str] = []
    dead_smartdns_route_domains: list[str] = []
    per_dns_rules: list[dict[str, Any]] = []

    br_direct_dns_procs = [
        p
        for p in ((bundle_rules or {}).get("direct_processes") or [])
        if str(p or "").strip().lower() not in infra_low and not is_self_excluded_process(str(p or ""))
    ]
    br_direct_dns_regexes = list((bundle_rules or {}).get("direct_path_regexes") or [])
    br_direct_doms = list(
        dict.fromkeys(
            [
                *sorted(direct_domains_set),
                *(
                    _norm_domain(str(d or ""))
                    for d in ((bundle_rules or {}).get("direct_domains") or [])
                    if _norm_domain(str(d or ""))
                ),
            ]
        )
    )
    br_vpn_dns_procs = list(
        dict.fromkeys(
            [
                *vpn_proc_list,
                *(
                    p
                    for p in ((bundle_rules or {}).get("vpn_processes") or [])
                    if str(p or "").strip().lower() not in infra_low and not is_self_excluded_process(str(p or ""))
                ),
            ]
        )
    )
    br_vpn_dns_regexes = list((bundle_rules or {}).get("vpn_path_regexes") or [])
    br_vpn_dns_doms = list(
        dict.fromkeys(
            [
                *sorted(vpn_select_set),
                *(
                    _norm_domain(str(d or ""))
                    for d in ((bundle_rules or {}).get("vpn_domains") or [])
                    if _norm_domain(str(d or "")) and not _is_bypassed(str(d or ""))
                ),
            ]
        )
    )
    ru_direct_list = list(get_ru_direct_domains()) if use_geosite_ru else []
    pinned_direct_inline = set(buckets.get("pinned_direct_domains") or ())
    pinned_vpn_inline = set(buckets.get("pinned_vpn_domains") or ()) - pinned_direct_inline
    pinned_override_ai_inline = pinned_direct_inline | pinned_vpn_inline
    ai_root_affinity_inline = bool(is_vpn_first and not ai_fail_closed and eff_ai_route == "vpn_main")
    ai_doms_inline_base = [
        d for d in (_norm_domain(x) for x in get_ai_cluster_domains(country_cc=eff_country_cc))
        if d
        and not _is_bypassed(d)
        and d not in pinned_override_ai_inline
        and (not ai_fail_closed or d not in AI_FAIL_CLOSED_EXCLUDED_DOMAINS)
    ]
    ai_root_doms_inline: list[str] = []
    if ai_root_affinity_inline:
        locked_roots_inline = get_locked_session_roots(
            load_service_catalog(),
            ai_route_active=True,
            country_cc=eff_country_cc,
        )
        ai_root_doms_inline = sorted(
            r
            for r, kind in locked_roots_inline.items()
            if kind == "ai" and not _is_bypassed(r) and r not in pinned_override_ai_inline
        )
    ai_doms_inline = sorted(set(ai_doms_inline_base) | set(ai_root_doms_inline))
    ai_doms_inline_set_all = set(ai_doms_inline)
    if ai_root_affinity_inline and ai_doms_inline:
        quic_reject_domains = sorted(set(quic_reject_domains) | ai_doms_inline_set_all)
    direct_cdn_inline = (
        {_norm_domain(d) for d in get_direct_cdn_domains(country_cc=eff_country_cc) if _norm_domain(d)}
        if cdn_games_direct
        else set()
    )
    direct_preserve_inline = pinned_direct_inline | direct_cdn_inline | dpi_domains_set
    exact_demoted_hosts = sorted(
        h
        for h in (
            (
                set(buckets.get("demoted_direct_domains") or ())
                | set(buckets.get("demoted_dpi_domains") or ())
            )
            - pinned_vpn_inline
        )
        if ((h in direct_preserve_inline)
        or not any(h == a or h.endswith("." + a) for a in ai_doms_inline_set_all))
        and not (is_vpn_first and has_usable_vpn and eff_tg_route != "direct" and _is_tg_ws_fronting_host(h))
    )
    def _select_smartdns_entry(cat_map: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
        def _is_smart_cand_ok(cand: Any) -> bool:
            return (
                isinstance(cand, dict)
                and not cand.get("doh_broken")
                and cand.get("pool_enabled", True) is not False
                and cand.get("alive") is not False
                and cand.get("proxy_valid") is not False
            )

        pref_clean = (preferred_smartdns_id or "").strip()
        if pref_clean:
            pref_entry = cat_map.get(pref_clean)
            if _is_smart_cand_ok(pref_entry) and is_smartdns_server(pref_entry):
                return pref_entry
        ai_cands = [
            s
            for s in cat_map.values()
            if is_smartdns_server(s) and _is_smart_cand_ok(s)
        ]
        ai_cands.sort(
            key=lambda s: (
                0 if s.get("proxy_valid") is True else 1,
                0 if str(s.get("doh_url") or "").strip().startswith("https://") else 1,
                float(s["ping_ms"]) if s.get("ping_ms") is not None else 9999.0,
                str(s.get("id") or ""),
            )
        )
        return ai_cands[0] if ai_cands else None

    ai_dns_tag = "dns-doh"
    ai_outbound = "direct"
    if eff_ai_route == "vpn_main":
        ai_dns_tag = vpn_dns_tag if has_usable_vpn else "dns-doh"
        ai_outbound = "vpn-select" if has_usable_vpn else "direct"
    elif eff_ai_route == "smartdns":
        ai_outbound = "direct"
        if is_vpn_first and effective_smartdns_available:
            _ai_smart_cand = _select_smartdns_entry(catalog_map or {})
            if _ai_smart_cand is not None:
                _ai_smart_entry = _build_catalog_dns_entry(_ai_smart_cand, "dns-smartdns", allow_broken_doh=False)
                if _ai_smart_entry is not None:
                    dns_servers.append(_ai_smart_entry)
                    smartdns_server_tag = "dns-smartdns"
        ai_dns_tag = smartdns_server_tag or "dns-doh"
    else:  # direct
        ai_dns_tag = "dns-doh"
        ai_outbound = "direct"

    def _ai_dns_rule(rule: dict[str, Any]) -> dict[str, Any]:
        return _with_vpn_dns_strategy(rule) if ai_dns_tag == "dns-vpn" else rule

    _LOCAL_DNS_ZONE_SUFFIXES = (
        ".local",
        ".lan",
        ".home",
        ".home.arpa",
        ".localdomain",
        ".internal",
        ".intranet",
        ".corp",
    )
    _vpn_exact_cand = (
        set(buckets.get("vpn_override_domains") or ())
        | set(buckets.get("vpn_select_set") or ())
        | set(buckets.get("auto_vpn_domains") or ())
        | set(br_vpn_dns_doms)
    ) - pinned_direct_inline
    _direct_base_cand = (
        set(direct_domains_set)
        | set(dpi_domains_set)
        | set(br_direct_doms)
    ) - pinned_vpn_inline
    vpn_exact_override_doms = (
        sorted(
            v
            for v in _vpn_exact_cand
            if ((v in pinned_vpn_inline) or not any(v == a or v.endswith("." + a) for a in ai_doms_inline_set_all))
            and any(v != d and v.endswith("." + d) for d in _direct_base_cand)
        )
        if is_vpn_first
        else []
    )

    if is_vpn_first:
        # Mode «С VPN»: explicit DPI -> dns-doh; RU/local/game-cdn -> dns-local; non-RU rs-direct -> dns-doh;
        # AI (+ AI roots) -> ai_dns_tag; final -> dns-vpn (or dns-doh when degraded so ISP DNS never leaks).
        dns_rules.append(
            {
                "domain": ["localhost"],
                "domain_suffix": list(_LOCAL_DNS_ZONE_SUFFIXES),
                "server": "dns-local",
            }
        )
        dpi_doh_only = sorted(dpi_domains_set - set(br_vpn_dns_doms))
        if use_local_rulesets:
            dns_rules.append({"rule_set": ["rs-doh"], "server": "dns-doh"})
            if pinned_vpn_inline:
                dns_rules.append(
                    _with_vpn_dns_strategy({"domain_suffix": sorted(pinned_vpn_inline), "server": vpn_dns_tag})
                )
            if vpn_exact_override_doms:
                dns_rules.append(
                    _with_vpn_dns_strategy({"domain": vpn_exact_override_doms, "server": vpn_dns_tag})
                )
            if use_geosite_ru:
                dns_rules.append({"rule_set": ["geosite-ru"], "server": "dns-local"})
            dns_rules.append({"rule_set": ["rs-direct"], "server": "dns-doh"})
            if ai_dns_tag != "dns-local":
                dns_rules.append(_ai_dns_rule({"rule_set": ["rs-ai"], "server": ai_dns_tag}))
            dns_rules.append(
                _with_vpn_dns_strategy({"rule_set": ["rs-vpn", "rs-apps-vpn", "rs-bundles-tcp-vpn"], "server": vpn_dns_tag})
            )
            # Standard SagerNet game category list -> local ISP GeoDNS (zero game-specific hardcode).
            if cdn_games_direct:
                dns_rules.append({"rule_set": ["geosite-category-games"], "server": "dns-local"})
            if eff_country_cc and eff_local_action != "off":
                dns_rules.append({"domain_suffix": [f".{eff_country_cc}"], "server": "dns-local"})
        else:
            if dpi_doh_only:
                dns_rules.append({"domain_suffix": dpi_doh_only, "server": "dns-doh"})
            if pinned_vpn_inline:
                dns_rules.append(
                    _with_vpn_dns_strategy({"domain_suffix": sorted(pinned_vpn_inline), "server": vpn_dns_tag})
                )
            if ai_doms_inline and ai_dns_tag != "dns-local":
                dns_rules.append(_ai_dns_rule({"domain_suffix": ai_doms_inline, "server": ai_dns_tag}))
            if ru_direct_list:
                dns_rules.append({"domain_suffix": sorted(set(ru_direct_list)), "server": "dns-local"})
            non_ru_direct_inline = sorted(set(br_direct_doms) - set(ru_direct_list))
            if non_ru_direct_inline:
                dns_rules.append({"domain_suffix": non_ru_direct_inline, "server": "dns-doh"})
            if br_vpn_dns_procs:
                dns_rules.append(_with_vpn_dns_strategy({"process_name": br_vpn_dns_procs, "server": vpn_dns_tag}))
            if br_vpn_dns_regexes:
                dns_rules.append(_with_vpn_dns_strategy({"process_path_regex": br_vpn_dns_regexes, "server": vpn_dns_tag}))
            if br_vpn_dns_doms:
                dns_rules.append(_with_vpn_dns_strategy({"domain_suffix": br_vpn_dns_doms, "server": vpn_dns_tag}))
            if eff_country_cc and eff_local_action != "off":
                dns_rules.append({"domain_suffix": [f".{eff_country_cc}"], "server": "dns-local"})
        dns_final = "dns-doh" if (vpn_first_degraded or eff_default_policy in ("direct", "dpi")) else vpn_dns_tag
    else:
        # Mode «Без VPN»: dns.final == dns-doh to prevent ISP poisoning of unknown non-RU domains;
        # geosite-ru, rs-direct, and local zones stay on dns-local.
        dns_rules.append(
            {
                "domain": ["localhost"],
                "domain_suffix": list(_LOCAL_DNS_ZONE_SUFFIXES),
                "server": "dns-local",
            }
        )
        if use_local_rulesets:
            direct_dns_rs = (["geosite-ru", "rs-direct"] if use_geosite_ru else ["rs-direct"])
            dns_rules.append({"rule_set": direct_dns_rs, "server": "dns-local"})
        else:
            ru_and_direct = sorted({*ru_direct_list, *br_direct_doms})
            if ru_and_direct:
                dns_rules.append({"domain_suffix": ru_and_direct, "server": "dns-local"})

        if effective_smartdns_available and (effective_smartdns_hosts or smartdns_provider_domains or use_local_rulesets):
            cat_map = catalog_map or {}

            def _is_smart_cand_ok(cand: Any) -> bool:
                return (
                    isinstance(cand, dict)
                    and not cand.get("doh_broken")
                    and cand.get("pool_enabled", True) is not False
                    and cand.get("alive") is not False
                    and cand.get("proxy_valid") is not False
                )

            for prov_id in sorted(smartdns_provider_domains):
                prov_srv = cat_map.get(prov_id)
                if _SAFE_TAG_RE.fullmatch(str(prov_id)) and _is_smart_cand_ok(prov_srv):
                    prov_tag = f"dns-smartdns-{prov_id}"
                    prov_entry = _build_catalog_dns_entry(prov_srv, prov_tag, allow_broken_doh=False)
                    if prov_entry is not None:
                        dns_servers.append(prov_entry)
                        smartdns_provider_tags[prov_id] = prov_tag
                        continue
                dead_smartdns_provider_domains.extend(smartdns_provider_domains[prov_id])

            smart_cand: dict[str, Any] | None = None
            pref_clean = (preferred_smartdns_id or "").strip()
            if pref_clean:
                pref_entry = cat_map.get(pref_clean)
                if _is_smart_cand_ok(pref_entry) and is_smartdns_server(pref_entry):
                    smart_cand = pref_entry

            if smart_cand is None:
                ai_cands = [
                    s
                    for s in cat_map.values()
                    if is_smartdns_server(s) and _is_smart_cand_ok(s)
                ]
                ai_cands.sort(
                    key=lambda s: (
                        0 if s.get("proxy_valid") is True else 1,
                        0 if str(s.get("doh_url") or "").strip().startswith("https://") else 1,
                        float(s["ping_ms"]) if s.get("ping_ms") is not None else 9999.0,
                        str(s.get("id") or ""),
                    )
                )
                smart_cand = ai_cands[0] if ai_cands else None

            if smart_cand is not None:
                smart_entry = _build_catalog_dns_entry(smart_cand, "dns-smartdns", allow_broken_doh=False)
                if smart_entry is not None:
                    dns_servers.append(smart_entry)
                    smartdns_server_tag = "dns-smartdns"
        elif smartdns_provider_domains:
            for doms in smartdns_provider_domains.values():
                dead_smartdns_provider_domains.extend(doms)

        dead_smartdns_per_dns_domains = list(dead_smartdns_provider_domains)
        if per_dns_domains:
            cat_lookup = catalog_map or {}
            for dns_id in sorted(per_dns_domains):
                srv = cat_lookup.get(dns_id)
                if not isinstance(srv, dict):
                    fallback_per_dns_domains.extend(per_dns_domains[dns_id])
                    continue
                is_ai_srv = str(srv.get("category") or "").strip().lower() == "ai_bypass"
                if srv.get("alive") is False or (is_ai_srv and not effective_smartdns_available):
                    if is_ai_srv:
                        dead_smartdns_per_dns_domains.extend(per_dns_domains[dns_id])
                    else:
                        fallback_per_dns_domains.extend(per_dns_domains[dns_id])
                    continue
                tag = f"dns-{dns_id}"
                srv_entry = _build_catalog_dns_entry(srv, tag, allow_broken_doh=False)
                if srv_entry is None:
                    if is_ai_srv:
                        dead_smartdns_per_dns_domains.extend(per_dns_domains[dns_id])
                    else:
                        fallback_per_dns_domains.extend(per_dns_domains[dns_id])
                    continue

                dns_servers.append(srv_entry)
                per_dns_rules.append(
                    {
                        "domain_suffix": sorted(set(per_dns_domains[dns_id])),
                        "server": tag,
                    }
                )
        if fallback_per_dns_domains:
            doh_domains = sorted(set(doh_domains).union(fallback_per_dns_domains))

        if use_local_rulesets:
            for prov_id, prov_tag in smartdns_provider_tags.items():
                dns_rules.append({"rule_set": [f"rs-smartdns-{prov_id}"], "server": prov_tag})
            if smartdns_server_tag:
                dns_rules.append({"rule_set": ["rs-smartdns"], "server": smartdns_server_tag})
        else:
            for prov_id, prov_tag in smartdns_provider_tags.items():
                prov_doms = smartdns_provider_domains.get(prov_id) or []
                if prov_doms:
                    dns_rules.append({"domain_suffix": prov_doms, "server": prov_tag})
            if effective_smartdns_hosts and smartdns_server_tag:
                dns_rules.append(
                    {
                        "domain_suffix": effective_smartdns_hosts,
                        "server": smartdns_server_tag,
                    }
                )

        if dead_smartdns_per_dns_domains and smartdns_server_tag:
            dns_rules.append(
                {
                    "domain_suffix": sorted(set(dead_smartdns_per_dns_domains)),
                    "server": smartdns_server_tag,
                }
            )

        dns_rules.extend(per_dns_rules)

        if use_local_rulesets:
            if fallback_per_dns_domains:
                dns_rules.append({"domain_suffix": sorted(set(fallback_per_dns_domains)), "server": "dns-doh"})
            dns_rules.append({"rule_set": ["rs-doh"], "server": "dns-doh"})
        else:
            smart_inline_set = (
                set(effective_smartdns_hosts)
                | set(dead_smartdns_per_dns_domains)
                | {h for pid in smartdns_provider_tags for h in smartdns_provider_domains.get(pid, ())}
            )
            non_smart_doh = [d for d in doh_domains if d not in smart_inline_set]
            if non_smart_doh:
                dns_rules.append({"domain_suffix": non_smart_doh, "server": "dns-doh"})
        if eff_country_cc and eff_local_action != "off":
            dns_rules.append({"domain_suffix": [f".{eff_country_cc}"], "server": "dns-local"})
        dns_final = "dns-doh"

    dns_config: dict[str, Any] = {
        "servers": dns_servers,
        "rules": dns_rules,
        "final": dns_final,
    }
    if not enable_ipv6_tun or dns_final == "dns-vpn":
        # Prevent AAAA answers leaking over host IPv6/Teredo or datacenter-banned IPv6 on VPN egress.
        dns_config["strategy"] = "ipv4_only"

    # 2. Inbounds (safe mixed TUN + MTU 1380 by default, IPv6 enabled only when host has global IPv6)
    resolved_stack = tun_stack if tun_stack in ("mixed", "gvisor", "system") else "mixed"
    inbounds: list[dict[str, Any]] = []
    if enable_tun:
        tun_addrs = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"] if enable_ipv6_tun else ["172.19.0.1/30"]
        route_excludes = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ]
        if enable_ipv6_tun:
            route_excludes.extend(["::1/128", "fc00::/7", "fe80::/10"])
        seen_tun_excl: set[str] = set(route_excludes)
        for raw_ip in [*sorted(vpn_node_ips), *(resolved_vpn_ips or [])]:
            cand = str(raw_ip or "").strip().strip("[]")
            if not cand:
                continue
            try:
                net_obj = ipaddress.ip_network(cand, strict=False)
            except ValueError:
                continue
            if net_obj.version == 6 and not enable_ipv6_tun:
                continue
            if any(net_obj.network_address in nr for nr in _NON_ROUTABLE_IP_NETS):
                continue
            cidr = str(net_obj)
            if cidr not in seen_tun_excl:
                seen_tun_excl.add(cidr)
                route_excludes.append(cidr)
        inbounds.append(
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": (tun_interface_name or "tako-tun").strip() or "tako-tun",
                "address": tun_addrs,
                "mtu": 1380,
                "auto_route": True,
                "strict_route": False,
                "endpoint_independent_nat": True,
                "stack": resolved_stack,
                "route_exclude_address": route_excludes,
            }
        )
    inbounds.append(
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": int(mixed_port),
        }
    )
    if has_usable_vpn:
        inbounds.append(
            {
                "type": "mixed",
                "tag": "vpn-probe-in",
                "listen": "127.0.0.1",
                "listen_port": int(vpn_probe_port),
            }
        )

    # 3. Outbounds & WireGuard endpoints (no fake tg-ws-out direct stub)
    outbounds: list[dict[str, Any]] = [
        {"type": "direct", "tag": "direct"},
    ]
    used_tags: set[str] = {"direct", "vpn-auto", "vpn-select", "vpn-probe"}
    enable_byedpi = False

    class _NodeEntry(NamedTuple):
        tag: str
        sub_id: str
        region: str
        priority: int
        enabled: bool
        is_placeholder: bool
        orig_idx: int

    dns_server_tags = {str(s.get("tag") or "") for s in dns_servers if isinstance(s, dict) and s.get("tag")}
    endpoints: list[dict[str, Any]] = []
    node_entries: list[_NodeEntry] = []

    for orig_idx, node in enumerate(vpn_nodes):
        raw_tag = str(node.tag or node.raw_outbound.get("tag") or node.protocol or "vpn-node")
        unique_tag = _unique_tag(raw_tag, used_tags)
        enabled = bool(getattr(node, "enabled", True))
        placeholder = is_placeholder_node(node)
        if not enabled or placeholder:
            continue

        sub_id = _sanitize_tag_part(node.subscription_id or "default")
        raw_region = getattr(node, "region", None)
        if raw_region and raw_region != "other":
            region = str(raw_region).lower()
        else:
            shown_name = getattr(node, "display_name", "") or node.tag
            region = infer_node_region(shown_name, node.server)

        ob = sanitize_outbound_dict(dict(node.raw_outbound), _root_tag=unique_tag.lower())
        ob_type_norm = str(ob.get("type") or node.protocol or "").strip().lower()
        proto_norm = str(node.protocol or "").strip().lower()
        if (
            ob_type_norm in _FORBIDDEN_OUTBOUND_TYPES
            or proto_norm in _FORBIDDEN_OUTBOUND_TYPES
            or ob_type_norm not in _ALLOWED_SINGBOX_NODE_TYPES
        ):
            logger.warning("Skipping disallowed VPN node %r (type=%r, protocol=%r)", unique_tag, ob_type_norm, proto_norm)
            continue
        ob["type"] = "wireguard" if ob_type_norm == "amneziawg" else ob_type_norm
        ob["tag"] = unique_tag
        is_wg = ob.get("type") == "wireguard" or proto_norm in ("wireguard", "amneziawg")
        tr = ob.get("transport")
        tr_type = str(tr.get("type") or "").strip().lower() if isinstance(tr, dict) else ""

        if xray_bridge_ports and unique_tag in xray_bridge_ports:
            outbounds.append(
                {
                    "type": "socks",
                    "tag": unique_tag,
                    "server": "127.0.0.1",
                    "server_port": int(xray_bridge_ports[unique_tag]),
                    "version": "5",
                }
            )
        elif tr_type in ("xhttp", "splithttp") or (
            ob.get("type") == "vless" and str(ob.get("encryption") or "").strip().lower() not in ("", "none")
        ):
            # sing-box 1.14.4 rejects xhttp/splithttp transports and PQ VLESS encryption natively; skip unless bridged via Xray.
            continue
        elif is_wg and use_wireguard_endpoints:
            try:
                wg_ep = sanitize_outbound_dict(
                    _build_wireguard_endpoint(
                        ob,
                        node,
                        extended_core=extended_core,
                        domain_resolver=vpn_outbound_resolver,
                        valid_dns_tags=dns_server_tags,
                    ),
                    _root_tag=unique_tag.lower(),
                )
            except (ValueError, TypeError, KeyError) as exc:
                logger.warning("Skipping malformed WireGuard node %r: %s", unique_tag, exc)
                continue
            ep_err = _validate_singbox_node_outbound(wg_ep, is_endpoint=True)
            if ep_err:
                logger.warning("Skipping invalid WireGuard node %r: %s", unique_tag, ep_err)
                continue
            endpoints.append(wg_ep)
        else:
            if not extended_core and ob.get("type") == "wireguard":
                for awg_key in _AMNEZIAWG_KEYS:
                    ob.pop(awg_key, None)
            srv_host = str(ob.get("server") or node.server or "").strip()
            if not srv_host:
                continue
            ob_err = _validate_singbox_node_outbound(ob, is_endpoint=False)
            if ob_err:
                logger.warning("Skipping invalid VPN node %r: %s", unique_tag, ob_err)
                continue
            dom_res = ob.get("domain_resolver")
            if dom_res is not None:
                dr_tag = dom_res.get("server") if isinstance(dom_res, dict) else dom_res
                if not (isinstance(dr_tag, str) and dr_tag in dns_server_tags):
                    ob["domain_resolver"] = vpn_outbound_resolver
            elif srv_host and not _is_ip_address(srv_host):
                ob["domain_resolver"] = vpn_outbound_resolver
            if ob.get("type") == "vless":
                ob.pop("encryption", None)
                if "packet_encoding" not in ob:
                    ob["packet_encoding"] = "xudp"
            tls_d = ob.get("tls")
            if (
                isinstance(tls_d, dict)
                and tls_d.get("enabled")
                and not (isinstance(tls_d.get("reality"), dict) and tls_d["reality"].get("enabled"))
            ):
                eff_sni = str(tls_d.get("server_name") or srv_host).strip() or srv_host
                eff_insecure = _resolve_tls_allow_insecure(tls_d, ob, sni=eff_sni)
                if eff_insecure:
                    tls_d["insecure"] = True
                elif "insecure" in tls_d and not isinstance(tls_d["insecure"], bool):
                    tls_d["insecure"] = False
            if isinstance(tls_d, dict):
                for k in list(tls_d.keys()):
                    if str(k).strip().lower() in _SINGBOX_STRIP_TLS_KEYS_LOW:
                        tls_d.pop(k, None)
            for k in list(ob.keys()):
                if str(k).strip().lower() in _SINGBOX_STRIP_TLS_KEYS_LOW:
                    ob.pop(k, None)
            outbounds.append(ob)

        raw_prio = getattr(node, "priority", 100)
        try:
            prio = int(raw_prio if raw_prio is not None else 100)
        except (TypeError, ValueError):
            prio = 100
        node_entries.append(_NodeEntry(unique_tag, sub_id, region, prio, enabled, placeholder, orig_idx))

    quarantined = set(quarantined_tags or ())
    hard_blocked = set(hard_blocked_tags or ())
    geo_ru_tainted = set(geo_ru_tainted_tags or ())
    eligible_entries = [e for e in node_entries if e.enabled and not e.is_placeholder]
    non_hard_blocked_entries = sorted(
        (e for e in eligible_entries if e.tag not in hard_blocked),
        key=lambda e: (e.priority, e.orig_idx),
    )
    active_entries = [e for e in non_hard_blocked_entries if e.tag not in quarantined]
    if not active_entries:
        # When all eligible nodes are soft-quarantined, allow fallback to non-hard-blocked nodes;
        # hard x509-broken nodes are never re-admitted into active selector groups.
        active_entries = list(non_hard_blocked_entries)
    active_tags = [e.tag for e in active_entries]

    if active_entries:
        all_grouped_ut: dict[tuple[str, str], list[str]] = {}
        for e in non_hard_blocked_entries:
            if e.region != "ru":
                all_grouped_ut.setdefault((e.sub_id, e.region), []).append(e.tag)

        grouped_ut: dict[tuple[str, str], list[str]] = {}
        for e in active_entries:
            if e.region != "ru":
                grouped_ut.setdefault((e.sub_id, e.region), []).append(e.tag)

        ut_group_tags: list[str] = []
        for (sub_id, region), g_tags in grouped_ut.items():
            clean_g_tags = [t for t in g_tags if t not in geo_ru_tainted and t not in quarantined]
            if not clean_g_tags:
                clean_g_tags = [
                    t for t in all_grouped_ut.get((sub_id, region), g_tags) if t not in geo_ru_tainted
                ]
            if not clean_g_tags:
                clean_g_tags = g_tags
            ut_tag = _unique_tag(f"ut-{sub_id}-{region}", used_tags)
            outbounds.append(
                {
                    "type": "urltest",
                    "tag": ut_tag,
                    "outbounds": clean_g_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": "10m",
                    "tolerance": 200,
                    "idle_timeout": "30m",
                    "interrupt_exist_connections": False,
                }
            )
            ut_group_tags.append(ut_tag)

        non_ru_by_tag_active = [
            e.tag for e in active_entries if e.region != "ru" and e.tag not in quarantined
        ]
        eligible_non_ru = [e.tag for e in non_hard_blocked_entries if e.region != "ru"]
        non_ru_node_tags = [t for t in non_ru_by_tag_active if t not in geo_ru_tainted]
        if not non_ru_node_tags:
            fallback_non_ru = [t for t in eligible_non_ru if t not in geo_ru_tainted]
            if fallback_non_ru:
                _log.warning(
                    "All non-quarantined non-RU VPN nodes are unavailable or Google-GeoIP tainted as RU; "
                    "falling back to non-RU nodes ignoring quarantine/cb_state for vpn-auto."
                )
                non_ru_node_tags = fallback_non_ru
        if not non_ru_node_tags:
            base_non_ru = non_ru_by_tag_active or eligible_non_ru
            if base_non_ru:
                _log.warning(
                    "All eligible non-RU-by-tag VPN nodes are Google-GeoIP tainted as RU; "
                    "falling back to base non-RU-by-tag nodes for vpn-auto."
                )
                non_ru_node_tags = base_non_ru
        verified_top5_pool: list[str] = []
        if verified_top5_tags:
            seen_v5: set[str] = set()
            for vt in verified_top5_tags:
                clean_vt = str(vt or "").strip()
                if clean_vt and clean_vt in non_ru_node_tags and clean_vt not in seen_v5:
                    seen_v5.add(clean_vt)
                    verified_top5_pool.append(clean_vt)
                    if len(verified_top5_pool) >= 5:
                        break
        auto_pool_tags = verified_top5_pool if verified_top5_pool else non_ru_node_tags
        if auto_pool_tags:
            outbounds.append(
                {
                    "type": "urltest",
                    "tag": "vpn-auto",
                    "outbounds": auto_pool_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": "10m",
                    "tolerance": 200,
                    "idle_timeout": "30m",
                    "interrupt_exist_connections": False,
                }
            )

        if vpn_sticky_ip and auto_pool_tags:
            default_outbound = auto_pool_tags[0]
        else:
            default_outbound = "vpn-auto" if auto_pool_tags else "direct"
        if (vpn_selection_mode or "auto").strip().lower() == "priority":
            safe_priority_entries = [
                e
                for e in active_entries
                if e.tag not in quarantined and e.region != "ru" and e.tag not in geo_ru_tainted
            ]
            safe_priority_tags = {e.tag for e in safe_priority_entries}
            pref = (preferred_vpn_node or "").strip()
            if pref and pref in safe_priority_tags:
                default_outbound = pref
            else:
                prio_match = next((e.tag for e in safe_priority_entries if e.priority < 100), None)
                if prio_match is not None:
                    default_outbound = prio_match

        select_outbounds = list(
            dict.fromkeys(
                [*(["vpn-auto"] if auto_pool_tags else []), *ut_group_tags, *auto_pool_tags, *active_tags, "direct"]
            )
        )
        if default_outbound not in select_outbounds:
            default_outbound = "vpn-auto" if "vpn-auto" in select_outbounds else "direct"
        if default_outbound == "direct" and eff_is_hybrid and eff_ai_route not in ("direct", "smartdns"):
            ai_fail_closed = True
        outbounds.append(
            {
                "type": "selector",
                "tag": "vpn-select",
                "outbounds": select_outbounds,
                "default": default_outbound,
            }
        )
        probe_node_tags = [e.tag for e in non_hard_blocked_entries]
        probe_outbounds = list(
            dict.fromkeys([*(["vpn-auto"] if auto_pool_tags else []), *auto_pool_tags, *probe_node_tags, "direct"])
        )
        probe_default = (
            default_outbound
            if default_outbound in probe_outbounds
            else ("vpn-auto" if "vpn-auto" in probe_outbounds else "direct")
        )
        outbounds.append(
            {
                "type": "selector",
                "tag": "vpn-probe",
                "outbounds": probe_outbounds,
                "default": probe_default,
            }
        )
    else:
        outbounds.append(
            {
                "type": "selector",
                "tag": "vpn-select",
                "outbounds": ["direct"],
                "default": "direct",
            }
        )
        outbounds.append(
            {
                "type": "selector",
                "tag": "vpn-probe",
                "outbounds": ["direct"],
                "default": "direct",
            }
        )

    # Only allow node-to-node detours (never system/selector tags, self-references, or cycles).
    node_tag_set = {e.tag for e in node_entries if e.tag.lower() not in _SYSTEM_DETOUR_TAGS}
    detour_map: dict[str, str] = {}
    items_by_tag: dict[str, dict[str, Any]] = {}
    for item in (*outbounds, *endpoints):
        if not isinstance(item, dict):
            continue
        itag = str(item.get("tag") or "")
        if itag:
            items_by_tag[itag] = item
        if item.get("detour") is not None:
            dtag = str(item["detour"]).strip()
            if (
                itag not in node_tag_set
                or not dtag
                or dtag.lower() in _SYSTEM_DETOUR_TAGS
                or dtag == itag
                or dtag not in node_tag_set
            ):
                item.pop("detour", None)
            else:
                detour_map[itag] = dtag
    for start_tag in list(detour_map):
        seen_chain: set[str] = {start_tag}
        cur = detour_map.get(start_tag)
        while cur is not None:
            if cur in seen_chain:
                if start_tag in items_by_tag:
                    items_by_tag[start_tag].pop("detour", None)
                detour_map.pop(start_tag, None)
                break
            seen_chain.add(cur)
            cur = detour_map.get(cur)

    mtproto_vpn_active = eff_tg_route == "ws_proxy" and has_usable_vpn
    tg_ws_procs_low = {p.lower() for p in TG_WS_PROXY_PROCESSES}
    bypass_procs = list(dict.fromkeys([*DEFAULT_BYPASS_PROCESSES, *(extra_bypass_processes or [])]))
    if mtproto_vpn_active:
        # Keep non-tg-ws tools (winws2, xray) in Rule #0 -> direct;
        # tg-ws-proxy processes get their dedicated upstream VPN rule immediately after, then direct fallback.
        bypass_procs = [p for p in bypass_procs if p.lower() not in tg_ws_procs_low]

    # 4. Route rules: proc_bypass_rule strictly BEFORE sniff & hijack-dns!
    proc_bypass_rule: dict[str, Any] = {
        "process_name": bypass_procs,
        "outbound": "direct",
    }
    if enable_tun:
        proc_bypass_rule["inbound"] = ["tun-in"]

    normalized_bypass_cidrs: list[str] = []
    seen_cidrs: set[str] = set()
    for raw_ip in [*(bypass_ips or []), *sorted(vpn_node_ips), *(resolved_vpn_ips or [])]:
        cand = str(raw_ip or "").strip()
        if not cand:
            continue
        try:
            net_obj = ipaddress.ip_network(cand, strict=False)
            cidr = str(net_obj)
        except ValueError:
            continue
        if cidr not in seen_cidrs:
            seen_cidrs.add(cidr)
            normalized_bypass_cidrs.append(cidr)

    route_rules: list[dict[str, Any]] = [
        # 1. Bypass internal tools (winws2, xray, unlocker) BEFORE hijack-dns/sniff
        proc_bypass_rule,
    ]
    # 1b. In mtproto mode with usable VPN, route tg-ws-proxy upstreams (Telegram DCs + Cloudflare WS)
    #     through vpn-select, with direct fallback for all other traffic from python/tg-ws-proxy.
    if mtproto_vpn_active:
        tg_ws_upstream_proc: dict[str, Any] = {
            "process_name": list(TG_WS_PROXY_PROCESSES),
            "ip_cidr": list(TG_WS_UPSTREAM_CIDRS),
            "outbound": "vpn-select",
        }
        tg_ws_upstream_regex: dict[str, Any] = {
            "process_path_regex": [TG_WS_PROXY_PATH_REGEX],
            "ip_cidr": list(TG_WS_UPSTREAM_CIDRS),
            "outbound": "vpn-select",
        }
        tg_ws_direct_proc: dict[str, Any] = {
            "process_name": list(TG_WS_PROXY_PROCESSES),
            "outbound": "direct",
        }
        tg_ws_direct_regex: dict[str, Any] = {
            "process_path_regex": [TG_WS_PROXY_PATH_REGEX],
            "outbound": "direct",
        }
        if enable_tun:
            for r in (tg_ws_upstream_proc, tg_ws_upstream_regex, tg_ws_direct_proc, tg_ws_direct_regex):
                r["inbound"] = ["tun-in"]
        route_rules.extend([tg_ws_upstream_proc, tg_ws_upstream_regex, tg_ws_direct_proc, tg_ws_direct_regex])

    # Keep isolated vpn-probe strictly above sniff/catch-all so probes never hijack vpn-select.
    if has_usable_vpn:
        route_rules.append({"inbound": ["vpn-probe-in"], "outbound": "vpn-probe"})

    route_stun_vpn = bool(is_vpn_first and not vpn_first_degraded and eff_default_policy not in ("direct", "dpi"))
    route_rules.extend(
        [
            # 2. Sniff web, Discord WSS, & DNS ports (300ms lets slow preconnect TLS ClientHellos finish)
            {"port": [53, 80, 443, 2053, 2083, 2087, 2096, 8080, 8443], "action": "sniff", "timeout": "300ms"},
            *(
                [{"network": "udp", "port": [3478, 5349, 19302], "action": "sniff", "timeout": "300ms"}]
                if route_stun_vpn
                else []
            ),
            # 3. Hijack DNS into Split-DNS engine BEFORE ip_is_private (router DNS 192.168.x.x:53)
            {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"},
            # 4. Private/LAN IPs go direct
            {"ip_is_private": True, "outbound": "direct"},
        ]
    )

    if normalized_bypass_cidrs:
        route_rules.append({"ip_cidr": normalized_bypass_cidrs, "outbound": "direct"})

    if bypass_list:
        route_rules.append({"domain_suffix": bypass_list, "outbound": "direct"})

    # 5. Explicit per-app/group rules & local rule_sets (rs-apps-direct ABOVE rs-quic-reject; rs-apps-vpn BELOW rs-quic-reject)
    def _append_tcp_vpn_udp_direct_rules(
        match_key: str,
        match_val: list[str],
        *,
        allow_udp_direct: bool,
        include_tcp: bool = True,
        include_udp: bool = True,
    ) -> None:
        if not match_val:
            return
        specs: list[dict[str, Any]] = []
        if include_tcp:
            specs.append({match_key: match_val, "network": "tcp", "outbound": "vpn-select"})
        if include_udp:
            if reject_quic:
                specs.append({match_key: match_val, "network": "udp", "port": 443, "action": "reject"})
            if allow_udp_direct:
                specs.append({match_key: match_val, "network": "udp", "outbound": "direct"})
        for r_spec in specs:
            if enable_tun and match_key != "domain_suffix":
                r_spec["inbound"] = ["tun-in"]
            route_rules.append(r_spec)

    auto_tcp_vpn_doms_inline: set[str] = set(buckets.get("auto_tcp_vpn_domains") or ())
    auto_vpn_doms_inline: set[str] = set(buckets.get("auto_vpn_domains") or ())
    vpn_override_doms_inline |= auto_vpn_doms_inline
    rs_direct_check_set: set[str] = {
        d
        for d in (
            *direct_domains_set,
            *br_direct_doms,
            *(dpi_domains_set - vpn_select_set if is_vpn_first else ()),
            *bypass_list,
        )
        if d in pinned_direct_inline
        or not _domain_conflicts_with_set(d, (vpn_override_doms_inline | auto_tcp_vpn_doms_inline) - pinned_direct_inline)
    }

    def _append_cluster_raw_tcp_rules() -> None:
        if not (is_vpn_first and not vpn_first_degraded):
            return
        for cl_rule in get_cluster_raw_tcp_rules(country_cc=eff_country_cc):
            cl_roots = [str(d).strip().lower().rstrip(".") for d in cl_rule["domains"] if str(d).strip()]
            if cl_roots and any(
                any(root == rd or root.endswith("." + rd) for rd in rs_direct_check_set)
                for root in cl_roots
            ):
                continue
            r_raw: dict[str, Any] = {
                "process_name": list(cl_rule["process_names"]),
                "port": list(cl_rule["raw_tcp_ports"]),
                "network": "tcp",
                "outbound": "vpn-select",
            }
            if enable_tun:
                r_raw["inbound"] = ["tun-in"]
            route_rules.append(r_raw)

    route_rule_sets: list[dict[str, Any]] = []
    if use_local_rulesets and rs_dir is not None:
        if use_geosite_ru:
            geo_fmt, geo_path = ensure_geosite_ru_ruleset(rs_dir)
            route_rule_sets.append(
                {
                    "tag": "geosite-ru",
                    "type": "local",
                    "format": geo_fmt,
                    "path": str(geo_path),
                }
            )
        if use_geoip_local and geoip_local_srs_path is not None:
            route_rule_sets.append(
                {
                    "tag": "geoip-local",
                    "type": "local",
                    "format": "binary",
                    "path": str(Path(geoip_local_srs_path).resolve()),
                }
            )
        if is_vpn_first and cdn_games_direct:
            games_fmt, games_path = ensure_geosite_games_ruleset(rs_dir)
            route_rule_sets.append(
                {
                    "tag": "geosite-category-games",
                    "type": "local",
                    "format": games_fmt,
                    "path": str(games_path),
                }
            )
        if is_vpn_first:
            rs_tags = [
                "rs-doh",
                "rs-direct",
                "rs-apps-direct",
                "rs-apps-vpn",
                "rs-ai",
                "rs-vpn",
                *(["rs-quic-reject"] if reject_quic else []),
                "rs-bundles-tcp-vpn",
            ]
        else:
            rs_tags = [
                "rs-doh",
                "rs-smartdns",
                *(f"rs-smartdns-{pid}" for pid in smartdns_provider_tags),
                *(["rs-ai"] if ai_fail_closed else []),
                "rs-direct",
                "rs-apps-direct",
                *(["rs-quic-reject"] if reject_quic else []),
            ]
        if write_rulesets:
            payload_local = build_singbox_rulesets_payload(
                decisions,
                bypass_domains=bypass_list,
                enable_byedpi=enable_byedpi,
                smartdns_domains=smartdns_domains,
                bundle_rules=bundle_rules,
                bundles=bundles,
                quic_blocked_domains=quic_blocked_domains,
                vpn_processes=vpn_processes,
                telegram_mode=telegram_mode,
                dns_catalog=dns_catalog,
                smartdns_available=effective_smartdns_available,
                has_usable_vpn=has_usable_vpn,
                routing_mode=routing_mode,
                country_cc=eff_country_cc,
                offload_enabled=offload_enabled,
                cdn_games_direct=cdn_games_direct,
                geo_services_mode=geo_services_mode,
                telegram_route=eff_tg_route,
                quic_policy=quic_policy,
                ai_route=eff_ai_route,
                stack_mode=stack_mode,
                vpn_all_dead=(not has_alive_vpn),
                has_clean_ai_vpn=has_clean_ai_vpn,
            )
            write_singbox_rulesets_atomic(rs_dir, payload_local)
        else:
            rs_dir.mkdir(parents=True, exist_ok=True)
            for rtag in rs_tags:
                rpath = rs_dir / f"{rtag}.json"
                if not rpath.is_file():
                    rpath.write_bytes(b'{"version":3,"rules":[]}')
        for rtag in rs_tags:
            route_rule_sets.append(
                {
                    "tag": rtag,
                    "type": "local",
                    "format": "source",
                    "path": str((rs_dir / f"{rtag}.json").resolve()),
                }
            )

        # Keep QUIC reject strictly above pinned_vpn_inline/rs-ai/rs-vpn/rs-apps-direct so direct_dpi apps cannot leak UDP/443.
        if reject_quic:
            route_rules.append(
                {
                    "rule_set": ["rs-quic-reject"],
                    "network": "udp",
                    "port": 443,
                    "action": "reject",
                }
            )

        # In vpn_first, route pinned VPN, direct/RU/DPI domains, rs-ai, and rs-vpn ABOVE rs-apps-direct so:
        # - Tier 1/2/3 rs-direct entries (pinned direct, direct_cdn, DPI YouTube) keep priority over rs-ai;
        # - direct_dpi apps (e.g. Discord.exe fetching spotify/openai assets) never bypass VPN for geo_vpn/AI domains.
        direct_route_rs = ["geosite-ru", "rs-direct"] if use_geosite_ru else ["rs-direct"]
        if is_vpn_first:
            if pinned_direct_inline:
                route_rules.append({"domain_suffix": sorted(pinned_direct_inline), "outbound": "direct"})
            if pinned_vpn_inline:
                route_rules.append({"domain_suffix": sorted(pinned_vpn_inline), "outbound": "vpn-select"})
            if vpn_exact_override_doms:
                route_rules.append({"domain": vpn_exact_override_doms, "outbound": "vpn-select"})
            _append_tcp_vpn_udp_direct_rules(
                "rule_set",
                ["rs-bundles-tcp-vpn"],
                allow_udp_direct=False,
                include_tcp=True,
                include_udp=False,
            )
            route_rules.append({"rule_set": direct_route_rs, "outbound": "direct"})
            if ai_fail_closed:
                route_rules.append({"rule_set": ["rs-ai"], "action": "reject"})
            else:
                route_rules.append({"rule_set": ["rs-ai"], "outbound": ai_outbound})
            route_rules.append({"rule_set": ["rs-vpn"], "outbound": "vpn-select"})

        if not is_vpn_first and ai_fail_closed:
            # Fail-Closed rs-ai must sit ABOVE rs-apps-direct so direct apps cannot leak AI traffic.
            route_rules.append({"rule_set": ["rs-ai"], "action": "reject"})
        rs_apps_direct_rule: dict[str, Any] = {"rule_set": ["rs-apps-direct"], "outbound": "direct"}
        if enable_tun:
            rs_apps_direct_rule["inbound"] = ["tun-in"]
        route_rules.append(rs_apps_direct_rule)

        if eff_tg_route == "direct":
            tg_direct_proc: dict[str, Any] = {"process_name": list(TELEGRAM_PROCESSES), "outbound": "direct"}
            tg_direct_cidr: dict[str, Any] = {"ip_cidr": list(TELEGRAM_CIDRS), "outbound": "direct"}
            if enable_tun:
                tg_direct_proc["inbound"] = ["tun-in"]
                tg_direct_cidr["inbound"] = ["tun-in"]
            route_rules.extend([tg_direct_proc, tg_direct_cidr])
        elif eff_tg_route == "vpn" and has_usable_vpn:
            tg_vpn_proc: dict[str, Any] = {"process_name": list(TELEGRAM_PROCESSES), "outbound": "vpn-select"}
            if enable_tun:
                tg_vpn_proc["inbound"] = ["tun-in"]
            route_rules.append(tg_vpn_proc)

        _append_cluster_raw_tcp_rules()

        geoip_local_outbound = "vpn-select" if eff_local_action == "vpn" else "direct"
        if is_vpn_first:
            rs_apps_vpn_rule: dict[str, Any] = {"rule_set": ["rs-apps-vpn"], "outbound": "vpn-select"}
            if enable_tun:
                rs_apps_vpn_rule["inbound"] = ["tun-in"]
            route_rules.append(rs_apps_vpn_rule)
            _append_tcp_vpn_udp_direct_rules(
                "rule_set",
                ["rs-bundles-tcp-vpn"],
                allow_udp_direct=True,
                include_tcp=False,
                include_udp=True,
            )
            if has_usable_vpn and eff_tg_route != "direct":
                # Keep tg_ws_proxy.py (python.exe) Telegram DC & kws*.web.telegram.org above exact_demoted_hosts/rs-direct.
                tg_ws_dom_rule: dict[str, Any] = {"domain_suffix": ["web.telegram.org"], "outbound": "vpn-select"}
                tg_dc_fallback: dict[str, Any] = {"ip_cidr": list(TELEGRAM_CIDRS), "outbound": "vpn-select"}
                if enable_tun:
                    tg_ws_dom_rule["inbound"] = ["tun-in"]
                    tg_dc_fallback["inbound"] = ["tun-in"]
                route_rules.extend([tg_ws_dom_rule, tg_dc_fallback])
            if reject_quic:
                route_rules.append({"protocol": "quic", "action": "reject"})
                route_rules.append({"network": "udp", "port": 443, "action": "reject"})
            if use_geoip_local:
                route_rules.append({"rule_set": ["geoip-local"], "outbound": geoip_local_outbound})
            if route_stun_vpn:
                route_rules.append({"protocol": "stun", "outbound": "vpn-select"})
            if route_stun_vpn:
                route_rules.append({"protocol": ["tls", "http"], "outbound": "vpn-select"})
        else:
            route_rules.append({"rule_set": direct_route_rs, "outbound": "direct"})
            if use_geoip_local:
                route_rules.append({"rule_set": ["geoip-local"], "outbound": geoip_local_outbound})
            if reject_quic:
                route_rules.append({"protocol": "quic", "action": "reject"})
                route_rules.append({"network": "udp", "port": 443, "action": "reject"})
    else:
        if reject_quic and quic_reject_domains:
            route_rules.append(
                {
                    "domain_suffix": quic_reject_domains,
                    "network": "udp",
                    "port": 443,
                    "action": "reject",
                }
            )

        ai_doms_inline_set = set(ai_doms_inline)
        filtered_tbp = [
            p for p in ((bundle_rules or {}).get("tcp_vpn_processes") or [])
            if str(p or "").strip().lower() not in infra_low and not is_self_excluded_process(str(p or ""))
        ]
        filtered_tbr = list((bundle_rules or {}).get("tcp_vpn_path_regexes") or [])
        filtered_tbd = list(
            dict.fromkeys(
                d
                for d in (
                    *(_norm_domain(str(x or "")) for x in ((bundle_rules or {}).get("tcp_vpn_domains") or [])),
                    *sorted(auto_tcp_vpn_doms_inline),
                )
                if d
                and not _is_bypassed(d)
                and d not in pinned_direct_inline
                and not _conflicts_with_ai_domains(d, ai_doms_inline_set)
            )
        )
        if is_vpn_first:
            inline_conflict_doms = (vpn_override_doms_inline | set(filtered_tbd)) - pinned_direct_inline
            dpi_direct_inline = sorted(dpi_domains_set - set(br_vpn_dns_doms))
            ru_direct_inline = sorted(
                {
                    d
                    for d in (
                        *ru_direct_list,
                        *(
                            d for d in (*br_direct_doms, *dpi_direct_inline)
                            if ((d in direct_preserve_inline) or not _conflicts_with_ai_domains(d, ai_doms_inline_set))
                            and not (has_usable_vpn and eff_tg_route != "direct" and _is_tg_ws_fronting_host(d))
                        ),
                    )
                    if d in pinned_direct_inline or not _is_same_or_subdomain(d, inline_conflict_doms)
                }
            )
            if pinned_direct_inline:
                route_rules.append({"domain_suffix": sorted(pinned_direct_inline), "outbound": "direct"})
            if pinned_vpn_inline:
                route_rules.append({"domain_suffix": sorted(pinned_vpn_inline), "outbound": "vpn-select"})
            if vpn_exact_override_doms:
                route_rules.append({"domain": vpn_exact_override_doms, "outbound": "vpn-select"})
            _append_tcp_vpn_udp_direct_rules("process_name", filtered_tbp, allow_udp_direct=False, include_tcp=True, include_udp=False)
            _append_tcp_vpn_udp_direct_rules("process_path_regex", filtered_tbr, allow_udp_direct=False, include_tcp=True, include_udp=False)
            _append_tcp_vpn_udp_direct_rules("domain_suffix", filtered_tbd, allow_udp_direct=False, include_tcp=True, include_udp=False)
            if exact_demoted_hosts:
                route_rules.append({"domain": exact_demoted_hosts, "outbound": "direct"})
            if ru_direct_inline:
                route_rules.append({"domain_suffix": ru_direct_inline, "outbound": "direct"})
            if ai_fail_closed and ai_doms_inline:
                route_rules.append({"domain_suffix": ai_doms_inline, "action": "reject"})
            elif ai_doms_inline:
                route_rules.append({"domain_suffix": ai_doms_inline, "outbound": ai_outbound})
            if br_vpn_dns_doms:
                route_rules.append({"domain_suffix": br_vpn_dns_doms, "outbound": "vpn-select"})

        if br_direct_dns_procs:
            r_dp: dict[str, Any] = {"process_name": br_direct_dns_procs, "outbound": "direct"}
            if enable_tun:
                r_dp["inbound"] = ["tun-in"]
            route_rules.append(r_dp)
        if br_direct_dns_regexes:
            r_dr: dict[str, Any] = {"process_path_regex": br_direct_dns_regexes, "outbound": "direct"}
            if enable_tun:
                r_dr["inbound"] = ["tun-in"]
            route_rules.append(r_dr)

        _append_cluster_raw_tcp_rules()

        if is_vpn_first:
            if br_vpn_dns_procs:
                r_vp: dict[str, Any] = {"process_name": br_vpn_dns_procs, "outbound": "vpn-select"}
                if enable_tun:
                    r_vp["inbound"] = ["tun-in"]
                route_rules.append(r_vp)
            if br_vpn_dns_regexes:
                r_vr: dict[str, Any] = {"process_path_regex": br_vpn_dns_regexes, "outbound": "vpn-select"}
                if enable_tun:
                    r_vr["inbound"] = ["tun-in"]
                route_rules.append(r_vr)

        if eff_tg_route == "direct":
            tg_direct_proc_i: dict[str, Any] = {"process_name": list(TELEGRAM_PROCESSES), "outbound": "direct"}
            tg_direct_cidr_i: dict[str, Any] = {"ip_cidr": list(TELEGRAM_CIDRS), "outbound": "direct"}
            if enable_tun:
                tg_direct_proc_i["inbound"] = ["tun-in"]
                tg_direct_cidr_i["inbound"] = ["tun-in"]
            route_rules.extend([tg_direct_proc_i, tg_direct_cidr_i])
        elif eff_tg_route == "vpn" and has_usable_vpn:
            tg_vpn_proc_i: dict[str, Any] = {"process_name": list(TELEGRAM_PROCESSES), "outbound": "vpn-select"}
            if enable_tun:
                tg_vpn_proc_i["inbound"] = ["tun-in"]
            route_rules.append(tg_vpn_proc_i)

        if is_vpn_first:
            _append_tcp_vpn_udp_direct_rules("process_name", filtered_tbp, allow_udp_direct=True, include_tcp=False, include_udp=True)
            _append_tcp_vpn_udp_direct_rules("process_path_regex", filtered_tbr, allow_udp_direct=True, include_tcp=False, include_udp=True)

            if has_usable_vpn and eff_tg_route != "direct":
                tg_ws_dom_inline: dict[str, Any] = {"domain_suffix": ["web.telegram.org"], "outbound": "vpn-select"}
                tg_dc_fallback_inline: dict[str, Any] = {"ip_cidr": list(TELEGRAM_CIDRS), "outbound": "vpn-select"}
                if enable_tun:
                    tg_ws_dom_inline["inbound"] = ["tun-in"]
                    tg_dc_fallback_inline["inbound"] = ["tun-in"]
                route_rules.extend([tg_ws_dom_inline, tg_dc_fallback_inline])
            if reject_quic:
                route_rules.append({"protocol": "quic", "action": "reject"})
                route_rules.append({"network": "udp", "port": 443, "action": "reject"})
            if not has_usable_vpn and eff_tg_route != "direct" and str(telegram_mode or "mtproto").strip().lower() == "transparent" and (
                "telegram.org" in br_vpn_dns_doms or "t.me" in br_vpn_dns_doms
            ):
                route_rules.append({"ip_cidr": list(TELEGRAM_CIDRS), "outbound": "vpn-select"})
            if route_stun_vpn:
                route_rules.append({"protocol": "stun", "outbound": "vpn-select"})
                route_rules.append({"protocol": ["tls", "http"], "outbound": "vpn-select"})
        else:
            ru_direct_inline = sorted({*ru_direct_list, *br_direct_doms})
            if ai_fail_closed and ai_doms_inline:
                route_rules.append({"domain_suffix": ai_doms_inline, "action": "reject"})
            if exact_demoted_hosts:
                route_rules.append({"domain": exact_demoted_hosts, "outbound": "direct"})
            if ru_direct_inline:
                route_rules.append({"domain_suffix": ru_direct_inline, "outbound": "direct"})
            if reject_quic:
                route_rules.append({"protocol": "quic", "action": "reject"})
                route_rules.append({"network": "udp", "port": 443, "action": "reject"})

    route_block: dict[str, Any] = {
        "auto_detect_interface": True,
        "default_domain_resolver": "dns-local",
        "rules": route_rules,
        "final": "direct",
    }
    if route_rule_sets:
        route_block["rule_set"] = route_rule_sets

    config: dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": dns_config,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_block,
    }

    if endpoints:
        config["endpoints"] = endpoints

    if clash_api_addr:
        config["experimental"] = {
            "clash_api": {
                "external_controller": clash_api_addr,
                "secret": clash_api_secret,
                "default_mode": "rule",
            },
            "cache_file": {
                "enabled": True,
                "path": "singbox-cache.db",
            },
        }

    if output_path:
        out_file = Path(output_path)
        _write_bytes_atomic(out_file, json.dumps(config, indent=2, ensure_ascii=False).encode("utf-8"))

    return config


def _resolve_winws2_live_args(
    winws_args: list[str],
    lists_path: Path,
    debug_log: bool = False,
    bin_path: Path | None = None,
) -> list[str]:
    """Rewrite list/blob paths to Cygwin-safe paths (relative or 8.3 short paths) so winws2.exe handles Cyrillic paths cleanly."""
    resolved_args: list[str] = ["--debug=1"] if debug_log else []
    path_prefixes = ("--hostlist=", "--hostlist-exclude=", "--ipset=", "--ipset-exclude=")
    for tok in winws_args:
        matched_prefix = next((p for p in path_prefixes if tok.startswith(p)), None)
        if matched_prefix is not None:
            raw_val = tok[len(matched_prefix) :]
            p = Path(raw_val)
            if not p.is_absolute():
                if p.exists():
                    p = p.resolve()
                elif (lists_path / p.name).exists():
                    p = (lists_path / p.name).resolve()
                elif (lists_path / "zapret2" / p.name).exists():
                    p = (lists_path / "zapret2" / p.name).resolve()
                else:
                    p = p.resolve()
            safe_str = to_cygwin_safe_path(p, base_dir=bin_path)
            resolved_args.append(f"{matched_prefix}{safe_str}")
        elif tok.startswith("--blob=") and ":@" in tok:
            head, raw_ref = tok.split(":@", 1)
            bp = Path(raw_ref)
            if bp.is_absolute() and bp.exists():
                resolved_args.append(f"{head}:@{to_cygwin_safe_path(bp, base_dir=bin_path)}")
            else:
                resolved_args.append(tok)
        elif tok.startswith("--wf-raw-part=@"):
            raw_ref = tok[len("--wf-raw-part=@") :]
            bp = Path(raw_ref)
            if bp.is_absolute() and bp.exists():
                resolved_args.append(f"--wf-raw-part=@{to_cygwin_safe_path(bp, base_dir=bin_path)}")
            else:
                resolved_args.append(tok)
        else:
            resolved_args.append(tok)
    return resolved_args


def build_winws2_launch_cmd(
    winws2_exe: Path,
    live_args: list[str],
    *,
    configs_dir: Path | None = None,
    bin_path: Path | None = None,
    at_file_threshold: int = 6000,
    role: str | None = None,
) -> list[str]:
    """Build argv for winws2.exe, transparently switching to `@config` file for large Zapret2 presets (>6KB)."""
    total_chars = sum(len(a) + 1 for a in live_args)
    if configs_dir is not None and total_chars > at_file_threshold:
        configs_dir.mkdir(parents=True, exist_ok=True)
        body = "\n".join(live_args) + "\n"
        digest = hashlib.sha1(body.encode("utf-8")).hexdigest()[:8]
        safe_role = re.sub(r"[^A-Za-z0-9_-]+", "_", str(role or "")).strip("_")
        at_name = f"winws2_{safe_role}_{digest}_at.txt" if safe_role else f"winws2_live_{digest}_at.txt"
        at_file = configs_dir / at_name
        _write_bytes_atomic(at_file, body.encode("utf-8"))
        safe_at = to_cygwin_safe_path(at_file, base_dir=bin_path)
        return [str(winws2_exe), f"@{safe_at}"]
    return [str(winws2_exe), *live_args]
