"""Async probes for DNS (System vs DoH), TCP, TLS (Real vs Neutral SNI), Stall/Throughput, and QUIC."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Iterable, Sequence

logger = logging.getLogger(__name__)

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from netdoctor.classifier import is_geoblock_or_ai_domain
import dns.asyncresolver
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import httpx
import psutil

_PROBE_CACHE_LOCK = threading.Lock()
_GW_MAC_CACHE: dict[str, tuple[str, float]] = {}
_NETWORK_FP_CACHE: tuple[str, float, Any] | None = None
_DEPRIORITIZED_SYSTEM_NS: dict[str, float] = {}
_BYPASS_CACHE_TTL_SEC = 1.5
_BYPASS_ACTIVE_CACHE: tuple[float, bool, tuple[int, ...], frozenset[int]] | None = None


def clear_bypass_active_cache() -> None:
    """Invalidate cached `detect_bypass_active` state."""
    global _BYPASS_ACTIVE_CACHE
    with _PROBE_CACHE_LOCK:
        _BYPASS_ACTIVE_CACHE = None


class SrcPortAllocator:
    """Thread-safe circular allocator for local probe source ports (62000-62999)."""

    def __init__(self, start: int = 62000, end: int = 62999) -> None:
        if start < 1024 or end > 65535 or start >= end:
            raise ValueError(f"Invalid port range: {start}-{end}")
        self.start = int(start)
        self.end = int(end)
        self._size = self.end - self.start + 1
        self._offset = 0
        self._lock = threading.Lock()

    def allocate(self) -> int:
        with self._lock:
            port = self.start + self._offset
            self._offset = (self._offset + 1) % self._size
            return port

    def allocate_batch(self, count: int) -> list[int]:
        n = max(1, min(int(count), self._size))
        with self._lock:
            ports: list[int] = []
            for _ in range(n):
                ports.append(self.start + self._offset)
                self._offset = (self._offset + 1) % self._size
            return ports


DEFAULT_SRC_PORT_ALLOCATOR = SrcPortAllocator(62000, 62999)


def clear_network_fingerprint_cache() -> None:
    """Invalidate cached gateway MAC and network fingerprint lookups."""
    global _NETWORK_FP_CACHE
    with _PROBE_CACHE_LOCK:
        _GW_MAC_CACHE.clear()
        _NETWORK_FP_CACHE = None


from netdoctor.config_gen import detect_physical_egress_iface
from netdoctor.paths import hidden_subprocess_kwargs

from netdoctor.models import (
    DnsProbeResult,
    NetworkFingerprint,
    NetworkKind,
    ProbesSummary,
    ProtocolBlockProbeResult,
    QuicProbeResult,
    StallProbeResult,
    TcpProbeResult,
    TlsProbeResult,
)

# Common ISP stub/sinkhole ranges or bogon IPs returned on DNS poisoning
KNOWN_STUB_IPS = {
    "0.0.0.0",
    "127.0.0.1",
    "::1",
}


def silence_proactor_connection_reset(loop: asyncio.AbstractEventLoop | None = None) -> None:
    """Suppress benign Windows ProactorEventLoop SSL/TCP WinError 10054 callback noise on TSPU RST."""
    try:
        active_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        return
    orig_handler = active_loop.get_exception_handler()
    if getattr(orig_handler, "_netdoctor_proactor_silenced", False):
        return

    def _handler(lp: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        msg = str(context.get("message") or "")
        if isinstance(exc, (ConnectionResetError, OSError, ssl.SSLError)) or "_ProactorBasePipeTransport" in msg:
            return
        if orig_handler is not None:
            orig_handler(lp, context)
        else:
            lp.default_exception_handler(context)

    setattr(_handler, "_netdoctor_proactor_silenced", True)
    active_loop.set_exception_handler(_handler)


def ips_overlap_or_same_subnet24(ips_a: Sequence[str] | set[str], ips_b: Sequence[str] | set[str]) -> bool:
    """Return True if two IP collections share any exact IP or IPv4 /24 prefix."""
    set_a = {str(ip).strip() for ip in (ips_a or ()) if str(ip).strip()}
    set_b = {str(ip).strip() for ip in (ips_b or ()) if str(ip).strip()}
    if not set_a or not set_b:
        return False
    if not set_a.isdisjoint(set_b):
        return True
    p24_a = {".".join(ip.split(".")[:3]) for ip in set_a if ip.count(".") == 3}
    p24_b = {".".join(ip.split(".")[:3]) for ip in set_b if ip.count(".") == 3}
    return bool(p24_a and p24_b and not p24_a.isdisjoint(p24_b))


def is_stub_ip(ip_str: str) -> bool:
    if ip_str in KNOWN_STUB_IPS:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_loopback or addr.is_unspecified or addr.is_reserved or addr.is_private
    except ValueError:
        return True


_BYPASS_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "winws.exe",
        "winws2.exe",
        "sing-box.exe",
        "ciadpi.exe",
        "xray.exe",
    }
)

_BYPASS_TUN_KEYWORDS: tuple[str, ...] = (
    "happ-xray",
    "happ tunnel",
    "tako-tun",
    "netdoctor-tun",
    "sing-tun",
    "wintun",
    "tap-windows",
    "openvpn",
    "tailscale",
    "zerotier",
    "xray",
    "amnezia",
    "wireguard",
)


def detect_bypass_active(*, use_cache: bool = True) -> bool:
    """Check if winws/winws2, sing-box, ciadpi, xray, or an active (UP) VPN/TUN adapter is running."""
    global _BYPASS_ACTIVE_CACHE
    now = time.monotonic()
    if use_cache:
        with _PROBE_CACHE_LOCK:
            cached = _BYPASS_ACTIVE_CACHE
        if cached is not None and (now - cached[0]) < _BYPASS_CACHE_TTL_SEC:
            _, cached_res, cached_pids, cached_seen_pids = cached
            if cached_res:
                if cached_pids:
                    if any(psutil.pid_exists(p) for p in cached_pids):
                        return True
                else:
                    return True
            else:
                try:
                    cur_pids = frozenset(psutil.pids())
                except Exception:
                    cur_pids = cached_seen_pids
                new_pids = cur_pids - cached_seen_pids
                if not new_pids:
                    return False
                matched_new: list[int] = []
                for pid in new_pids:
                    try:
                        pname = psutil.Process(pid).name().lower()
                        if pname in _BYPASS_PROCESS_NAMES:
                            matched_new.append(pid)
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.Error):
                        continue
                if matched_new:
                    with _PROBE_CACHE_LOCK:
                        _BYPASS_ACTIVE_CACHE = (now, True, tuple(matched_new), cur_pids)
                    return True
                with _PROBE_CACHE_LOCK:
                    _BYPASS_ACTIVE_CACHE = (cached[0], False, (), cur_pids)
                return False

    seen_pids: set[int] = set()
    hit_pids: list[int] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = proc.info.get("pid")
            if isinstance(pid, int):
                seen_pids.add(pid)
            name = (proc.info.get("name") or "").lower()
            if name in _BYPASS_PROCESS_NAMES and isinstance(pid, int):
                hit_pids.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    detected = bool(hit_pids)
    if not detected:
        try:
            for iface_name, stats in psutil.net_if_stats().items():
                if stats.isup:
                    low_name = iface_name.lower()
                    if any(kw in low_name for kw in _BYPASS_TUN_KEYWORDS):
                        detected = True
                        break
        except Exception:
            pass

    with _PROBE_CACHE_LOCK:
        _BYPASS_ACTIVE_CACHE = (time.monotonic(), detected, tuple(hit_pids), frozenset(seen_pids))
    return detected


def _is_path_under(path_str: str, base_norm: str) -> bool:
    if not path_str or not base_norm:
        return False
    norm = os.path.normcase(os.path.abspath(path_str))
    return norm == base_norm or norm.startswith(base_norm + os.sep)


def detect_external_bypass_active(
    logs_dir: str | Path = "logs",
    *,
    bin_dir: str | Path | None = None,
    own_tun_names: Iterable[str] | None = None,
) -> bool:
    """Return True only if bypass processes or VPN/TUN adapters are running outside netdoctor's own supervisor stack."""
    logs_path = Path(logs_dir)
    is_state_json = logs_path.suffix.lower() == ".json"
    state_file = logs_path if is_state_json else (logs_path / "supervisor_state.json")

    if bin_dir is not None:
        own_bin_norm = os.path.normcase(os.path.abspath(str(bin_dir)))
    else:
        base_root = logs_path.parent.parent if is_state_json else logs_path.parent
        own_bin_norm = os.path.normcase(os.path.abspath(str(base_root / "bin")))

    own_tun_low = tuple(
        dict.fromkeys(
            [
                *(str(n).strip().lower() for n in (own_tun_names or ()) if str(n or "").strip()),
                "tako-tun",
                "netdoctor-tun",
            ]
        )
    )

    owned_pids: set[int] = set()
    if state_file.is_file():
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
            procs = data.get("processes") if isinstance(data, dict) else None
            if isinstance(procs, dict):
                for _proc_key, info in procs.items():
                    if not isinstance(info, dict):
                        continue
                    pid = info.get("pid")
                    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and psutil.pid_exists(pid):
                        owned_pids.add(pid)
        except Exception:
            pass

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info if isinstance(proc.info, dict) else {}
            name = str(info.get("name") or "").lower()
            if name in _BYPASS_PROCESS_NAMES:
                pid = info.get("pid")
                if pid is None:
                    pid = getattr(proc, "pid", None)
                if pid in owned_pids:
                    continue
                exe = str(info.get("exe") or "").strip()
                if not exe:
                    try:
                        exe = str(proc.exe() or "").strip()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        exe = ""
                if exe and _is_path_under(exe, own_bin_norm):
                    continue
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    try:
        for iface_name, stats in psutil.net_if_stats().items():
            if stats.isup:
                low_name = iface_name.lower()
                if any(own in low_name for own in own_tun_low):
                    continue
                if any(kw in low_name for kw in _BYPASS_TUN_KEYWORDS):
                    return True
    except Exception:
        pass
    return False


_NRPT_AI_WATCH_DOMAINS: tuple[str, ...] = (
    "gemini.google.com",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "perplexity.ai",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "copilot.microsoft.com",
    "grok.com",
    "x.ai",
)
_NRPT_CACHE_LOCK = threading.Lock()
_NRPT_CACHE: tuple[float, list[dict[str, Any]]] | None = None


def _split_nrpt_servers(raw: Any) -> list[str]:
    if raw is None:
        return []
    parts = raw if isinstance(raw, (list, tuple)) else [str(raw)]
    out: list[str] = []
    for item in parts:
        for tok in re.split(r"[;,\s]+", str(item or "").strip()):
            if tok and tok not in out:
                out.append(tok)
    return out


def _inspect_nrpt_entries(entries: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Inspect Windows NRPT DnsPolicyConfig entries for AI-domain / loopback / ag_dns conflicts."""
    conflicts: list[dict[str, Any]] = []
    for entry in entries:
        rule_id = str(entry.get("rule_id") or "").strip()
        comment = str(entry.get("comment") or "").strip()
        raw_ns = entry.get("namespaces")
        if isinstance(raw_ns, str):
            ns_list = [s.strip() for s in raw_ns.splitlines() if s.strip()]
        elif isinstance(raw_ns, (list, tuple)):
            ns_list = [str(s).strip() for s in raw_ns if str(s).strip()]
        else:
            ns_list = []
        servers = _split_nrpt_servers(entry.get("servers"))
        has_loopback = any(s.startswith("127.") or s == "::1" for s in servers)
        meta_low = f"{rule_id} {comment}".lower()
        is_ag_dns = "ag_dns" in meta_low or "unlocker" in meta_low

        matched_ai: list[str] = []
        if servers:
            for ns in ns_list:
                ns_norm = ns.strip().lower().lstrip("*").lstrip(".")
                if not ns_norm:
                    continue
                for dom in _NRPT_AI_WATCH_DOMAINS:
                    if (dom == ns_norm or dom.endswith("." + ns_norm) or ns_norm.endswith("." + dom)) and dom not in matched_ai:
                        matched_ai.append(dom)

        if has_loopback or is_ag_dns or matched_ai:
            conflicts.append(
                {
                    "rule_id": rule_id,
                    "namespaces": ns_list,
                    "servers": servers,
                    "matched_ai_domains": matched_ai,
                    "comment": comment,
                    "is_ag_dns": is_ag_dns,
                }
            )
    return conflicts


def _read_windows_nrpt_entries() -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    import winreg

    reg_path = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
    entries: list[dict[str, Any]] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ) as root:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub_name, 0, winreg.KEY_READ) as sk:
                        def _q(val_name: str) -> Any:
                            try:
                                val, _ = winreg.QueryValueEx(sk, val_name)
                                return val
                            except OSError:
                                return None

                        entries.append(
                            {
                                "rule_id": sub_name,
                                "namespaces": _q("Name"),
                                "servers": _q("GenericDNSServers"),
                                "comment": _q("Comment") or "",
                            }
                        )
                except OSError:
                    continue
    except OSError:
        return []
    return entries


def detect_conflicting_nrpt_rules(*, ttl_sec: float = 30.0) -> list[dict[str, Any]]:
    """Read-only check for Windows NRPT rules hijacking AI DNS (e.g. ag_dns / 127.0.0.53)."""
    global _NRPT_CACHE
    if sys.platform != "win32":
        return []
    now_m = time.monotonic()
    with _NRPT_CACHE_LOCK:
        if _NRPT_CACHE is not None and (now_m - _NRPT_CACHE[0]) < max(0.0, float(ttl_sec)):
            return [dict(item) for item in _NRPT_CACHE[1]]
    conflicts = _inspect_nrpt_entries(_read_windows_nrpt_entries())
    with _NRPT_CACHE_LOCK:
        _NRPT_CACHE = (now_m, conflicts)
    return [dict(item) for item in conflicts]


def format_nrpt_conflict_warning(conflicts: Sequence[dict[str, Any]]) -> str:
    """Format a concise Russian warning about conflicting Windows NRPT DNS rules."""
    if not conflicts:
        return ""
    all_servers = sorted({s for c in conflicts for s in (c.get("servers") or []) if s})
    all_ai = sorted({d for c in conflicts for d in (c.get("matched_ai_domains") or []) if d})
    has_ag = any(bool(c.get("is_ag_dns")) for c in conflicts)
    parts: list[str] = ["Обнаружены сторонние правила Windows NRPT"]
    hints: list[str] = []
    if has_ag:
        hints.append("ag_dns / unlocker")
    if "127.0.0.53" in all_servers:
        hints.append("127.0.0.53")
    elif all_servers:
        hints.append(", ".join(all_servers[:3]))
    if hints:
        parts.append(f"({', '.join(hints)})")
    msg = " ".join(parts) + ", перехватывающие DNS в обход tako-tun."
    if all_ai:
        sample = ", ".join(all_ai[:4])
        extra = f" и ещё {len(all_ai) - 4}" if len(all_ai) > 4 else ""
        msg += f" Затронуты AI-домены: {sample}{extra}."
    msg += " Tako не меняет NRPT автоматически. Отключите сторонний DNS-unlocker, если ИИ не открывается."
    return msg


_MAC_RE = re.compile(r"\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b", re.IGNORECASE)


def _arp_mac_for_gateway(gw_ip: str) -> str:
    try:
        arp_proc = subprocess.run(
            ["arp", "-a", gw_ip],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1.5,
            **hidden_subprocess_kwargs(),
        )
    except (subprocess.SubprocessError, OSError):
        return ""
    for line in (arp_proc.stdout or "").splitlines():
        parts = line.split()
        if not parts or parts[0] != gw_ip:
            continue
        mac_match = _MAC_RE.search(line)
        if mac_match:
            mac = mac_match.group(1).replace("-", ":").lower()
            if mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                return mac
    return ""


def _detect_default_gateway_mac(gw_ip: str | None = None) -> str:
    """Best-effort fast Windows helper returning the physical default gateway MAC address, or ''."""
    if sys.platform != "win32":
        return ""
    clean_gw = (gw_ip or "").strip()
    if clean_gw:
        try:
            if ipaddress.ip_address(clean_gw).version == 4:
                now = time.monotonic()
                with _PROBE_CACHE_LOCK:
                    cached = _GW_MAC_CACHE.get(clean_gw)
                if cached is not None and cached[1] > now:
                    return cached[0]
                mac = _arp_mac_for_gateway(clean_gw)
                with _PROBE_CACHE_LOCK:
                    _GW_MAC_CACHE[clean_gw] = (mac, time.monotonic() + (300.0 if mac else 30.0))
                return mac
        except ValueError:
            pass

    try:
        route_proc = subprocess.run(
            ["route", "print", "0.0.0.0"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1.5,
            **hidden_subprocess_kwargs(),
        )
    except (subprocess.SubprocessError, OSError):
        return ""

    candidates: list[tuple[int, str]] = []
    for line in (route_proc.stdout or "").splitlines():
        parts = line.split()
        # Active Routes have 5 columns (Network, Netmask, Gateway, Interface, Metric); skip 4-col Persistent Routes
        if len(parts) < 5:
            continue
        if parts[0] != "0.0.0.0" or parts[1] != "0.0.0.0":
            continue
        cand_gw = parts[2]
        try:
            addr = ipaddress.ip_address(cand_gw)
            if addr.version != 4:
                continue
        except ValueError:
            continue
        try:
            metric = int(parts[4])
        except ValueError:
            continue
        candidates.append((metric, cand_gw))

    if not candidates:
        return ""
    candidates.sort(key=lambda item: item[0])

    for _metric, cand_gw in candidates:
        mac = _arp_mac_for_gateway(cand_gw)
        if mac:
            with _PROBE_CACHE_LOCK:
                _GW_MAC_CACHE[cand_gw] = (mac, time.monotonic() + 300.0)
            return mac
    return ""


async def _fetch_cloudflare_meta_physical(phys_idx: int, timeout: float) -> dict[str, Any] | None:
    """Fetch https://speed.cloudflare.com/meta bound to the physical egress NIC (bypassing TUN)."""
    candidate_ips: list[str] = []
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo,
            "speed.cloudflare.com",
            443,
            socket.AF_INET,
            socket.SOCK_STREAM,
        )
        for _fam, _tp, _pr, _cn, sockaddr in infos:
            ip = str(sockaddr[0]).split("%", 1)[0]
            if _is_public_routable_ip(ip) and ip not in candidate_ips:
                candidate_ips.append(ip)
    except OSError:
        pass
    for fallback_ip in ("1.1.1.1", "104.16.132.229"):
        if fallback_ip not in candidate_ips:
            candidate_ips.append(fallback_ip)

    ctx = ssl.create_default_context()
    req = (
        b"GET /meta HTTP/1.1\r\n"
        b"Host: speed.cloudflare.com\r\n"
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
        b"Referer: https://speed.cloudflare.com/\r\n"
        b"Accept: application/json\r\n"
        b"Connection: close\r\n\r\n"
    )
    for ip in candidate_ips[:3]:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await _open_physical_connection(
                ip,
                443,
                timeout=timeout,
                ssl_ctx=ctx,
                server_hostname="speed.cloudflare.com",
                iface_idx=phys_idx,
            )
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            raw = await asyncio.wait_for(reader.read(65536), timeout=timeout)
            head_bytes, sep, body = raw.partition(b"\r\n\r\n")
            if not sep:
                continue
            head_text = head_bytes.decode("latin-1", errors="ignore")
            status_line = head_text.splitlines()[0] if head_text else ""
            if " 200 " not in status_line:
                continue
            if "transfer-encoding: chunked" in head_text.lower():
                decoded = bytearray()
                pos = 0
                while pos < len(body):
                    eol = body.find(b"\r\n", pos)
                    if eol < 0:
                        break
                    size_hex = body[pos:eol].split(b";", 1)[0].strip()
                    chunk_len = int(size_hex, 16)
                    pos = eol + 2
                    if chunk_len == 0:
                        break
                    decoded.extend(body[pos : pos + chunk_len])
                    pos += chunk_len + 2
                body = bytes(decoded)
            data = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("asn") is not None:
                return data
        except Exception:
            continue
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
    return None


async def detect_network_fingerprint(timeout: float = 3.0, *, use_cache: bool = True) -> NetworkFingerprint:
    """Detect current network ASN and kind without leaking sensitive browsing data."""
    global _NETWORK_FP_CACHE
    from netdoctor.config_gen import detect_physical_egress_route

    phys_idx, phys_gw = detect_physical_egress_route()
    route_key = f"{phys_idx}:{phys_gw}" if phys_idx is not None else ""
    now = time.monotonic()
    if use_cache and route_key:
        with _PROBE_CACHE_LOCK:
            cached = _NETWORK_FP_CACHE
        if cached is not None and cached[0] == route_key and cached[1] > now:
            return cached[2].model_copy()

    gw_mac = await asyncio.to_thread(_detect_default_gateway_mac, phys_gw or None)
    default_fp = NetworkFingerprint(asn=0, kind=NetworkKind.HOME, isp="unknown", gateway_mac=gw_mac)
    fp = default_fp
    ttl_sec = 15.0
    try:
        data: dict[str, Any] | None = None
        if os.name == "nt" and phys_idx is not None and int(phys_idx) > 0:
            data = await _fetch_cloudflare_meta_physical(int(phys_idx), timeout)
        # Never fall back to plain httpx when bypass/TUN is active, or we would record the VPN exit ASN as ISP.
        if data is None and (os.name != "nt" or phys_idx is None) and not detect_bypass_active():
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
                resp = await client.get(
                    "https://speed.cloudflare.com/meta",
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                        "Referer": "https://speed.cloudflare.com/",
                    },
                )
                if resp.status_code == 200:
                    parsed = resp.json()
                    if isinstance(parsed, dict):
                        data = parsed
        if isinstance(data, dict):
            asn = int(data.get("asn") or 0)
            isp = str(data.get("asOrganization") or "unknown")
            kind = (
                NetworkKind.MOBILE
                if any(m in isp.lower() for m in ("mobile", "mts", "megafon", "vimpelcom", "tele2", "yota"))
                else NetworkKind.HOME
            )
            fp = NetworkFingerprint(asn=asn, kind=kind, isp=isp, gateway_mac=gw_mac)
            if asn > 0:
                ttl_sec = 120.0
    except Exception:
        pass

    if not gw_mac:
        if phys_gw:
            with _PROBE_CACHE_LOCK:
                if (_GW_MAC_CACHE.get(phys_gw) or ("", 0.0))[0] == "":
                    _GW_MAC_CACHE.pop(phys_gw, None)
        gw_mac = await asyncio.to_thread(_detect_default_gateway_mac, phys_gw or None)
        if gw_mac:
            fp = fp.model_copy(update={"gateway_mac": gw_mac})

    if use_cache and route_key:
        with _PROBE_CACHE_LOCK:
            _NETWORK_FP_CACHE = (route_key, time.monotonic() + ttl_sec, fp.model_copy())
    return fp


def order_system_nameservers(raw_ns: Sequence[str]) -> list[str]:
    """Partition system nameservers into healthy + currently deprioritized (dead-on-timeout) servers."""
    now_ns = time.monotonic()
    clean_ns = [str(ns) for ns in raw_ns if str(ns)]
    with _PROBE_CACHE_LOCK:
        dep = {k: v for k, v in _DEPRIORITIZED_SYSTEM_NS.items() if v > now_ns}
        if len(dep) != len(_DEPRIORITIZED_SYSTEM_NS):
            _DEPRIORITIZED_SYSTEM_NS.clear()
            _DEPRIORITIZED_SYSTEM_NS.update(dep)
        healthy = [ns for ns in clean_ns if ns not in dep]
        stale = [ns for ns in clean_ns if ns in dep]
    return healthy + stale


def record_system_nameserver_winner(ordered_ns: Sequence[str], winner_ns: str) -> None:
    """Clear winner from deprioritized cache and deprioritize any earlier nameservers it failed over past."""
    if not winner_ns or winner_ns not in ordered_ns:
        return
    idx = list(ordered_ns).index(winner_ns)
    with _PROBE_CACHE_LOCK:
        _DEPRIORITIZED_SYSTEM_NS.pop(winner_ns, None)
        if idx > 0:
            exp = time.monotonic() + 120.0
            for dead_ns in ordered_ns[:idx]:
                _DEPRIORITIZED_SYSTEM_NS[dead_ns] = exp


async def probe_dns(
    domain: str,
    doh_url: str = "https://1.1.1.1/dns-query",
    system_nameservers: Sequence[str] | None = None,
    system_port: int = 53,
    timeout: float = 3.0,
) -> DnsProbeResult:
    """Compare system DNS resolver against DoH resolver concurrently."""

    async def _query_system() -> tuple[str, list[str]]:
        ordered_ns: list[str] = []
        auto_order = system_nameservers is None
        try:
            resolver = dns.asyncresolver.Resolver()
            if system_nameservers:
                resolver.nameservers = list(system_nameservers)
            elif resolver.nameservers:
                ordered_ns = order_system_nameservers([str(ns) for ns in resolver.nameservers])
                resolver.nameservers = ordered_ns
                resolver.timeout = min(0.55, max(0.25, timeout / 3.0))
            resolver.port = system_port
            resolver.lifetime = timeout
            ans = await resolver.resolve(domain, "A")
            if auto_order and ordered_ns:
                record_system_nameserver_winner(ordered_ns, str(getattr(ans, "nameserver", "") or ""))
            sys_ips = [r.address for r in ans]
            if not sys_ips or any(is_stub_ip(ip) for ip in sys_ips):
                return "stub_ip", sys_ips
            return "ok", sys_ips
        except dns.resolver.NXDOMAIN:
            return "nxdomain", []
        except Exception:
            return "timeout", []

    async def _query_doh() -> tuple[str, list[str]]:
        doh_candidates = [doh_url]
        if doh_url == "https://1.1.1.1/dns-query":
            doh_candidates.append("https://8.8.8.8/dns-query")

        q = dns.message.make_query(domain, dns.rdatatype.A)
        wire = q.to_wire()

        async def _query_one(candidate_url: str) -> tuple[str, list[str]]:
            try:
                async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
                    resp = await client.post(
                        candidate_url,
                        content=wire,
                        headers={
                            "Content-Type": "application/dns-message",
                            "Accept": "application/dns-message",
                        },
                    )
                    if resp.status_code == 200:
                        msg = dns.message.from_wire(resp.content)
                        if msg.rcode() == dns.rcode.NXDOMAIN:
                            return "nxdomain", []
                        ips: list[str] = []
                        for rrset in msg.answer:
                            if rrset.rdtype == dns.rdatatype.A:
                                for item in rrset:
                                    ips.append(item.address)
                        if ips:
                            valid_ips = [ip for ip in ips if not is_stub_ip(ip)]
                            if valid_ips:
                                return "ok", valid_ips
            except Exception:
                pass
            return "timeout", []

        if len(doh_candidates) == 1:
            return await _query_one(doh_candidates[0])

        tasks = [asyncio.create_task(_query_one(url)) for url in doh_candidates]
        pending: set[asyncio.Task[tuple[str, list[str]]]] = set(tasks)
        last_status = "timeout"
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    status, ips = task.result()
                    if status == "ok" and ips:
                        return "ok", ips
                    if status == "nxdomain":
                        last_status = "nxdomain"
            return last_status, []
        finally:
            for rem in pending:
                rem.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    (sys_status, sys_ips), (doh_status, doh_ips) = await asyncio.gather(_query_system(), _query_doh())

    return DnsProbeResult(
        system=sys_status,
        doh=doh_status,
        system_ips=sys_ips,
        doh_ips=doh_ips,
    )


SUSPICIOUS_LOCAL_TCP_RTT_MS = 5.0
_IP_UNICAST_IF_OPT = getattr(socket, "IP_UNICAST_IF", 31)
_IPV6_UNICAST_IF_OPT = getattr(socket, "IPV6_UNICAST_IF", 31)


def _is_loopback_or_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
        return bool(addr.is_loopback or addr.is_link_local or addr.is_unspecified)
    except ValueError:
        return False


def _is_public_routable_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
        return not (addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_unspecified or addr.is_reserved)
    except ValueError:
        return False


def _apply_windows_unicast_if(sock: socket.socket, if_index: int | None) -> bool:
    """Bind a socket's egress interface directly to the physical NIC via IP_UNICAST_IF (bypassing TUN)."""
    if os.name != "nt" or if_index is None or int(if_index) <= 0:
        return False
    idx = int(if_index)
    try:
        if sock.family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_UNICAST_IF_OPT, struct.pack("=I", idx))
        else:
            # WinSock2 IP_UNICAST_IF takes a 4-byte interface index in network byte order (htonl)
            sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF_OPT, struct.pack("!I", idx))
        return True
    except OSError:
        return False


async def _open_physical_connection(
    ip: str,
    port: int,
    *,
    timeout: float,
    ssl_ctx: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
    iface_idx: int | None = None,
    local_port: int | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a TCP (or TLS) connection bound to the physical egress NIC via IP_UNICAST_IF and optional local_port."""
    is_local = _is_loopback_or_local_ip(ip)
    eff_iface = None if is_local else (iface_idx if iface_idx is not None else detect_physical_egress_iface())
    bind_iface = (not is_local) and os.name == "nt" and eff_iface is not None and int(eff_iface) > 0
    if not bind_iface and local_port is None:
        return await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl_ctx, server_hostname=server_hostname),
            timeout=timeout,
        )

    loop = asyncio.get_running_loop()
    connect_host = str(ip).strip()
    try:
        addr_obj = ipaddress.ip_address(connect_host)
        family = socket.AF_INET6 if addr_obj.version == 6 else socket.AF_INET
    except ValueError:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(connect_host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        if not infos:
            raise OSError(f"Could not resolve {connect_host}")
        # Prefer IPv4 so Windows IP_UNICAST_IF (IPPROTO_IP) applies cleanly.
        chosen = next((i for i in infos if i[0] == socket.AF_INET), infos[0])
        family = chosen[0]
        connect_host = str(chosen[4][0])
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        if bind_iface:
            _apply_windows_unicast_if(sock, int(eff_iface))
        if local_port is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            bind_host = "::" if family == socket.AF_INET6 else "0.0.0.0"
            sock.bind((bind_host, int(local_port)))
        await asyncio.wait_for(loop.sock_connect(sock, (connect_host, port)), timeout=timeout)
        return await asyncio.wait_for(
            asyncio.open_connection(
                sock=sock,
                ssl=ssl_ctx,
                server_hostname=server_hostname,
            ),
            timeout=timeout,
        )
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


async def probe_tcp(
    ip: str,
    port: int = 443,
    timeout: float = 3.0,
    *,
    iface_idx: int | None = None,
    local_port: int | None = None,
) -> TcpProbeResult:
    """Probe raw TCP connectivity to target IP:port directly over the physical egress NIC (bypassing TUN)."""
    t0 = time.perf_counter()
    try:
        open_kw: dict[str, Any] = {"timeout": timeout, "iface_idx": iface_idx}
        if local_port is not None:
            open_kw["local_port"] = local_port
        _reader, writer = await _open_physical_connection(
            ip,
            port,
            **open_kw,
        )
        rtt = round((time.perf_counter() - t0) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        unreliable = bool(rtt < SUSPICIOUS_LOCAL_TCP_RTT_MS and _is_public_routable_ip(ip))
        return TcpProbeResult(result="ok", rtt_ms=rtt, target_ip=ip, unreliable=unreliable)
    except asyncio.TimeoutError:
        return TcpProbeResult(result="timeout", target_ip=ip)
    except ConnectionResetError:
        return TcpProbeResult(result="reset", target_ip=ip)
    except ConnectionRefusedError:
        return TcpProbeResult(result="refused", target_ip=ip)
    except OSError:
        return TcpProbeResult(result="reset", target_ip=ip)


async def _single_tls_handshake(
    ip: str,
    port: int,
    sni: str,
    verify: bool,
    timeout: float,
    *,
    allow_alert: bool = False,
    iface_idx: int | None = None,
    local_port: int | None = None,
) -> tuple[str, float | None]:
    """Perform a single TLS handshake to ip:port with specified SNI.
    If allow_alert=True (for neutral SNI probe), a TLS alert response from the server counts as 'ok'
    because it proves TSPU did not drop/reset the ClientHello.
    """
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    t0 = time.perf_counter()
    try:
        open_kw: dict[str, Any] = {
            "timeout": timeout,
            "ssl_ctx": ctx,
            "server_hostname": sni,
            "iface_idx": iface_idx,
        }
        if local_port is not None:
            open_kw["local_port"] = local_port
        _reader, writer = await _open_physical_connection(
            ip,
            port,
            **open_kw,
        )
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return "ok", elapsed
    except ssl.SSLCertVerificationError:
        # Certificate mismatch/verification error means ServerHello + Certificate arrived!
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return ("cert_mismatch" if verify else "ok"), elapsed
    except ssl.SSLError as e:
        msg = str(e).lower()
        # A TLS alert (e.g. unrecognized_name or internal error) on neutral SNI proves ClientHello reached the server,
        # whereas on real SNI it means the server rejected the SNI (e.g. from fake/corrupted ClientHello).
        if allow_alert and ("alert" in msg or "tlsv1" in msg or "unrecognized_name" in msg):
            return "ok", round((time.perf_counter() - t0) * 1000.0, 2)
        if "internal error" in msg or "eof" in msg or "reset" in msg:
            return "reset", None
        return "reset", None
    except asyncio.TimeoutError:
        return "timeout", None
    except (ConnectionResetError, BrokenPipeError, OSError):
        return "reset", None


_RUSSIAN_TRUSTED_CA_MARKERS: tuple[str, ...] = (
    "russian trusted",
    "mincifry",
    "минцифры",
)
_ISP_STUB_CERT_MARKERS: tuple[str, ...] = (
    "warning.rt.ru",
    "zapret-info",
    "eais",
    "blockpage",
    "isp-stub",
)


def _cert_hostname_matches(pattern: str, sni: str) -> bool:
    pat = (pattern or "").strip().lower().rstrip(".")
    host = (sni or "").strip().lower().rstrip(".")
    if not pat or not host:
        return False
    if pat == host:
        return True
    if pat.startswith("*.") and pat.count(".") >= 2:
        suffix = pat[2:]
        if host.endswith("." + suffix):
            left = host[: -(len(suffix) + 1)]
            return bool(left and "." not in left)
    return False


def _extract_cert_info_from_der(der_bytes: bytes) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    cert = x509.load_der_x509_certificate(der_bytes)
    issuer_parts: list[str] = []
    for attr in cert.issuer:
        issuer_parts.append(str(attr.value or ""))
    issuer_str = " ".join(p for p in issuer_parts if p).strip()

    san_names: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_names = [str(v).strip().lower() for v in ext.value.get_values_for_type(x509.DNSName) if str(v).strip()]
    except x509.ExtensionNotFound:
        san_names = []

    cn_names: list[str] = []
    try:
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            val = str(attr.value or "").strip().lower()
            if val:
                cn_names.append(val)
    except Exception:
        cn_names = []

    return {
        "issuer": issuer_str,
        "san_dns": san_names,
        "common_names": cn_names,
    }


def _analyze_peer_certificate(cert_info: dict[str, Any] | None, sni: str) -> dict[str, Any]:
    if not cert_info:
        return {
            "ok": False,
            "hostname_match": False,
            "russian_trusted_ca": False,
            "isp_stub_cert": False,
            "issuer": "",
            "matched_names": [],
            "reason": "no_cert",
        }
    issuer = str(cert_info.get("issuer") or "").strip()
    issuer_low = issuer.lower()
    san_dns = [str(x).strip().lower() for x in (cert_info.get("san_dns") or ()) if str(x).strip()]
    common_names = [str(x).strip().lower() for x in (cert_info.get("common_names") or ()) if str(x).strip()]
    candidate_names = list(dict.fromkeys([*san_dns, *common_names]))
    names_low = " ".join(candidate_names)

    russian_ca = any(m in issuer_low for m in _RUSSIAN_TRUSTED_CA_MARKERS)
    isp_stub = any(m in issuer_low or m in names_low for m in _ISP_STUB_CERT_MARKERS)
    matched = [pat for pat in candidate_names if _cert_hostname_matches(pat, sni)]
    hostname_match = bool(matched)

    if russian_ca:
        reason = "russian_trusted_ca"
        ok = False
    elif isp_stub:
        reason = "isp_stub_cert"
        ok = False
    elif not hostname_match:
        reason = "cert_mismatch"
        ok = False
    else:
        reason = "ok"
        ok = True

    return {
        "ok": ok,
        "hostname_match": hostname_match,
        "russian_trusted_ca": russian_ca,
        "isp_stub_cert": isp_stub,
        "issuer": issuer,
        "matched_names": matched,
        "reason": reason,
    }


async def check_tls_certificate_and_dns_stub(
    domain: str,
    ip: str,
    *,
    port: int = 443,
    doh_url: str = "https://1.1.1.1/dns-query",
    timeout: float = 2.5,
    iface_idx: int | None = None,
) -> dict[str, Any]:
    """Check if resolved IP is a DNS stub (vs DoH) and inspect peer certificate against SNI/ISP stubs."""
    clean_dom = (domain or "").strip().lower().rstrip(".")
    clean_ip = (ip or "").strip().split("%", 1)[0]
    eff_to = min(max(0.5, float(timeout)), 2.0)

    doh_ips: list[str] = []
    doh_ok = False
    try:
        dns_res = await probe_dns(clean_dom, doh_url=doh_url, timeout=eff_to)
        doh_ok = dns_res.doh == "ok"
        doh_ips = list(dns_res.doh_ips or ())
    except Exception:
        doh_ok = False
        doh_ips = []

    dns_stub = bool(clean_ip) and (
        is_stub_ip(clean_ip)
        or (doh_ok and bool(doh_ips) and not ips_overlap_or_same_subnet24([clean_ip], doh_ips))
    )

    cert_res: dict[str, Any] = {
        "ok": True,
        "hostname_match": True,
        "russian_trusted_ca": False,
        "isp_stub_cert": False,
        "issuer": "",
        "matched_names": [],
        "reason": "skipped",
    }
    cert_err = ""
    if clean_ip and clean_dom:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        writer: asyncio.StreamWriter | None = None
        try:
            _reader, writer = await _open_physical_connection(
                clean_ip,
                port,
                timeout=eff_to,
                ssl_ctx=ctx,
                server_hostname=clean_dom,
                iface_idx=iface_idx,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            if der:
                cert_info = _extract_cert_info_from_der(der)
                cert_res = _analyze_peer_certificate(cert_info, clean_dom)
            else:
                cert_res = _analyze_peer_certificate(None, clean_dom)
        except Exception as exc:  # noqa: BLE001
            cert_err = f"{type(exc).__name__}: {exc}"[:160]
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    if dns_stub:
        stage = "dns_stub"
        err = f"dns_stub: {clean_ip} not in DoH {doh_ips[:3]}"
        ok = False
    elif not cert_res.get("ok") and cert_res.get("reason") in (
        "russian_trusted_ca",
        "isp_stub_cert",
        "cert_mismatch",
    ):
        stage = str(cert_res["reason"])
        err = f"{stage}: sni={clean_dom} issuer={cert_res.get('issuer', '')}"[:200]
        ok = False
    else:
        stage = "ok"
        err = cert_err
        ok = not cert_err

    return {
        "ok": ok,
        "stage": stage,
        "cert": cert_res,
        "dns_stub": dns_stub,
        "resolved_ip": clean_ip,
        "doh_ips": doh_ips,
        "error": err,
    }


async def probe_tls(
    ip: str,
    real_sni: str,
    neutral_sni: str = "example.com",
    port: int = 443,
    timeout: float = 3.5,
    *,
    local_port: int | None = None,
    neutral_local_port: int | None = None,
) -> TlsProbeResult:
    """Compare TLS handshake with real SNI vs neutral SNI concurrently to the same IP."""
    silence_proactor_connection_reset()
    if local_port is not None and neutral_local_port is None:
        neutral_local_port = DEFAULT_SRC_PORT_ALLOCATOR.allocate()
    (real_res, ttfb), (neutral_res, _) = await asyncio.gather(
        _single_tls_handshake(ip, port, real_sni, verify=False, timeout=timeout, allow_alert=False, local_port=local_port),
        _single_tls_handshake(ip, port, neutral_sni, verify=False, timeout=timeout, allow_alert=True, local_port=neutral_local_port),
    )
    return TlsProbeResult(real_sni=real_res, neutral_sni=neutral_res, ttfb_ms=ttfb)



_ISP_BLOCK_MARKERS: tuple[str, ...] = ("warning.rt.ru", "eais", "zapret-info", "доступ ограничен")
_GEO_BLOCK_BODY_MARKERS: tuple[str, ...] = (
    "unsupported_country",
    "not available in your country",
    "not available in your region",
    "region is not supported",
    "country_blocked",
    "geo-blocked",
    "geoblocked",
    "service is not available in your country",
    "unavailable in your country",
)
_GEO_BLOCK_LOCATION_MARKERS: tuple[str, ...] = (
    "unsupported",
    "unavailable",
    "geo-block",
    "geoblock",
    "not-available",
)
_WAF_GEO_403_MARKERS: tuple[str, ...] = (
    "access denied",
    "reference #",
    "edgesuite.net",
    "you don't have permission to access",
    "cf-error",
    "attention required",
)


def is_waf_or_geo_403(
    status_code: int | None,
    body_low: str = "",
    location_low: str = "",
) -> bool:
    """Detect Akamai/Cloudflare/WAF/Geo-block 403 responses that must escalate off direct."""
    if status_code != 403:
        return False
    combined = f"{body_low or ''}\n{location_low or ''}".lower()
    return any(m in combined for m in _WAF_GEO_403_MARKERS)


def _parse_http_head_meta(raw_head: bytes) -> dict[str, Any]:
    """Extract HTTP status, Content-Length, Location, ISP block, geo-block, and CF challenge signals."""
    http_status: int | None = None
    content_length: int | None = None
    location: str | None = None
    server_hdr = ""
    cf_mitigated = ""
    header_len = 0
    body_bytes = b""
    if raw_head:
        sep_idx = raw_head.find(b"\r\n\r\n")
        if sep_idx != -1:
            hdr_bytes = raw_head[:sep_idx]
            header_len = sep_idx + 4
            body_bytes = raw_head[header_len:]
        else:
            hdr_bytes = raw_head
        lines = hdr_bytes.decode("ascii", errors="ignore").split("\r\n")
        if lines:
            m_status = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", lines[0].strip())
            if m_status:
                try:
                    http_status = int(m_status.group(1))
                except ValueError:
                    http_status = None
        for hline in lines[1:]:
            if ":" not in hline:
                continue
            k, v = hline.split(":", 1)
            kl = k.strip().lower()
            vs = v.strip()
            if kl == "content-length" and vs.isdigit():
                content_length = int(vs)
            elif kl == "location":
                location = vs
            elif kl == "server":
                server_hdr = vs.lower()
            elif kl == "cf-mitigated":
                cf_mitigated = vs.lower()

    loc_low = (location or "").lower()
    body_low = body_bytes.decode("utf-8", errors="ignore").lower()
    isp_block = any(m in loc_low for m in ("warning.rt.ru", "block.", "rkn", "forbidden", "eais")) or (
        bool(body_low) and any(m in body_low for m in _ISP_BLOCK_MARKERS)
    )
    geo_block = (
        http_status == 451
        or any(m in loc_low for m in _GEO_BLOCK_LOCATION_MARKERS)
        or any(m in body_low for m in _GEO_BLOCK_BODY_MARKERS)
        or is_waf_or_geo_403(http_status, body_low, loc_low)
        or ("access denied" in body_low and ("country" in body_low or "region" in body_low))
    )
    cf_challenge = (
        http_status == 403
        and not geo_block
        and not isp_block
        and (bool(cf_mitigated) or "cloudflare" in server_hdr or "just a moment" in body_low)
    )
    return {
        "http_status": http_status,
        "content_length": content_length,
        "location": location,
        "header_len": header_len,
        "isp_block": isp_block,
        "geo_block": geo_block,
        "cf_challenge": cf_challenge,
    }


async def probe_stall(
    ip: str,
    sni: str,
    port: int = 443,
    path: str = "/",
    expected_min_bytes: int = 64,
    timeout: float = 4.0,
    url_path: str | None = None,
    min_kbps: float = 0.0,
    *,
    iface_idx: int | None = None,
    local_port: int | None = None,
    require_min_bytes: bool = False,
) -> StallProbeResult:
    """Send an HTTPS GET after TLS handshake and check if data transfer stalls or resets (throttling / byte-counter block)."""
    silence_proactor_connection_reset()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    effective_path = path
    if url_path is not None:
        raw_up = url_path.strip()
        if raw_up.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(raw_up)
            effective_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        elif raw_up:
            effective_path = raw_up if raw_up.startswith("/") else f"/{raw_up}"

    t0 = time.perf_counter()
    deadline = t0 + timeout
    total_read = 0
    raw_head = bytearray()
    eof_clean = False
    writer: asyncio.StreamWriter | None = None
    try:
        open_kw: dict[str, Any] = {
            "timeout": max(0.1, deadline - time.perf_counter()),
            "ssl_ctx": ctx,
            "server_hostname": sni,
            "iface_idx": iface_idx,
        }
        if local_port is not None:
            open_kw["local_port"] = local_port
        reader, writer = await _open_physical_connection(
            ip,
            port,
            **open_kw,
        )
        req = (
            f"GET {effective_path} HTTP/1.1\r\n"
            f"Host: {sni}\r\n"
            f"User-Agent: Mozilla/5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=max(0.1, deadline - time.perf_counter()))

        read_cap = max(32768, int(expected_min_bytes))
        while total_read < read_cap:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise asyncio.TimeoutError
            chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
            if not chunk:
                eof_clean = True
                break
            if len(raw_head) < 4096:
                raw_head.extend(chunk[: 4096 - len(raw_head)])
            total_read += len(chunk)

        meta = _parse_http_head_meta(bytes(raw_head))
        http_status = meta["http_status"]
        content_length = meta["content_length"]
        location = meta["location"]
        header_len = int(meta["header_len"] or 0)
        isp_block = bool(meta["isp_block"])
        geo_block = bool(meta["geo_block"])
        cf_challenge = bool(meta.get("cf_challenge", False))

        if isp_block:
            return StallProbeResult(
                result="stall",
                bytes_read=total_read,
                http_status=http_status,
                isp_block_detected=True,
                geo_block_detected=geo_block,
                location=location,
                content_length=content_length,
                eof_clean=eof_clean,
                cf_challenge=cf_challenge,
            )

        body_received = max(0, total_read - header_len) if header_len > 0 else 0
        body_complete = (
            (content_length is not None and header_len > 0 and body_received >= content_length)
            or (http_status in (204, 304) and header_len > 0)
        )
        elapsed = max(time.perf_counter() - t0, 0.001)
        kbps = round((total_read * 8 / 1000.0) / elapsed, 2)

        # A TCP FIN before the declared Content-Length is a truncated body (DPI cut), never "ok".
        if (
            eof_clean
            and not body_complete
            and content_length is not None
            and header_len > 0
            and body_received < content_length
        ):
            return StallProbeResult(
                result="stall",
                bytes_read=total_read,
                throughput_kbps=kbps if total_read > 0 else None,
                http_status=http_status,
                geo_block_detected=geo_block,
                location=location,
                content_length=content_length,
                eof_clean=eof_clean,
                cf_challenge=cf_challenge,
            )

        # Cleanly finished short HTTP response (EOF or full Content-Length < 16KB) is NOT a 16KB stall
        # unless require_min_bytes=True (e.g., real GGC /videoplayback media stream verification).
        if (eof_clean or body_complete) and total_read > 0:
            if require_min_bytes and total_read < expected_min_bytes:
                return StallProbeResult(
                    result="stall",
                    bytes_read=total_read,
                    throughput_kbps=kbps,
                    http_status=http_status,
                    geo_block_detected=geo_block,
                    location=location,
                    content_length=content_length,
                    eof_clean=eof_clean,
                    cf_challenge=cf_challenge,
                )
            if min_kbps > 0 and kbps < min_kbps:
                return StallProbeResult(
                    result="stall",
                    bytes_read=total_read,
                    throughput_kbps=kbps,
                    http_status=http_status,
                    geo_block_detected=geo_block,
                    location=location,
                    content_length=content_length,
                    eof_clean=eof_clean,
                    cf_challenge=cf_challenge,
                )
            return StallProbeResult(
                result="ok",
                bytes_read=total_read,
                throughput_kbps=kbps,
                http_status=http_status,
                geo_block_detected=geo_block,
                location=location,
                content_length=content_length,
                eof_clean=eof_clean,
                cf_challenge=cf_challenge,
            )

        if total_read < expected_min_bytes:
            return StallProbeResult(
                result="stall",
                bytes_read=total_read,
                throughput_kbps=kbps if total_read > 0 else None,
                http_status=http_status,
                geo_block_detected=geo_block,
                location=location,
                content_length=content_length,
                eof_clean=eof_clean,
                cf_challenge=cf_challenge,
            )
        if min_kbps > 0 and kbps < min_kbps:
            return StallProbeResult(
                result="stall",
                bytes_read=total_read,
                throughput_kbps=kbps,
                http_status=http_status,
                geo_block_detected=geo_block,
                location=location,
                content_length=content_length,
                eof_clean=eof_clean,
                cf_challenge=cf_challenge,
            )
        return StallProbeResult(
            result="ok",
            bytes_read=total_read,
            throughput_kbps=kbps,
            http_status=http_status,
            geo_block_detected=geo_block,
            location=location,
            content_length=content_length,
            eof_clean=eof_clean,
            cf_challenge=cf_challenge,
        )
    except asyncio.TimeoutError:
        meta = _parse_http_head_meta(bytes(raw_head))
        return StallProbeResult(
            result="stall" if total_read > 0 else "timeout",
            bytes_read=total_read,
            http_status=meta["http_status"],
            geo_block_detected=bool(meta["geo_block"]),
            isp_block_detected=bool(meta["isp_block"]),
            location=meta["location"],
            content_length=meta["content_length"],
            cf_challenge=bool(meta.get("cf_challenge", False)),
        )
    except (ConnectionResetError, ssl.SSLError, OSError):
        return StallProbeResult(result="reset", bytes_read=total_read)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


_QUIC_V1_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def _encode_quic_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("QUIC varint must be non-negative")
    if value < 64:
        return bytes([value])
    if value < 16384:
        return struct.pack("!H", 0x4000 | value)
    if value < 1073741824:
        return struct.pack("!I", 0x80000000 | value)
    if value < (1 << 62):
        return struct.pack("!Q", 0xC000000000000000 | value)
    raise ValueError("QUIC varint exceeds 62-bit maximum")


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def _build_quic_tls13_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii", errors="ignore")[:253]
    exts = bytearray()
    if sni_bytes:
        host_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
        sn_list = struct.pack("!H", len(host_entry)) + host_entry
        exts.extend(struct.pack("!HH", 0x0000, len(sn_list)) + sn_list)
    # supported_versions: TLS 1.3 (0x0304)
    exts.extend(struct.pack("!HHBH", 0x002B, 3, 2, 0x0304))
    # supported_groups: x25519 (0x001d)
    exts.extend(struct.pack("!HHHH", 0x000A, 4, 2, 0x001D))
    # signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
    exts.extend(struct.pack("!HHHHH", 0x000D, 6, 4, 0x0403, 0x0804))
    # key_share: x25519 (32-byte key)
    ks_entry = struct.pack("!HH", 0x001D, 32) + os.urandom(32)
    exts.extend(struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry)
    # ALPN: h3
    alpn_entry = b"\x02h3"
    exts.extend(struct.pack("!HHH", 0x0010, len(alpn_entry) + 2, len(alpn_entry)) + alpn_entry)
    # quic_transport_parameters (0x0039): minimal RFC 9000 params + empty initial_source_connection_id (0x0f)
    tp = bytearray()
    for param_id, param_val in ((0x04, 1048576), (0x05, 262144), (0x06, 262144), (0x08, 16)):
        val_b = _encode_quic_varint(param_val)
        tp.extend(_encode_quic_varint(param_id) + _encode_quic_varint(len(val_b)) + val_b)
    tp.extend(b"\x0f\x00")
    exts.extend(struct.pack("!HH", 0x0039, len(tp)) + tp)

    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"  # empty legacy_session_id
        + struct.pack("!H", 6)
        + b"\x13\x01\x13\x02\x13\x03"
        + b"\x01\x00"  # null compression
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _build_quic_initial_packet(sni: str) -> bytes:
    """Build an RFC 9001 QUIC v1 Initial packet with AEAD-encrypted TLS 1.3 ClientHello and header protection."""
    dcid = os.urandom(8)
    initial_secret = _hkdf_extract(_QUIC_V1_INITIAL_SALT, dcid)
    client_initial_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
    quic_key = _hkdf_expand_label(client_initial_secret, b"quic key", 16)
    quic_iv = _hkdf_expand_label(client_initial_secret, b"quic iv", 12)
    quic_hp = _hkdf_expand_label(client_initial_secret, b"quic hp", 16)

    client_hello = _build_quic_tls13_client_hello(sni)
    # CRYPTO frame (0x06) at offset 0
    crypto_frame = b"\x06\x00" + _encode_quic_varint(len(client_hello)) + client_hello
    pn = b"\x00\x00\x00\x00"
    aead_tag_len = 16

    # Long Header: Initial (0xC3 => 4-byte PN), Version 1, 8-byte DCID, 0-byte SCID, 0-byte Token
    header_prefix = b"\xc3" + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00\x00"
    min_body = len(pn) + len(crypto_frame) + aead_tag_len
    body_target = max(min_body, 1200 - len(header_prefix) - 2)
    len_field = _encode_quic_varint(body_target)
    pad_len = max(0, body_target - min_body)
    plaintext = crypto_frame + (b"\x00" * pad_len)

    unprotected_header = header_prefix + len_field
    aad = unprotected_header + pn
    ciphertext = AESGCM(quic_key).encrypt(quic_iv, plaintext, aad)

    # RFC 9001 Section 5.4.1 header protection using AES-128-ECB over 16-byte sample
    encryptor = Cipher(algorithms.AES(quic_hp), modes.ECB()).encryptor()
    mask = encryptor.update(ciphertext[:16]) + encryptor.finalize()
    protected_first = unprotected_header[0] ^ (mask[0] & 0x0F)
    protected_pn = bytes(b ^ m for b, m in zip(pn, mask[1:5]))
    return bytes([protected_first]) + unprotected_header[1:] + protected_pn + ciphertext


class _QuicDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future[bytes]) -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


async def probe_quic(
    ip: str,
    sni: str,
    port: int = 443,
    timeout: float = 2.0,
    *,
    iface_idx: int | None = None,
) -> QuicProbeResult:
    """Send a UDP/443 QUIC Initial packet directly via physical egress NIC and check if a UDP response arrives."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    t0 = time.perf_counter()
    transport = None
    udp_sock: socket.socket | None = None
    try:
        eff_iface = iface_idx if iface_idx is not None else (
            None if _is_loopback_or_local_ip(ip) else detect_physical_egress_iface()
        )
        if os.name == "nt" and eff_iface is not None and int(eff_iface) > 0 and not _is_loopback_or_local_ip(ip):
            family = socket.AF_INET6 if ":" in str(ip) else socket.AF_INET
            udp_sock = socket.socket(family, socket.SOCK_DGRAM)
            udp_sock.setblocking(False)
            _apply_windows_unicast_if(udp_sock, int(eff_iface))
            udp_sock.connect((ip, port))
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _QuicDatagramProtocol(fut),
                sock=udp_sock,
            )
            udp_sock = None
        else:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _QuicDatagramProtocol(fut),
                remote_addr=(ip, port),
            )
        transport.sendto(_build_quic_initial_packet(sni))
        await asyncio.wait_for(fut, timeout=timeout)
        rtt = round((time.perf_counter() - t0) * 1000.0, 2)
        return QuicProbeResult(result="ok", rtt_ms=rtt)
    except asyncio.TimeoutError:
        return QuicProbeResult(result="timeout")
    except (ConnectionResetError, OSError):
        return QuicProbeResult(result="reset")
    finally:
        if udp_sock is not None:
            try:
                udp_sock.close()
            except OSError:
                pass
        if transport is not None:
            transport.close()


async def probe_protocol_block(
    ip: str,
    port: int = 443,
    sni: str = "example.com",
    timeout: float = 3.0,
) -> ProtocolBlockProbeResult:
    """Probe whether a reachable endpoint permits post-handshake tunnel traffic or blocks the protocol."""
    tls_res, _ = await _single_tls_handshake(ip, port, sni, verify=False, timeout=timeout)
    if tls_res != "ok":
        return ProtocolBlockProbeResult(result="unreachable", detail="endpoint_tls_failed")

    stall_res = await probe_stall(ip, sni=sni, port=port, expected_min_bytes=64, timeout=timeout)
    if stall_res.result in ("reset", "stall", "timeout"):
        return ProtocolBlockProbeResult(result="protocol_block", detail=f"post_handshake_{stall_res.result}")
    return ProtocolBlockProbeResult(result="ok", detail="stream_healthy")


async def run_fast_triage_probes(
    domain: str,
    *,
    probe_host: str | None = None,
    target_ip: str | None = None,
    tcp_port: int = 443,
    doh_url: str = "https://1.1.1.1/dns-query",
    timeout: float = 1.5,
    expected_min_bytes: int = 16384,
) -> ProbesSummary:
    """1-step lightweight triage without neutral_sni or QUIC probes (DNS -> TCP -> TLS real_sni -> Stall)."""
    silence_proactor_connection_reset()
    target_dom = (probe_host or domain or "").strip().lower().rstrip(".")
    dns_res = await probe_dns(target_dom, doh_url=doh_url, timeout=timeout)
    ip = target_ip or (dns_res.doh_ips[0] if dns_res.doh_ips else (dns_res.system_ips[0] if dns_res.system_ips else None))
    if not ip:
        return ProbesSummary(dns=dns_res)

    use_isolated = not _is_loopback_or_local_ip(ip)
    tcp_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None
    tls_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None
    stall_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None

    tcp_res = await probe_tcp(ip, port=tcp_port, timeout=timeout, local_port=tcp_sport)
    if tcp_res.result != "ok":
        return ProbesSummary(dns=dns_res, tcp=tcp_res)

    real_status, ttfb_ms = await _single_tls_handshake(
        ip, tcp_port, target_dom, verify=False, timeout=timeout, local_port=tls_sport
    )
    tls_res = TlsProbeResult(real_sni=real_status, neutral_sni="skipped", ttfb_ms=ttfb_ms)
    if real_status == "ok":
        stall_res = await probe_stall(
            ip,
            sni=target_dom,
            port=tcp_port,
            expected_min_bytes=expected_min_bytes,
            timeout=timeout,
            local_port=stall_sport,
        )
    else:
        stall_res = StallProbeResult(result="skipped")
    return ProbesSummary(
        dns=dns_res,
        tcp=tcp_res,
        tls=tls_res,
        stall=stall_res,
        quic=QuicProbeResult(result="skipped"),
    )


async def run_domain_probes(
    domain: str,
    target_ip: str | None = None,
    tcp_port: int = 443,
    udp_port: int = 443,
    doh_url: str = "https://1.1.1.1/dns-query",
    timeout: float = 3.0,
    *,
    probe_host: str | None = None,
    expected_min_bytes: int = 16384,
) -> ProbesSummary:
    """Run the full diagnostic ladder of probes for a domain using isolated SrcPort 62000-62999 + IP_UNICAST_IF."""
    silence_proactor_connection_reset()
    target_dom = (probe_host or domain or "").strip().lower().rstrip(".")
    dns_res = await probe_dns(target_dom, doh_url=doh_url, timeout=timeout)
    ip = target_ip or (dns_res.doh_ips[0] if dns_res.doh_ips else (dns_res.system_ips[0] if dns_res.system_ips else None))
    if not ip:
        return ProbesSummary(dns=dns_res)

    use_isolated = not _is_loopback_or_local_ip(ip)
    tcp_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None
    tls_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None
    neutral_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None
    stall_sport = DEFAULT_SRC_PORT_ALLOCATOR.allocate() if use_isolated else None

    tcp_res = await probe_tcp(ip, port=tcp_port, timeout=timeout, local_port=tcp_sport)
    if tcp_res.result != "ok":
        return ProbesSummary(dns=dns_res, tcp=tcp_res)

    async def _tls_and_stall() -> tuple[TlsProbeResult, StallProbeResult]:
        tls_r = await probe_tls(
            ip,
            real_sni=target_dom,
            port=tcp_port,
            timeout=timeout,
            local_port=tls_sport,
            neutral_local_port=neutral_sport,
        )
        if tls_r.real_sni == "ok":
            stall_r = await probe_stall(
                ip,
                sni=target_dom,
                port=tcp_port,
                expected_min_bytes=expected_min_bytes,
                timeout=timeout,
                local_port=stall_sport,
            )
        else:
            stall_r = StallProbeResult(result="skipped")
        return tls_r, stall_r

    (tls_res, stall_res), quic_res = await asyncio.gather(
        _tls_and_stall(),
        probe_quic(ip, sni=target_dom, port=udp_port, timeout=min(timeout, 1.5)),
    )
    return ProbesSummary(
        dns=dns_res,
        tcp=tcp_res,
        tls=tls_res,
        stall=stall_res,
        quic=quic_res,
    )


DEFAULT_SERVICE_TEST_TARGETS: tuple[dict[str, Any], ...] = (
    {
        "service_group": "youtube",
        "label": "YouTube",
        "domain": "youtube.com",
        "url": "https://www.youtube.com/generate_204",
    },
    {
        "service_group": "youtube",
        "label": "YouTube CDN (16KB+)",
        "domain": "i.ytimg.com",
        "url": "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg",
        "min_bytes": 16384,
    },
    {
        "service_group": "discord",
        "label": "Discord",
        "domain": "discord.com",
        "url": "https://discord.com/api/v10/gateway",
    },
    {
        "service_group": "discord",
        "label": "Discord Invite",
        "domain": "discord.gg",
        "url": "https://discord.gg/",
    },
    {
        "service_group": "discord",
        "label": "Discord CDN (16KB+)",
        "domain": "cdn.discordapp.com",
        "url": "https://cdn.discordapp.com/embed/avatars/0.png",
        "min_bytes": 16384,
    },
    {
        "service_group": "discord",
        "label": "Discord Media (16KB+)",
        "domain": "media.discordapp.net",
        "url": "https://media.discordapp.net/attachments/0/0/test.png",
        "min_bytes": 16384,
    },
    {
        "service_group": "telegram",
        "label": "Telegram Web",
        "domain": "telegram.org",
        "url": "https://telegram.org/",
    },
    {
        "service_group": "telegram",
        "label": "Telegram API",
        "domain": "api.telegram.org",
        "url": "https://api.telegram.org/",
    },
    {
        "service_group": "telegram",
        "label": "Telegram DC",
        "domain": "dc2.telegram.org",
        "url": "tcp://149.154.167.220:443",
    },
    {
        "service_group": "spotify",
        "label": "Spotify",
        "domain": "open.spotify.com",
        "url": "https://open.spotify.com/",
    },
    {
        "service_group": "ai",
        "label": "ChatGPT",
        "domain": "chatgpt.com",
        "url": "https://chatgpt.com/",
    },
    {
        "service_group": "twitch",
        "label": "Twitch",
        "domain": "twitch.tv",
        "url": "https://www.twitch.tv/",
    },
    {
        "service_group": "instagram",
        "label": "Instagram",
        "domain": "instagram.com",
        "url": "https://www.instagram.com/",
    },
    {
        "service_group": "x",
        "label": "X (Twitter)",
        "domain": "x.com",
        "url": "https://x.com/",
    },
    {
        "service_group": "steam",
        "label": "Steam Store",
        "domain": "store.steampowered.com",
        "url": "https://store.steampowered.com/",
    },
    {
        "service_group": "steam",
        "label": "Steam API (CM)",
        "domain": "api.steampowered.com",
        "url": "https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/",
    },
    {
        "service_group": "steam",
        "label": "Steam Community",
        "domain": "steamcommunity.com",
        "url": "https://steamcommunity.com/",
    },
    {
        "service_group": "steam",
        "label": "Steam CDN",
        "domain": "shared.steamstatic.com",
        "url": "https://shared.steamstatic.com/store_item_assets/steam/apps/730/header.jpg",
        "min_bytes": 4096,
    },
)


def infer_service_group(domain: str) -> str:
    low = (domain or "").strip().lower()
    if any(k in low for k in ("youtube", "googlevideo", "ytimg", "youtu.be", "ggpht")):
        return "youtube"
    if any(k in low for k in ("discord", "dis.gd")):
        return "discord"
    if any(k in low for k in ("telegram", "t.me", "telesco.pe", "tdesktop")):
        return "telegram"
    if "spotify" in low:
        return "spotify"
    if any(k in low for k in ("twitch", "ttvnw", "jtvnw")):
        return "twitch"
    if any(k in low for k in ("chatgpt", "openai", "claude", "anthropic", "grok", "x.ai", "gemini")):
        return "ai"
    if any(k in low for k in ("instagram", "cdninstagram")):
        return "instagram"
    if any(k in low for k in ("x.com", "twitter", "twimg")):
        return "x"
    if any(k in low for k in ("steampowered", "steamcommunity", "steamstatic", "steamcontent", "steamserver")):
        return "steam"
    if "facebook" in low:
        return "social"
    return "other"


_HEADLESS_CDN_PROBE_URLS: dict[str, str] = {
    "ytimg.com": "https://i.ytimg.com/",
    "ggpht.com": "https://www.youtube.com/",
    "ttvnw.net": "https://www.twitch.tv/",
    "jtvnw.net": "https://www.twitch.tv/",
    "sndcdn.com": "https://soundcloud.com/",
    "vimeocdn.com": "https://vimeo.com/",
    "cdninstagram.com": "https://www.instagram.com/",
    "fbcdn.net": "https://www.facebook.com/",
    "twimg.com": "https://x.com/",
    "discordcdn.com": "https://discord.com/",
    "discordapp.net": "https://media.discordapp.net/attachments/0/0/test.png",
    "discordapp.com": "https://cdn.discordapp.com/embed/avatars/0.png",
}


def resolve_connectivity_probe_url(domain: str) -> tuple[str, str]:
    """Return `(probe_url, probe_host)` avoiding bare headless CDN roots without matching root TLS certs."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return "https:///", ""
    # Never rewrite googlevideo.com / GGC shards to www.youtube.com (hides real data-plane throttling).
    if clean == "googlevideo.com" or clean.endswith(".googlevideo.com"):
        return f"https://{clean}/", clean
    mapped = _HEADLESS_CDN_PROBE_URLS.get(clean)
    if mapped:
        host = (urllib.parse.urlsplit(mapped).hostname or clean).lower()
        return mapped, host
    try:
        from netdoctor.core.services import get_default_probe_host, load_service_catalog

        default_host = get_default_probe_host(clean)
        if default_host:
            return f"https://{default_host}/", default_host.lower()
        for cl in load_service_catalog().get("clusters") or ():
            if not cl.get("atomic_cluster"):
                continue
            primary = cl.get("domains") or ()
            companions = cl.get("companion_domains") or ()
            if clean in companions and clean not in primary and primary:
                p_host = str(primary[0]).strip().lower()
                if p_host:
                    return f"https://{p_host}/", p_host
    except Exception:  # noqa: BLE001
        pass
    return f"https://{clean}/", clean


_ISP_BLOCK_MARKERS: tuple[str, ...] = ("warning.rt.ru", "eais", "zapret-info", "доступ ограничен")


async def probe_domain_connectivity(
    domain: str,
    *,
    url: str | None = None,
    service_group: str = "",
    proxy_url: str | None = None,
    timeout: float = 3.5,
    verify_tls: bool = True,
    min_bytes: int = 0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, object]:
    """Run a real live end-to-end connectivity check (HTTPS GET/stream or TCP/443) for a domain/service."""
    silence_proactor_connection_reset()
    clean_dom = (domain or "").strip().lower()
    group = service_group or infer_service_group(clean_dom)
    target_url = (url or f"https://{clean_dom}/").strip()

    if target_url.startswith("tcp://"):
        parsed = urllib.parse.urlsplit(target_url)
        host = parsed.hostname or clean_dom
        port = int(parsed.port or 443)
        res = await probe_tcp(host, port=port, timeout=timeout)
        ok = res.result == "ok"
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": ok,
            "status_code": 200 if ok else None,
            "latency_ms": round(res.rtt_ms, 1) if res.rtt_ms is not None else None,
            "stage": "tcp" if ok else res.result,
            "error": "" if ok else f"TCP {host}:{port} -> {res.result}",
        }

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
        ),
        "Accept": "*/*",
    }
    bytes_read = 0
    owns_client = client is None
    active_client = client
    t0 = 0.0
    ttfb_ms: float | None = None
    try:
        if owns_client:
            if proxy_url is None:
                active_client = httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(local_address="0.0.0.0", verify=verify_tls),
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                )
            else:
                active_client = httpx.AsyncClient(
                    proxy=proxy_url,
                    timeout=timeout,
                    follow_redirects=False,
                    verify=verify_tls,
                    trust_env=False,
                )
        assert active_client is not None
        # Start timer after client/SSLContext setup so CA bundle load isn't billed as network latency.
        t0 = time.perf_counter()
        async with active_client.stream("GET", target_url, headers=headers) as resp:
            ttfb_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            status_code = int(resp.status_code)
            loc = str(resp.headers.get("location") or "").lower()
            ctype = str(resp.headers.get("content-type") or "").lower()
            cl_raw = str(resp.headers.get("content-length") or "").strip()
            content_length = int(cl_raw) if cl_raw.isdigit() else None
            sample = bytearray()
            read_limit = min_bytes if min_bytes > 0 else 8192
            try:
                async for chunk in resp.aiter_bytes():
                    bytes_read += len(chunk)
                    if len(sample) < 4096:
                        sample.extend(chunk[: 4096 - len(sample)])
                    if bytes_read >= read_limit:
                        break
            except httpx.TimeoutException:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                if min_bytes > 0:
                    return {
                        "domain": clean_dom,
                        "service_group": group,
                        "url": target_url,
                        "ok": False,
                        "status_code": status_code,
                        "latency_ms": elapsed_ms,
                        "stage": "throttle_16kb",
                        "body_timeout": True,
                        "error": f"Обрыв/троттлинг потока ({bytes_read} из {min_bytes} байт)",
                    }
                return {
                    "domain": clean_dom,
                    "service_group": group,
                    "url": target_url,
                    "ok": False,
                    "status_code": status_code,
                    "latency_ms": elapsed_ms,
                    "stage": "tarpit_timeout",
                    "body_timeout": True,
                    "error": "Таймаут чтения тела ответа (tarpit/DPI)",
                }
            except (httpx.RemoteProtocolError, httpx.ReadError, OSError):
                # Mid-body reset/abort is a failure even when min_bytes == 0
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return {
                    "domain": clean_dom,
                    "service_group": group,
                    "url": target_url,
                    "ok": False,
                    "status_code": status_code,
                    "latency_ms": elapsed_ms,
                    "stage": "throttle_16kb" if min_bytes > 0 else "body_reset",
                    "error": (f"Обрыв/троттлинг потока ({bytes_read} из {min_bytes} байт)" if min_bytes > 0 else f"Обрыв соединения посреди тела ответа ({bytes_read} байт)"),
                }
            is_text_like = any(t in ctype for t in ("html", "json", "text")) or not ctype
            body_head = bytes(sample).decode("utf-8", errors="ignore").lower() if is_text_like else ""

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        reported_ms = ttfb_ms if (min_bytes <= 0 and ttfb_ms is not None) else elapsed_ms
        # Reject obvious Russian ISP DPI redirect/HTML block pages
        if any(marker in loc for marker in ("warning.rt.ru", "block.", "rkn", "forbidden", "eais")) or (
            body_head and any(marker in body_head for marker in _ISP_BLOCK_MARKERS)
        ):
            return {
                "domain": clean_dom,
                "service_group": group,
                "url": target_url,
                "ok": False,
                "status_code": status_code,
                "latency_ms": reported_ms,
                "stage": "dpi_redirect",
                "error": f"ISP block page -> {loc[:80] or clean_dom}",
            }
        is_waf_403 = is_waf_or_geo_403(status_code, body_head, loc)
        if is_waf_403:
            return {
                "domain": clean_dom,
                "service_group": group,
                "url": target_url,
                "ok": False,
                "status_code": status_code,
                "latency_ms": reported_ms,
                "stage": "geo_403",
                "error": f"WAF/Geo 403 (HTTP {status_code})",
            }
        is_geo_marker = (
            status_code == 451
            or any(m in loc for m in _GEO_BLOCK_LOCATION_MARKERS)
            or (body_head and any(m in body_head for m in _GEO_BLOCK_BODY_MARKERS))
        )
        req_path = urllib.parse.urlsplit(target_url).path or "/"
        is_ai_direct_block = is_geoblock_or_ai_domain(clean_dom) and (
            status_code in (403, 429, 451)
            or "/sorry" in loc
            or (proxy_url is None and status_code in (301, 302) and req_path == "/")
        )
        if is_geo_marker or is_ai_direct_block or (
            proxy_url is not None and is_geoblock_or_ai_domain(clean_dom) and (status_code in (403, 429, 451) or "/sorry" in loc)
        ):
            return {
                "domain": clean_dom,
                "service_group": group,
                "url": target_url,
                "ok": False,
                "status_code": status_code,
                "latency_ms": reported_ms,
                "stage": "geo_block",
                "error": f"Geo-block HTTP {status_code}",
            }
        clean_eof_short = (
            content_length is not None
            and 0 < content_length < min_bytes
            and bytes_read >= content_length
            and status_code not in (403, 451)
        )
        if min_bytes > 0 and status_code < 500 and bytes_read < min_bytes and not clean_eof_short:
            return {
                "domain": clean_dom,
                "service_group": group,
                "url": target_url,
                "ok": False,
                "status_code": status_code,
                "latency_ms": elapsed_ms,
                "stage": "throttle_16kb",
                "error": f"Обрыв/троттлинг потока ({bytes_read} из {min_bytes} байт)",
            }
        ok = status_code < 500
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": ok,
            "status_code": status_code,
            "latency_ms": reported_ms,
            "stage": "https" if ok else f"http_{status_code}",
            "error": "" if ok else f"HTTP {status_code}",
        }
    except httpx.ReadTimeout:
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": False,
            "status_code": None,
            "latency_ms": None,
            "stage": "throttle_16kb" if min_bytes > 0 else "timeout",
            "error": (
                f"Обрыв/троттлинг потока ({bytes_read} из {min_bytes} байт)"
                if min_bytes > 0
                else "Таймаут чтения ответа (DPI/ТСПУ)"
            ),
        }
    except httpx.TimeoutException:
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": False,
            "status_code": None,
            "latency_ms": None,
            "stage": "timeout",
            "error": "Таймаут соединения (блокировка DPI/IP)",
        }
    except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError, ssl.SSLError) as exc:
        msg = str(exc)
        low = msg.lower()
        if "getaddrinfo" in low or "name or service" in low or "dns" in low:
            stage = "dns"
        elif isinstance(exc, ssl.SSLError) or "ssl" in low or "tls" in low or "certificate" in low or "eof" in low:
            stage = "tls"
        elif min_bytes > 0 and bytes_read > 0:
            stage = "throttle_16kb"
        else:
            stage = "reset"
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": False,
            "status_code": None,
            "latency_ms": None,
            "stage": stage,
            "error": msg[:120],
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "domain": clean_dom,
            "service_group": group,
            "url": target_url,
            "ok": False,
            "status_code": None,
            "latency_ms": None,
            "stage": "error",
            "error": str(exc)[:120],
        }
    finally:
        if owns_client and active_client is not None and hasattr(active_client, "aclose"):
            await active_client.aclose()


def _tls_ext(ext_type: int, data: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def build_padded_tls13_client_hello(host: str, *, min_len: int = 1650) -> bytes:
    """Build a valid TLS 1.3 ClientHello with RFC 7685 padding >= `min_len` bytes (2 TCP segments over MTU 1380)."""
    clean_host = (host or "").strip().lower().rstrip(".")
    host_bytes = clean_host.encode("ascii", errors="ignore") or b"example.com"
    sni_list = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes
    sni_ext = _tls_ext(0x0000, len(sni_list).to_bytes(2, "big") + sni_list)
    supported_versions = _tls_ext(0x002B, b"\x04\x03\x04\x03\x03")
    supported_groups = _tls_ext(0x000A, b"\x00\x04\x00\x1D\x00\x17")
    ec_point_formats = _tls_ext(0x000B, b"\x01\x00")
    sig_algs_raw = b"\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01"
    sig_algs = _tls_ext(0x000D, len(sig_algs_raw).to_bytes(2, "big") + sig_algs_raw)
    psk_modes = _tls_ext(0x002D, b"\x01\x01")
    x25519_pub = os.urandom(32)
    ks_entry = b"\x00\x1D" + len(x25519_pub).to_bytes(2, "big") + x25519_pub
    key_share = _tls_ext(0x0033, len(ks_entry).to_bytes(2, "big") + ks_entry)

    base_exts = sni_ext + supported_versions + supported_groups + ec_point_formats + sig_algs + psk_modes + key_share
    ciphers = b"\x13\x01\x13\x02\x13\x03\xC0\x2F\xC0\x2B"
    prefix = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + len(ciphers).to_bytes(2, "big")
        + ciphers
        + b"\x01\x00"
    )
    base_total = 5 + 4 + len(prefix) + 2 + len(base_exts)
    exts = base_exts
    if min_len > base_total:
        pad_len = max(0, min_len - base_total - 4)
        exts = base_exts + _tls_ext(0x0015, b"\x00" * pad_len)
    body = prefix + len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def parse_tls_server_hello(data: bytes) -> tuple[bool, str]:
    """Validate raw TLS record bytes start with a Handshake ServerHello (0x16 ... 0x02)."""
    if not data:
        return False, "empty_response"
    rec_type = data[0]
    if rec_type == 0x15:
        code = data[6] if len(data) > 6 else 0
        return False, f"tls_alert_{code}"
    if rec_type == 0x16 and len(data) >= 6 and data[5] == 0x02:
        return True, "tls_pq"
    return False, "invalid_tls_response"


async def probe_pq_tls_handshake(
    host: str,
    port: int = 443,
    *,
    ip: str | None = None,
    timeout: float = 3.0,
    min_hello_bytes: int = 1650,
    local_port: int = 0,
) -> dict[str, Any]:
    """Send a multi-segment TLS 1.3 ClientHello (>= 1650B with RFC 7685 padding) and verify ServerHello."""
    clean_host = (host or "").strip().lower().rstrip(".")
    target_ip = (ip or "").strip()
    if not target_ip:
        ips = await _resolve_host_ips_for_stream(clean_host, timeout=min(timeout, 2.5))
        if not ips:
            return {
                "ok": False,
                "host": clean_host,
                "ip": "",
                "hello_bytes": 0,
                "latency_ms": None,
                "stage": "dns",
                "error": "dns_failed",
            }
        target_ip = ips[0]
    hello = build_padded_tls13_client_hello(clean_host, min_len=min_hello_bytes)
    t0 = time.perf_counter()
    writer = None
    try:
        reader, writer = await _open_physical_connection(
            target_ip,
            port,
            timeout=timeout,
            local_port=local_port,
        )
        writer.write(hello)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        ok, stage = parse_tls_server_hello(resp)
        return {
            "ok": ok,
            "host": clean_host,
            "ip": target_ip,
            "hello_bytes": len(hello),
            "latency_ms": elapsed_ms,
            "stage": stage,
            "error": "" if ok else stage,
        }
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "host": clean_host,
            "ip": target_ip,
            "hello_bytes": len(hello),
            "latency_ms": elapsed_ms,
            "stage": "timeout" if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) else "pq_tls_failed",
            "error": f"{type(exc).__name__}: {exc}"[:120],
        }
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass


def _extract_stream_media_from_text(text: str, rx: re.Pattern[str]) -> tuple[str | None, str | None]:
    unescaped = text.replace("\\/", "/").replace("\\u0026", "&")
    pb_m = re.search(
        r"https://([a-z0-9.\-]+\.googlevideo\.com)(/videoplayback\?[^\"'\s<>\\]+)",
        unescaped,
        re.IGNORECASE,
    )
    if pb_m:
        return pb_m.group(1).strip().lower().strip("."), pb_m.group(2)
    m = rx.search(unescaped)
    if m:
        return str(m.group(1)).strip().lower().strip("."), None
    return None, None


async def discover_stream_media_target(
    discovery_url: str,
    shard_regex: str,
    *,
    proxy_url: str | None = None,
    timeout: float = 4.0,
) -> tuple[str | None, str | None]:
    """Discover a real CDN stream shard hostname and optional signed `/videoplayback?...` path."""
    silence_proactor_connection_reset()
    rx = re.compile(shard_regex, re.IGNORECASE)
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9",
    }
    fallback_shard: str | None = None
    try:
        if proxy_url:
            async with httpx.AsyncClient(
                proxy=proxy_url,
                timeout=timeout,
                follow_redirects=True,
                trust_env=False,
            ) as client:
                async with client.stream("GET", discovery_url, headers=headers) as resp:
                    buf = ""
                    async for chunk in resp.aiter_text():
                        buf += chunk
                        sh, pb = _extract_stream_media_from_text(buf, rx)
                        if sh and pb:
                            return sh, pb
                        if sh and not fallback_shard:
                            fallback_shard = sh
                        if len(buf) >= 524288:
                            break
                        if len(buf) > 4096:
                            buf = buf[-4096:]
            return fallback_shard, None

        parsed = urllib.parse.urlsplit(discovery_url)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return None, None
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        ips = await _resolve_host_ips_for_stream(host, timeout=min(timeout, 2.5))
        if not ips:
            return None, None
        ctx = ssl.create_default_context()
        reader, writer = await _open_physical_connection(
            ips[0], 443, timeout=timeout, ssl_ctx=ctx, server_hostname=host
        )
        try:
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: {headers['User-Agent']}\r\n"
                "Accept-Language: en-US,en;q=0.9\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii", errors="ignore")
            writer.write(req)
            await writer.drain()
            buf_bytes = bytearray()
            while len(buf_bytes) < 524288:
                chunk_b = await asyncio.wait_for(reader.read(16384), timeout=timeout)
                if not chunk_b:
                    break
                buf_bytes.extend(chunk_b)
                sh, pb = _extract_stream_media_from_text(buf_bytes.decode("latin1", errors="ignore"), rx)
                if sh and pb:
                    return sh, pb
                if sh and not fallback_shard:
                    fallback_shard = sh
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        return fallback_shard, None
    return fallback_shard, None


async def discover_stream_shard(
    discovery_url: str,
    shard_regex: str,
    *,
    proxy_url: str | None = None,
    timeout: float = 4.0,
) -> str | None:
    """Discover a real CDN stream shard hostname from `discovery_url` using `shard_regex`."""
    shard, _ = await discover_stream_media_target(
        discovery_url,
        shard_regex,
        proxy_url=proxy_url,
        timeout=timeout,
    )
    return shard


async def _resolve_host_ips_for_stream(host: str, *, timeout: float = 2.5) -> list[str]:
    ips: list[str] = []
    try:
        dns_res = await probe_dns(host, timeout=timeout)
        ips = [ip for ip in (dns_res.doh_ips or []) if ip]
    except Exception:  # noqa: BLE001
        ips = []
    if not ips:
        try:
            info = await asyncio.get_running_loop().getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
            ips = list(dict.fromkeys(str(item[4][0]) for item in info if item and item[4]))
        except Exception:  # noqa: BLE001
            ips = []
    return ips


async def probe_stream_shard(
    shard_host: str,
    *,
    stream_domain: str = "",
    probe_path: str = "/generate_204",
    proxy_url: str | None = None,
    timeout: float = 4.0,
    min_bytes: int = 262144,
    min_sustained_kbps: float = 300.0,
    require_pq_handshake: bool = False,
    require_sustained: bool = False,
) -> dict[str, Any]:
    """Probe a real CDN stream shard over proxy (VPN) or physical NIC (direct/DPI). Rejects bare root domains."""
    clean_shard = (shard_host or "").strip().lower().strip(".")
    clean_root = (stream_domain or "").strip().lower().strip(".")
    if not clean_shard or (clean_root and clean_shard == clean_root):
        return {
            "ok": False,
            "host": clean_shard,
            "status_code": None,
            "latency_ms": None,
            "stage": "stream_shard_required",
            "error": "stream_shard_required",
        }
    clean_path = probe_path if probe_path.startswith("/") else f"/{probe_path}"
    if proxy_url:
        res = await probe_domain_connectivity(
            clean_shard,
            url=f"https://{clean_shard}{clean_path}",
            proxy_url=proxy_url,
            timeout=timeout,
            verify_tls=True,
        )
        res["host"] = clean_shard
        return res

    t0 = time.perf_counter()
    ips = await _resolve_host_ips_for_stream(clean_shard, timeout=min(timeout, 2.5))
    if not ips:
        return {
            "ok": False,
            "host": clean_shard,
            "status_code": None,
            "latency_ms": None,
            "stage": "dns",
            "error": "stream_shard_dns_failed",
        }
    pq_ok: bool | None = None
    if require_pq_handshake:
        pq_res = await probe_pq_tls_handshake(clean_shard, ip=ips[0], timeout=min(timeout, 3.0))
        pq_ok = bool(pq_res.get("ok"))
        if not pq_ok:
            return {
                "ok": False,
                "host": clean_shard,
                "ip": ips[0],
                "status_code": None,
                "latency_ms": pq_res.get("latency_ms"),
                "pq_ok": False,
                "stage": "pq_tls_failed",
                "error": str(pq_res.get("error") or "pq_tls_failed"),
            }
    check_sustained = bool(require_sustained or clean_path.startswith("/videoplayback"))
    try:
        ctx = ssl.create_default_context()
        reader, writer = await _open_physical_connection(
            ips[0], 443, timeout=timeout, ssl_ctx=ctx, server_hostname=clean_shard
        )
        try:
            range_hdr = f"Range: bytes=0-{max(min_bytes, 262144) - 1}\r\n" if check_sustained else ""
            req = (
                f"GET {clean_path} HTTP/1.1\r\n"
                f"Host: {clean_shard}\r\n"
                "User-Agent: Mozilla/5.0\r\n"
                f"{range_hdr}"
                "Connection: close\r\n\r\n"
            ).encode("ascii", errors="ignore")
            writer.write(req)
            await writer.drain()
            raw_head = bytearray()
            header_end = -1
            deadline = time.monotonic() + max(0.5, float(timeout))
            while header_end < 0 and len(raw_head) < 16384:
                rem = max(0.1, deadline - time.monotonic())
                chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
                if not chunk:
                    break
                raw_head.extend(chunk)
                header_end = raw_head.find(b"\r\n\r\n")
            if header_end >= 0:
                header_bytes = bytes(raw_head[:header_end])
                body = bytearray(raw_head[header_end + 4 :])
            else:
                header_bytes = bytes(raw_head)
                body = bytearray()
            t_64k: float | None = time.perf_counter() if len(body) >= 65536 else None
            t_body_start = time.perf_counter()
            if check_sustained:
                while len(body) < min_bytes:
                    rem = deadline - time.monotonic()
                    if rem <= 0.05:
                        break
                    try:
                        chunk = await asyncio.wait_for(reader.read(32768), timeout=rem)
                    except (TimeoutError, asyncio.TimeoutError):
                        break
                    if not chunk:
                        break
                    body.extend(chunk)
                    if t_64k is None and len(body) >= 65536:
                        t_64k = time.perf_counter()
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
        t_end = time.perf_counter()
        elapsed_ms = round((t_end - t0) * 1000.0, 1)
        head = header_bytes.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        m_code = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", head)
        code = int(m_code.group(1)) if m_code else None
        body_bytes = len(body)
        if t_64k is not None and body_bytes > 65536:
            dt_tail = max(0.001, t_end - t_64k)
            sustained_kBps = round(((body_bytes - 65536) / dt_tail) / 1024.0, 1)
        else:
            dt_all = max(0.001, t_end - t_body_start)
            sustained_kBps = round((body_bytes / dt_all) / 1024.0, 1) if body_bytes > 0 else 0.0
        ok = code is not None and 100 <= code < 400
        stage = "https" if ok else f"http_{code or 'invalid'}"
        err = "" if ok else (head or "empty_response")
        if ok and check_sustained:
            if body_bytes < min(min_bytes, 131072) or sustained_kBps < float(min_sustained_kbps):
                ok = False
                stage = "throttle_ggc"
                err = f"GGC throttled ({body_bytes}B, {sustained_kBps:.0f} KB/s)"
        return {
            "ok": ok,
            "host": clean_shard,
            "ip": ips[0],
            "status_code": code,
            "latency_ms": elapsed_ms,
            "bytes_read": body_bytes,
            "sustained_kbps": sustained_kBps,
            "pq_ok": pq_ok,
            "stage": stage,
            "error": err,
        }
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "host": clean_shard,
            "ip": ips[0],
            "status_code": None,
            "latency_ms": elapsed_ms,
            "stage": "timeout" if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) else "tls",
            "error": f"{type(exc).__name__}: {exc}"[:120],
        }


def select_probe_host_for_target(target: Any, recent_hosts: Sequence[str] = ()) -> str:
    """Pick the best concrete probe host for an OffloadTarget (declarative, zero service hardcode)."""
    from netdoctor.core.services import get_default_probe_host, get_stream_probe_spec

    domains = tuple(str(d or "").strip().lower().strip(".") for d in (getattr(target, "domains", ()) or ()) if str(d or "").strip())
    if not domains:
        return ""
    recents = [str(h or "").strip().lower().strip(".") for h in recent_hosts if str(h or "").strip()]

    spec = get_stream_probe_spec(domains[0])
    if spec:
        stream_roots = tuple(str(sd or "").strip().lower().strip(".") for sd in (spec.get("domains") or ()) if sd)
        for h in recents:
            if any(h.endswith("." + sr) and h != sr for sr in stream_roots):
                return h

    decl_payload = str(getattr(target, "payload_probe_host", None) or "").strip().lower().strip(".")
    if decl_payload:
        return decl_payload

    for h in recents:
        if any(h.endswith("." + d) and h != d for d in domains):
            return h
    for h in recents:
        if h in domains:
            return h
    for d in domains:
        def_host = get_default_probe_host(d)
        if def_host:
            return def_host
    return domains[0]


def select_two_phase_probe_hosts(target: Any, recent_hosts: Sequence[str] = ()) -> tuple[str | None, str]:
    """Return `(stream_probe_host, payload_probe_host)` for an OffloadTarget (zero service hardcode)."""
    from netdoctor.core.services import get_default_probe_host, get_stream_probe_spec

    domains = tuple(str(d or "").strip().lower().strip(".") for d in (getattr(target, "domains", ()) or ()) if str(d or "").strip())
    decl_payload = str(getattr(target, "payload_probe_host", None) or "").strip().lower().strip(".")
    decl_discovery_url = str(getattr(target, "stream_discovery_url", None) or "").strip()
    if not domains:
        return None, decl_payload
    recents = [str(h or "").strip().lower().strip(".") for h in recent_hosts if str(h or "").strip()]

    spec = get_stream_probe_spec(domains[0])
    if not spec:
        return None, decl_payload or select_probe_host_for_target(target, recents)

    stream_roots = tuple(str(sd or "").strip().lower().strip(".") for sd in (spec.get("domains") or ()) if sd)

    def _is_stream_host(h: str) -> bool:
        return any(h == sr or h.endswith("." + sr) for sr in stream_roots)

    stream_host: str | None = None
    # When declarative local stream discovery is configured, never take stream_host from VPN recent_hosts.
    if not decl_discovery_url:
        for h in recents:
            if any(h.endswith("." + sr) and h != sr for sr in stream_roots):
                stream_host = h
                break

    payload_host = decl_payload
    non_stream_domains = [d for d in domains if not _is_stream_host(d)]
    if not payload_host:
        # Prefer www.<primary> or subdomain of primary domain from recent traffic.
        for h in recents:
            if not _is_stream_host(h) and (h == f"www.{domains[0]}" or h.endswith("." + domains[0])):
                payload_host = h
                break
    if not payload_host:
        for h in recents:
            if not _is_stream_host(h) and any(h == d or h.endswith("." + d) for d in non_stream_domains):
                payload_host = h
                break
    if not payload_host:
        disc_url = decl_discovery_url or str(spec.get("discovery_url") or "").strip()
        if disc_url:
            disc_host = (urllib.parse.urlparse(disc_url).hostname or "").strip().lower().strip(".")
            if disc_host and not _is_stream_host(disc_host) and any(disc_host == d or disc_host.endswith("." + d) for d in non_stream_domains):
                payload_host = disc_host
    if not payload_host:
        for d in non_stream_domains:
            def_host = get_default_probe_host(d)
            if def_host and not _is_stream_host(def_host):
                payload_host = def_host
                break
    if not payload_host:
        payload_host = non_stream_domains[0] if non_stream_domains else domains[0]
    return stream_host, payload_host


async def discover_local_stream_host(
    discovery_url: str,
    host_regex: str,
    *,
    timeout: float = 6.0,
    ip: str | None = None,
    local_port: int | None = None,
    iface_idx: int | None = None,
    open_conn_fn: Any | None = None,
    max_bytes: int = 2 * 1024 * 1024,
) -> str | None:
    """Fetch `discovery_url` strictly over physical NIC and extract the first local host matching `host_regex`."""
    silence_proactor_connection_reset()
    parsed = urllib.parse.urlsplit(str(discovery_url or "").strip())
    host = (parsed.hostname or "").strip().lower().strip(".")
    if not host or not host_regex:
        return None
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    rx = re.compile(host_regex, re.IGNORECASE)
    target_ip = (ip or "").strip()
    if not target_ip and open_conn_fn is None:
        ips = await _resolve_host_ips_for_stream(host, timeout=min(timeout, 2.5))
        if not ips:
            return None
        target_ip = ips[0]

    deadline = time.perf_counter() + max(0.5, float(timeout))
    writer: asyncio.StreamWriter | None = None
    try:
        rem = max(0.2, deadline - time.perf_counter())
        if open_conn_fn is not None:
            reader, writer = await open_conn_fn(host, target_ip or host, rem)
        else:
            ctx = ssl.create_default_context()
            open_kw: dict[str, Any] = {
                "timeout": rem,
                "ssl_ctx": ctx,
                "server_hostname": host,
                "iface_idx": iface_idx,
            }
            if local_port is not None:
                open_kw["local_port"] = local_port
            reader, writer = await _open_physical_connection(target_ip, 443, **open_kw)
    except Exception:  # noqa: BLE001
        return None

    try:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
            "Accept-Encoding: gzip\r\n"
            "Accept-Language: en-US,en;q=0.9\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=max(0.2, deadline - time.perf_counter()))

        raw_buf = bytearray()
        headers_parsed = False
        is_chunked = False
        is_gzip = False
        chunk_buf = bytearray()
        chunk_remaining = 0
        chunk_done = False
        decompressor: zlib._Decompress | None = None
        text_tail = ""
        total_raw = 0
        limit = max(65536, int(max_bytes))

        def _decode_chunked_bytes(data: bytes) -> bytes:
            nonlocal chunk_remaining, chunk_done
            if chunk_done:
                return b""
            chunk_buf.extend(data)
            out = bytearray()
            while not chunk_done and chunk_buf:
                if chunk_remaining > 0:
                    take = min(chunk_remaining, len(chunk_buf))
                    out.extend(chunk_buf[:take])
                    del chunk_buf[:take]
                    chunk_remaining -= take
                    if chunk_remaining == 0:
                        if chunk_buf.startswith(b"\r\n"):
                            del chunk_buf[:2]
                        elif len(chunk_buf) < 2:
                            break
                    continue
                if chunk_buf.startswith(b"\r\n"):
                    del chunk_buf[:2]
                nl = chunk_buf.find(b"\r\n")
                if nl < 0:
                    break
                size_line = chunk_buf[:nl].split(b";", 1)[0].strip()
                del chunk_buf[: nl + 2]
                try:
                    csize = int(size_line, 16)
                except ValueError:
                    chunk_done = True
                    break
                if csize == 0:
                    chunk_done = True
                    break
                chunk_remaining = csize
            return bytes(out)

        def _scan_body(body_part: bytes) -> str | None:
            nonlocal text_tail
            if not body_part:
                return None
            decoded_bytes = body_part
            if is_gzip and decompressor is not None:
                try:
                    decoded_bytes = decompressor.decompress(body_part)
                except zlib.error:
                    return None
            if not decoded_bytes:
                return None
            haystack = text_tail + decoded_bytes.decode("utf-8", errors="ignore")
            m = rx.search(haystack)
            if m:
                val = m.group(1) if m.lastindex else m.group(0)
                return str(val).strip().lower().strip(".") or None
            text_tail = haystack[-512:] if len(haystack) > 512 else haystack
            return None

        while total_raw < limit:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(32768), timeout=rem)
            if not chunk:
                break
            total_raw += len(chunk)
            if not headers_parsed:
                raw_buf.extend(chunk)
                sep = raw_buf.find(b"\r\n\r\n")
                if sep < 0:
                    if len(raw_buf) > 32768:
                        return None
                    continue
                head_text = bytes(raw_buf[:sep]).decode("latin1", errors="ignore").lower()
                body_init = bytes(raw_buf[sep + 4 :])
                raw_buf.clear()
                headers_parsed = True
                is_chunked = "transfer-encoding:" in head_text and "chunked" in head_text
                is_gzip = "content-encoding:" in head_text and "gzip" in head_text
                if is_gzip:
                    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
                payload_part = _decode_chunked_bytes(body_init) if is_chunked else body_init
            else:
                payload_part = _decode_chunked_bytes(chunk) if is_chunked else chunk
            hit = _scan_body(payload_part)
            if hit:
                return hit
            if chunk_done:
                break
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
    return None


async def probe_dpi_sni_reachability(
    host: str,
    *,
    ip: str | None = None,
    path: str = "/",
    timeout: float = 2.5,
    max_status: int = 600,
    local_port: int | None = None,
    iface_idx: int | None = None,
    open_conn_fn: Any | None = None,
) -> dict[str, Any]:
    """Phase A DPI probe: TLS handshake + any valid HTTP response (including 400/403/404)."""
    silence_proactor_connection_reset()
    clean_host = (host or "").strip().lower().strip(".")
    clean_path = path if path.startswith("/") else f"/{path}"
    if not clean_host:
        return {"ok": False, "host": "", "bytes_read": 0, "status_code": None, "stage": "invalid_host", "error": "empty_host"}

    target_ip = (ip or "").strip()
    if not target_ip and open_conn_fn is None:
        ips = await _resolve_host_ips_for_stream(clean_host, timeout=min(timeout, 2.5))
        if not ips:
            return {"ok": False, "host": clean_host, "bytes_read": 0, "status_code": None, "stage": "dns", "error": "dns_failed"}
        target_ip = ips[0]

    deadline = time.perf_counter() + max(0.5, float(timeout))
    writer: asyncio.StreamWriter | None = None
    try:
        rem = max(0.2, deadline - time.perf_counter())
        if open_conn_fn is not None:
            reader, writer = await open_conn_fn(clean_host, target_ip or clean_host, rem)
        else:
            ctx = ssl.create_default_context()
            open_kw: dict[str, Any] = {
                "timeout": rem,
                "ssl_ctx": ctx,
                "server_hostname": clean_host,
                "iface_idx": iface_idx,
            }
            if local_port is not None:
                open_kw["local_port"] = local_port
            reader, writer = await _open_physical_connection(target_ip, 443, **open_kw)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "host": clean_host,
            "ip": target_ip,
            "bytes_read": 0,
            "status_code": None,
            "stage": "timeout" if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) else "tls",
            "error": f"{type(exc).__name__}: {exc}"[:120],
        }

    raw_head = bytearray()
    read_err: BaseException | None = None
    try:
        req = (
            f"GET {clean_path} HTTP/1.1\r\n"
            f"Host: {clean_host}\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=max(0.2, deadline - time.perf_counter()))
        while len(raw_head) < 4096 and b"\r\n\r\n" not in raw_head:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                read_err = asyncio.TimeoutError("sni_head_timeout")
                break
            chunk = await asyncio.wait_for(reader.read(4096 - len(raw_head)), timeout=rem)
            if not chunk:
                break
            raw_head.extend(chunk)
    except Exception as exc:  # noqa: BLE001
        read_err = exc
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass

    meta = _parse_http_head_meta(bytes(raw_head))
    http_status = meta["http_status"]
    if meta["isp_block"]:
        return {"ok": False, "host": clean_host, "ip": target_ip, "bytes_read": len(raw_head), "status_code": http_status, "stage": "isp_block", "error": "isp_block_page"}
    if http_status is not None and 100 <= http_status < max_status:
        return {"ok": True, "host": clean_host, "ip": target_ip, "bytes_read": len(raw_head), "status_code": http_status, "stage": "sni_ok", "error": ""}
    if http_status is not None and http_status >= max_status:
        return {"ok": False, "host": clean_host, "ip": target_ip, "bytes_read": len(raw_head), "status_code": http_status, "stage": f"http_{http_status}", "error": f"bad_status_{http_status}"}
    if read_err is not None:
        return {
            "ok": False,
            "host": clean_host,
            "ip": target_ip,
            "bytes_read": len(raw_head),
            "status_code": http_status,
            "stage": "timeout" if isinstance(read_err, (TimeoutError, asyncio.TimeoutError)) else "read_error",
            "error": f"{type(read_err).__name__}: {read_err}"[:120],
        }
    return {"ok": False, "host": clean_host, "ip": target_ip, "bytes_read": len(raw_head), "status_code": http_status, "stage": "invalid_http", "error": "no_http_status"}


async def probe_dpi_two_phase(
    target: Any,
    *,
    recent_hosts: Sequence[str] = (),
    min_bytes: int = 131072,
    min_kbps: float = 64.0,
    timeout: float = 3.5,
    discovery_timeout: float = 6.0,
    cached_stream_host: str | None = None,
    discover_fn: Any | None = None,
    open_conn_fn: Any | None = None,
) -> dict[str, Any]:
    """Run Phase 1 (>=128KB HTTP 200..399 on payload host) then Phase 2 (local stream shard reachability)."""
    stream_host, payload_host = select_two_phase_probe_hosts(target, recent_hosts)
    payload_path = str(getattr(target, "payload_probe_path", None) or "/").strip() or "/"
    if not payload_path.startswith("/"):
        payload_path = f"/{payload_path}"

    # Phase 1: payload_host first (fail fast if strategy cannot even pass the canonical host).
    t_p1 = time.perf_counter()
    pay_res = await probe_dpi_payload(
        payload_host,
        path=payload_path,
        min_bytes=min_bytes,
        min_kbps=min_kbps,
        timeout=timeout,
        open_conn_fn=open_conn_fn,
    )
    phase1_ms = round((time.perf_counter() - t_p1) * 1000.0, 1)
    if not pay_res.get("ok"):
        return {
            **pay_res,
            "phase": "phase_1_payload",
            "stream_host": cached_stream_host or stream_host,
            "payload_host": payload_host,
            "phase_1": pay_res,
            "phase_2": None,
            "phase1_ms": phase1_ms,
            "phase2_ms": None,
            "discovered_stream_host": None,
        }

    # Phase 2: local stream_host (discovered via physical NIC under the live DPI strategy when configured)
    # or declarative secondary_probe_hosts (TLS + HTTP 100..499 reachability).
    disc_url = str(getattr(target, "stream_discovery_url", None) or "").strip()
    disc_rx = str(getattr(target, "stream_host_regex", None) or "").strip()
    probe_path = str(getattr(target, "stream_probe_path", None) or "/generate_204").strip() or "/generate_204"
    secondary_hosts = tuple(
        dict.fromkeys(
            str(h or "").strip().lower().strip(".")
            for h in (getattr(target, "secondary_probe_hosts", ()) or ())
            if str(h or "").strip()
            and str(h or "").strip().lower().strip(".") != payload_host
        )
    )

    if not (disc_url and disc_rx) and not cached_stream_host and secondary_hosts:
        t_p2 = time.perf_counter()
        sec_results: list[dict[str, Any]] = []
        for sec_host in secondary_hosts:
            sec_res = await probe_dpi_sni_reachability(
                sec_host,
                path="/",
                timeout=min(timeout, 2.5),
                max_status=500,
                open_conn_fn=open_conn_fn,
            )
            sec_results.append(sec_res)
            if not sec_res.get("ok"):
                phase2_ms = round((time.perf_counter() - t_p2) * 1000.0, 1)
                return {
                    **sec_res,
                    "ok": False,
                    "phase": "phase_2_secondary",
                    "stream_host": sec_host,
                    "payload_host": payload_host,
                    "phase_1": pay_res,
                    "phase_2": sec_res,
                    "secondary_results": sec_results,
                    "phase1_ms": phase1_ms,
                    "phase2_ms": phase2_ms,
                    "discovered_stream_host": None,
                }
        phase2_ms = round((time.perf_counter() - t_p2) * 1000.0, 1)
        sni_summary = {
            "ok": True,
            "stage": "sni_ok",
            "hosts": [r["host"] for r in sec_results],
            "results": sec_results,
        }
        return {
            **pay_res,
            "ok": True,
            "phase": "ok",
            "stream_host": secondary_hosts[0],
            "payload_host": payload_host,
            "phase_1": pay_res,
            "phase_2": sni_summary,
            "secondary_results": sec_results,
            "phase1_ms": phase1_ms,
            "phase2_ms": phase2_ms,
            "discovered_stream_host": None,
        }

    local_stream_host: str | None = None
    discovered_stream_host: str | None = None
    if cached_stream_host:
        local_stream_host = str(cached_stream_host).strip().lower().strip(".") or None
    elif disc_url and disc_rx:
        async def _try_discover(eff_timeout: float) -> str | None:
            try:
                if discover_fn is not None:
                    return await discover_fn(disc_url, disc_rx, timeout=eff_timeout)
                return await discover_local_stream_host(
                    disc_url,
                    disc_rx,
                    timeout=eff_timeout,
                    open_conn_fn=open_conn_fn,
                )
            except (TimeoutError, asyncio.TimeoutError):
                return None

        found = await _try_discover(discovery_timeout)
        if not found:
            found = await _try_discover(min(discovery_timeout, 4.0))
        if found:
            local_stream_host = str(found).strip().lower().strip(".") or None
            discovered_stream_host = local_stream_host
        else:
            logger.warning(
                "Local stream host discovery failed (fail-closed): target=%s url=%s",
                getattr(target, "key", ""),
                disc_url,
            )
            return {
                **pay_res,
                "ok": False,
                "phase": "phase_2_discovery",
                "stage": "discovery_failed",
                "error": "discovery_failed",
                "stream_host": None,
                "payload_host": payload_host,
                "phase_1": pay_res,
                "phase_2": None,
                "phase1_ms": phase1_ms,
                "phase2_ms": None,
                "discovered_stream_host": None,
            }
    else:
        local_stream_host = stream_host

    sni_res: dict[str, Any] | None = None
    phase2_ms: float | None = None
    if local_stream_host and local_stream_host != payload_host:
        t_p2 = time.perf_counter()
        sni_res = await probe_dpi_sni_reachability(
            local_stream_host,
            path=probe_path,
            timeout=min(timeout, 2.5),
            open_conn_fn=open_conn_fn,
        )
        phase2_ms = round((time.perf_counter() - t_p2) * 1000.0, 1)
        if not sni_res.get("ok"):
            return {
                **sni_res,
                "phase": "phase_2_stream",
                "stream_host": local_stream_host,
                "payload_host": payload_host,
                "phase_1": pay_res,
                "phase_2": sni_res,
                "phase1_ms": phase1_ms,
                "phase2_ms": phase2_ms,
                "discovered_stream_host": discovered_stream_host,
            }

    return {
        **pay_res,
        "ok": True,
        "phase": "ok",
        "stream_host": local_stream_host,
        "payload_host": payload_host,
        "phase_1": pay_res,
        "phase_2": sni_res,
        "phase1_ms": phase1_ms,
        "phase2_ms": phase2_ms,
        "discovered_stream_host": discovered_stream_host,
    }


async def probe_dpi_payload(
    host: str,
    *,
    ip: str | None = None,
    path: str = "/",
    min_bytes: int = 131072,
    min_kbps: float = 64.0,
    timeout: float = 6.0,
    local_port: int | None = None,
    iface_idx: int | None = None,
    open_conn_fn: Any | None = None,
) -> dict[str, Any]:
    """Honest DPI probe: requires TLS handshake + real GET payload >= min_bytes (or full non-empty EOF), rejecting 16KB stalls and 204."""
    silence_proactor_connection_reset()
    clean_host = (host or "").strip().lower().strip(".")
    clean_path = path if path.startswith("/") else f"/{path}"
    if not clean_host:
        return {"ok": False, "host": "", "bytes_read": 0, "kbps": 0.0, "status_code": None, "stage": "invalid_host", "error": "empty_host"}

    target_ip = (ip or "").strip()
    if not target_ip and open_conn_fn is None:
        ips = await _resolve_host_ips_for_stream(clean_host, timeout=min(timeout, 2.5))
        if not ips:
            return {"ok": False, "host": clean_host, "bytes_read": 0, "kbps": 0.0, "status_code": None, "stage": "dns", "error": "dns_failed"}
        target_ip = ips[0]

    t0 = time.perf_counter()
    deadline = t0 + max(0.5, float(timeout))
    total_read = 0
    raw_head = bytearray()
    eof_clean = False
    read_err: BaseException | None = None
    writer: asyncio.StreamWriter | None = None
    try:
        rem = max(0.2, deadline - time.perf_counter())
        if open_conn_fn is not None:
            reader, writer = await open_conn_fn(clean_host, target_ip or clean_host, rem)
        else:
            ctx = ssl.create_default_context()
            open_kw: dict[str, Any] = {
                "timeout": rem,
                "ssl_ctx": ctx,
                "server_hostname": clean_host,
                "iface_idx": iface_idx,
            }
            if local_port is not None:
                open_kw["local_port"] = local_port
            reader, writer = await _open_physical_connection(target_ip, 443, **open_kw)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "host": clean_host,
            "ip": target_ip,
            "bytes_read": 0,
            "kbps": 0.0,
            "status_code": None,
            "stage": "timeout" if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) else "tls",
            "error": f"{type(exc).__name__}: {exc}"[:120],
        }

    try:
        req = (
            f"GET {clean_path} HTTP/1.1\r\n"
            f"Host: {clean_host}\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=max(0.2, deadline - time.perf_counter()))
        while total_read < min_bytes:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                read_err = asyncio.TimeoutError("payload_timeout")
                break
            chunk = await asyncio.wait_for(reader.read(16384), timeout=rem)
            if not chunk:
                eof_clean = True
                break
            if len(raw_head) < 4096:
                raw_head.extend(chunk[: 4096 - len(raw_head)])
            total_read += len(chunk)
    except Exception as exc:  # noqa: BLE001
        read_err = exc
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass

    elapsed = max(time.perf_counter() - t0, 0.001)
    kbps = round((total_read * 8.0 / 1000.0) / elapsed, 2)
    meta = _parse_http_head_meta(bytes(raw_head))
    http_status = meta["http_status"]
    content_length = meta["content_length"]
    header_len = int(meta["header_len"] or 0)
    isp_block = bool(meta["isp_block"])
    body_received = max(0, total_read - header_len) if header_len > 0 else total_read

    base = {
        "host": clean_host,
        "ip": target_ip,
        "bytes_read": total_read,
        "body_bytes": body_received,
        "kbps": kbps,
        "status_code": http_status,
        "eof_clean": eof_clean,
    }
    if isp_block:
        return {**base, "ok": False, "stage": "isp_block", "error": "isp_block_page"}
    if total_read == 0 or http_status in (204, 304):
        return {**base, "ok": False, "stage": "empty_or_204", "error": f"status_{http_status}_no_payload"}
    if http_status is not None and not (200 <= http_status < 400):
        return {**base, "ok": False, "stage": f"http_{http_status}", "error": f"bad_status_{http_status}"}
    if read_err is not None and total_read < min_bytes:
        stage = "stall_16kb" if 8192 <= total_read <= 40960 else "incomplete"
        return {**base, "ok": False, "stage": stage, "error": f"{type(read_err).__name__}: {read_err}"[:120]}
    if total_read < min_bytes:
        if not eof_clean:
            stage = "stall_16kb" if 8192 <= total_read <= 40960 else "incomplete"
            return {**base, "ok": False, "stage": stage, "error": "truncated_before_eof"}
        if http_status is None or not (200 <= http_status < 400) or body_received <= 0:
            return {**base, "ok": False, "stage": f"http_{http_status or 'invalid'}", "error": "insufficient_response"}
        if content_length is not None and body_received < content_length:
            stage = "stall_16kb" if 8192 <= total_read <= 40960 else "truncated"
            return {**base, "ok": False, "stage": stage, "error": f"truncated_{body_received}_of_{content_length}"}
    if http_status is None:
        return {**base, "ok": False, "stage": "http_invalid", "error": "missing_http_status"}
    if min_kbps > 0 and kbps < min_kbps:
        return {**base, "ok": False, "stage": "low_throughput", "error": f"kbps_{kbps}_lt_{min_kbps}"}
    return {**base, "ok": True, "stage": "ok", "error": ""}


def check_system_clock_drift(timeout: float = 3.0) -> float | None:
    """Measure local clock drift (seconds, local - server) via HTTP Date header, or None on error."""
    from datetime import datetime, timezone
    from email.utils import parsedate_to_datetime

    urls = (
        "https://www.gstatic.com/generate_204",
        "http://cp.cloudflare.com/generate_204",
    )
    try:
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            for url in urls:
                try:
                    resp = client.head(url)
                    date_hdr = resp.headers.get("date")
                    if not date_hdr:
                        continue
                    server_dt = parsedate_to_datetime(date_hdr)
                    if server_dt.tzinfo is None:
                        server_dt = server_dt.replace(tzinfo=timezone.utc)
                    else:
                        server_dt = server_dt.astimezone(timezone.utc)
                    drift = (datetime.now(timezone.utc) - server_dt).total_seconds()
                    return round(drift, 1)
                except Exception:  # noqa: BLE001
                    continue
    except Exception:  # noqa: BLE001
        return None
    return None
