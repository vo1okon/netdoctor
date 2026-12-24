"""Incremental SQLite application graph, local WinAPI Authenticode reader, and RAM socket ring buffer."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import threading
import time
from collections import deque
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from netdoctor.core.services import get_multi_tenant_cdn_suffixes
from netdoctor.self_exclusion import (
    is_barrier_process,
    is_generic_install_root,
    is_runtime_barrier_process,
    is_self_excluded_host,
    is_self_excluded_process,
    is_wrapper_service_exe,
)
from netdoctor.storage import Storage, normalize_domain_etld1

APP_ROUTE_MODES: tuple[str, ...] = ("auto", "direct", "direct_dpi", "tcp_vpn_udp_direct", "vpn")
APP_EDGE_KINDS: tuple[str, ...] = ("parent", "publisher", "shared_domain")

# Common shared CDNs/cloud infra that must never link unrelated apps via app_domains
SHARED_CDN_DOMAINS: frozenset[str] = get_multi_tenant_cdn_suffixes() | frozenset(
    {
        "cloudflare.com",
        "cloudflare-dns.com",
        "cloudflareinsights.com",
        "google-analytics.com",
        "googletagmanager.com",
        "windowsupdate.com",
        "digicert.com",
        "sectigo.com",
        "letsencrypt.org",
        "ocsp.pki.goog",
        "pki.goog",
        "sentry.io",
        "datadoghq.com",
    }
)

# System shells where parent->child process edges must terminate
SYSTEM_SHELL_PROCESSES: frozenset[str] = frozenset(
    {
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "dllhost.exe",
        "sihost.exe",
        "wininit.exe",
        "winlogon.exe",
        "csrss.exe",
        "smss.exe",
        "system",
        "wmiprvse.exe",
        "msiexec.exe",
        "schtasks.exe",
    }
)

# Publishers shared by unrelated OS/runtime binaries that must not merge across different folders
_SYSTEM_RUNTIME_PUBLISHER_TOKENS: tuple[str, ...] = (
    "microsoft windows",
    "microsoft corporation",
    "python software foundation",
    "python",
    "java",
    "oracle america",
    "oracle corporation",
    "eclipse foundation",
    "eclipse adoptium",
    "amazon corretto",
    "azul systems",
    "openjs foundation",
    "node.js",
)

# Generic container directories that are NOT a single app's install root
_GENERIC_ROOT_DIRS: frozenset[str] = frozenset(
    {
        "program files",
        "program files (x86)",
        "windows",
        "system32",
        "syswow64",
        "users",
        "appdata",
        "local",
        "roaming",
        "locallow",
        "temp",
        "tmp",
        "programs",
        "downloads",
        "desktop",
        "documents",
        "games",
        "steamapps",
        "common",
        "bin",
        "bin64",
        "binaries",
        "win64",
        "win32",
        "x64",
        "x86",
    }
)

_PUBLISHER_CACHE_LOCK = threading.Lock()
_PUBLISHER_CACHE: dict[tuple[str, int, int], str] = {}

# WinAPI constants for local offline CryptQueryObject signature inspection (no WinVerifyTrust / no CRL / no PowerShell)
_CERT_QUERY_OBJECT_FILE = 0x00000001
_CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
_CERT_QUERY_FORMAT_FLAG_BINARY = 0x00000002
_X509_ASN_ENCODING = 0x00000001
_PKCS_7_ASN_ENCODING = 0x00010000
_ENCODING = _X509_ASN_ENCODING | _PKCS_7_ASN_ENCODING
_CMSG_SIGNER_INFO_PARAM = 6
_CERT_FIND_SUBJECT_CERT = 11 << 16
_CERT_NAME_SIMPLE_DISPLAY_TYPE = 4


class _CRYPTOAPI_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.c_void_p),
    ]


class _CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
    _fields_ = [
        ("pszObjId", ctypes.c_char_p),
        ("Parameters", _CRYPTOAPI_BLOB),
    ]


class _CMSG_SIGNER_INFO(ctypes.Structure):
    _fields_ = [
        ("dwVersion", wintypes.DWORD),
        ("Issuer", _CRYPTOAPI_BLOB),
        ("SerialNumber", _CRYPTOAPI_BLOB),
        ("HashAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("HashEncryptionAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("EncryptedHash", _CRYPTOAPI_BLOB),
        ("AuthAttrs_cAttr", wintypes.DWORD),
        ("AuthAttrs_rgAttr", ctypes.c_void_p),
        ("UnauthAttrs_cAttr", wintypes.DWORD),
        ("UnauthAttrs_rgAttr", ctypes.c_void_p),
    ]


class _CERT_INFO_HEAD(ctypes.Structure):
    """Minimal CERT_INFO prefix required by CertFindCertificateInStore(CERT_FIND_SUBJECT_CERT)."""

    _fields_ = [
        ("dwVersion", wintypes.DWORD),
        ("SerialNumber", _CRYPTOAPI_BLOB),
        ("SignatureAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("Issuer", _CRYPTOAPI_BLOB),
    ]


_CRYPT32: Any | None = None
_CRYPT32_INIT_LOCK = threading.Lock()


def _get_crypt32() -> Any | None:
    global _CRYPT32
    if os.name != "nt":
        return None
    if _CRYPT32 is not None:
        return _CRYPT32
    with _CRYPT32_INIT_LOCK:
        if _CRYPT32 is not None:
            return _CRYPT32
        try:
            lib = ctypes.WinDLL("crypt32.dll", use_last_error=True)
            lib.CryptQueryObject.argtypes = [
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
            ]
            lib.CryptQueryObject.restype = wintypes.BOOL

            lib.CryptMsgGetParam.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
            ]
            lib.CryptMsgGetParam.restype = wintypes.BOOL

            lib.CertFindCertificateInStore.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            lib.CertFindCertificateInStore.restype = ctypes.c_void_p

            lib.CertGetNameStringW.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.LPWSTR,
                wintypes.DWORD,
            ]
            lib.CertGetNameStringW.restype = wintypes.DWORD

            lib.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
            lib.CertFreeCertificateContext.restype = wintypes.BOOL

            lib.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
            lib.CertCloseStore.restype = wintypes.BOOL

            lib.CryptMsgClose.argtypes = [ctypes.c_void_p]
            lib.CryptMsgClose.restype = wintypes.BOOL

            _CRYPT32 = lib
        except Exception:
            _CRYPT32 = None
        return _CRYPT32


_VERSION_DIR_RE = re.compile(
    r"^(?:app|version|ver|v|release|build|rel)?[-_.]?\d+(?:\.\d+){1,4}(?:[-_][a-z0-9.]+)?$",
    re.IGNORECASE,
)


def normalize_exe_path(exe_path: str | Path) -> str:
    raw = str(exe_path or "").strip()
    if not raw:
        return ""
    is_win_like = os.name == "nt" or (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha())
    if is_win_like:
        norm = os.path.normpath(raw.replace("/", "\\"))
        return norm.lower()
    return os.path.normpath(raw)


def exe_basename(exe_path: str | Path) -> str:
    raw = str(exe_path or "").strip().replace("\\", "/")
    return raw.rsplit("/", 1)[-1].strip() if raw else ""


def derive_install_root(exe_path: str | Path) -> str:
    """Compute a stable install root folder for an executable without collapsing generic parents."""
    norm = normalize_exe_path(exe_path)
    if not norm:
        return ""
    p = Path(norm)
    parent = p.parent
    if not str(parent) or parent == p:
        return norm
    # Walk up past typical binary leaf folders (e.g. bin/win64/x64) and versioned dirs (e.g. app-1.0.9163)
    cur = parent
    for _ in range(4):
        name_low = cur.name.lower()
        if name_low in {"bin", "bin64", "bin32", "binaries", "win64", "win32", "x64", "x86", "app"} or _VERSION_DIR_RE.match(name_low):
            nxt = cur.parent
            if nxt != cur and nxt.name.lower() not in _GENERIC_ROOT_DIRS and nxt.name:
                cur = nxt
                continue
        break
    return str(cur).lower() if (os.name == "nt" or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha())) else str(cur)


def is_system_runtime_publisher(publisher: str) -> bool:
    low = (publisher or "").strip().lower()
    if not low:
        return False
    return any(tok in low for tok in _SYSTEM_RUNTIME_PUBLISHER_TOKENS)


def is_system_shell_process(exe_or_name: str) -> bool:
    base = exe_basename(exe_or_name).lower()
    return base in SYSTEM_SHELL_PROCESSES


def _shares_non_generic_ancestor_dir(parent_exe: str, child_exe: str) -> bool:
    """Return True if two executables share a non-generic ancestor directory at depth >= 3."""
    p_dir = os.path.dirname(parent_exe.replace("\\", "/"))
    c_dir = os.path.dirname(child_exe.replace("\\", "/"))
    if not p_dir or not c_dir:
        return False
    try:
        common = os.path.commonpath([p_dir, c_dir]).replace("\\", "/").rstrip("/")
    except ValueError:
        return False
    parts = [part for part in common.split("/") if part]
    return len(parts) >= 3 and not is_generic_install_root(common)


def should_link_parent_edge(
    parent_exe: str,
    parent_root: str,
    parent_publisher: str,
    child_exe: str,
    child_root: str,
    child_publisher: str,
    *,
    is_wrapper_service: bool = False,
) -> bool:
    """Decide whether parent->child forms a structural app_edges('parent') link with barrier isolation."""
    p_norm = normalize_exe_path(parent_exe)
    c_norm = normalize_exe_path(child_exe)
    if not p_norm or not c_norm or p_norm == c_norm:
        return False
    if is_system_shell_process(p_norm):
        return False

    same_root = bool(
        parent_root
        and child_root
        and parent_root.lower() == child_root.lower()
        and not is_generic_install_root(parent_root)
    )
    p_pub = (parent_publisher or "").strip().lower()
    c_pub = (child_publisher or "").strip().lower()
    same_pub = bool(p_pub and c_pub and p_pub == c_pub and not is_system_runtime_publisher(p_pub))
    embedded_helper = bool(
        is_wrapper_service_exe(c_norm)
        and (same_root or same_pub or _shares_non_generic_ancestor_dir(p_norm, c_norm))
    )

    if is_barrier_process(p_norm) and not embedded_helper:
        return False
    if is_barrier_process(c_norm) and not is_runtime_barrier_process(c_norm) and not embedded_helper:
        return False
    if is_runtime_barrier_process(c_norm):
        return True
    if same_root:
        return True
    if same_pub:
        return True

    if is_wrapper_service or is_wrapper_service_exe(p_norm) or is_wrapper_service_exe(c_norm):
        return True

    # Dedicated launcher with unknown/missing publisher (e.g. upc -> rainbowsix) links directly,
    # while distinct named non-wrapper publishers in different folders remain separate.
    if not p_pub or not c_pub:
        return True

    return False


def normalize_app_domain(domain: str) -> str:
    """Normalize a domain to eTLD+1 for app_domains, returning '' for IPs, local names, or shared CDNs."""
    clean = (domain or "").strip().lower().strip(".")
    if not clean or "." not in clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return ""
    except ValueError:
        pass
    if clean.endswith((".local", ".localhost", ".arpa", ".lan", ".home", ".internal")):
        return ""
    norm = normalize_domain_etld1(clean)
    if not norm or "." not in norm:
        return ""
    if norm in SHARED_CDN_DOMAINS or any(norm.endswith("." + cdn) for cdn in SHARED_CDN_DOMAINS):
        return ""
    return norm


def read_pe_publisher_winapi(
    exe_path: str | Path,
    *,
    mtime: int | None = None,
    size: int | None = None,
) -> str:
    """Read embedded Authenticode signer display name offline via WinAPI CryptQueryObject (no PowerShell/WinVerifyTrust)."""
    raw = str(exe_path or "").strip()
    if not raw or os.name != "nt":
        return ""
    p = Path(raw)
    if mtime is None or size is None:
        try:
            st = p.stat()
            mtime = int(st.st_mtime_ns)
            size = int(st.st_size)
        except OSError:
            return ""

    cache_key = (normalize_exe_path(raw), int(mtime), int(size))
    with _PUBLISHER_CACHE_LOCK:
        cached = _PUBLISHER_CACHE.get(cache_key)
        if cached is not None:
            return cached

    crypt32 = _get_crypt32()
    if crypt32 is None:
        return ""

    publisher = ""
    h_store = ctypes.c_void_p()
    h_msg = ctypes.c_void_p()
    p_cert = ctypes.c_void_p()
    try:
        enc = wintypes.DWORD(0)
        content_type = wintypes.DWORD(0)
        format_type = wintypes.DWORD(0)
        ok = crypt32.CryptQueryObject(
            _CERT_QUERY_OBJECT_FILE,
            ctypes.c_wchar_p(str(p)),
            _CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            _CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            ctypes.byref(enc),
            ctypes.byref(content_type),
            ctypes.byref(format_type),
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if ok and h_store.value and h_msg.value:
            cb_signer = wintypes.DWORD(0)
            if crypt32.CryptMsgGetParam(h_msg, _CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(cb_signer)) and cb_signer.value > 0:
                buf = ctypes.create_string_buffer(cb_signer.value)
                if crypt32.CryptMsgGetParam(h_msg, _CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(cb_signer)):
                    signer = _CMSG_SIGNER_INFO.from_buffer(buf)
                    cert_info = _CERT_INFO_HEAD()
                    cert_info.Issuer = signer.Issuer
                    cert_info.SerialNumber = signer.SerialNumber
                    found = crypt32.CertFindCertificateInStore(
                        h_store,
                        _ENCODING,
                        0,
                        _CERT_FIND_SUBJECT_CERT,
                        ctypes.byref(cert_info),
                        None,
                    )
                    if found:
                        p_cert = ctypes.c_void_p(found)
                        needed = crypt32.CertGetNameStringW(
                            p_cert,
                            _CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            None,
                            None,
                            0,
                        )
                        if needed > 1:
                            name_buf = ctypes.create_unicode_buffer(needed)
                            written = crypt32.CertGetNameStringW(
                                p_cert,
                                _CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                0,
                                None,
                                name_buf,
                                needed,
                            )
                            if written > 1:
                                publisher = name_buf.value.strip()
    except Exception:
        publisher = ""
    finally:
        if p_cert.value:
            try:
                crypt32.CertFreeCertificateContext(p_cert)
            except Exception:
                pass
        if h_store.value:
            try:
                crypt32.CertCloseStore(h_store, 0)
            except Exception:
                pass
        if h_msg.value:
            try:
                crypt32.CryptMsgClose(h_msg)
            except Exception:
                pass

    with _PUBLISHER_CACHE_LOCK:
        if len(_PUBLISHER_CACHE) > 2048:
            _PUBLISHER_CACHE.clear()
        _PUBLISHER_CACHE[cache_key] = publisher
    return publisher


class AppGraphIndexer:
    """Incremental SQLite app graph with RAM deduplication (0 writes/sec in steady state) and RAM failed-socket buffer."""

    def __init__(
        self,
        *,
        publisher_reader: Any | None = None,
        failed_socket_window_sec: float = 300.0,
        failed_socket_limit_per_proc: int = 200,
        domain_ttl_days: int = 14,
    ) -> None:
        self._lock = threading.RLock()
        self._publisher_reader = publisher_reader or read_pe_publisher_winapi
        self._failed_socket_window_sec = max(10.0, float(failed_socket_window_sec))
        self._failed_socket_limit = max(10, int(failed_socket_limit_per_proc))
        self._domain_ttl_days = max(1, int(domain_ttl_days))

        # RAM dedup caches: steady-state observations do 0 SQLite writes
        self._hydrated_db_key: str = ""
        # exe_path -> (install_root, publisher, mtime, size, has_raw_sockets)
        self._known_apps: dict[str, tuple[str, str, int, int, int]] = {}
        self._known_edges: set[tuple[str, str, str]] = set()
        self._known_domains: set[tuple[str, str]] = set()
        # domain -> set[exe_path] for fast O(1) shared_domain edge lookup in RAM
        self._domain_to_exes: dict[str, set[str]] = {}
        # publisher_low -> set[exe_path] for fast O(1) publisher edge lookup in RAM
        self._publisher_to_exes: dict[str, set[str]] = {}

        # RAM-only ring buffer for failed/closed sockets (NEVER written to SQLite)
        self._failed_sockets: dict[str, deque[dict[str, Any]]] = {}
        self._excluded_hosts: set[str] = set()
        self._excluded_ips: set[str] = set()
        self._last_prune_ts: float = 0.0
        self.db_write_count: int = 0

    def set_excluded_targets(self, hosts: Any = (), ips: Any = ()) -> None:
        """Update VPN node hostnames/IPs that must never enter app_domains or failed_sockets."""
        with self._lock:
            self._excluded_hosts = {str(h or "").strip().lower().rstrip(".") for h in (hosts or ()) if str(h or "").strip()}
            self._excluded_ips = {str(ip or "").strip().lower().strip("[]") for ip in (ips or ()) if str(ip or "").strip()}

    def _ensure_hydrated(self, storage: Storage) -> None:
        db_key = str(storage.db_path)
        if self._hydrated_db_key == db_key and db_key != ":memory:":
            return
        if self._hydrated_db_key == db_key and db_key == ":memory:" and (
            self._known_apps or self._known_edges or self._known_domains
        ):
            return
        self.hydrate(storage)

    def hydrate(self, storage: Storage) -> None:
        """Populate RAM deduplication sets once from SQLite."""
        with self._lock:
            self._known_apps.clear()
            self._known_edges.clear()
            self._known_domains.clear()
            self._domain_to_exes.clear()
            self._publisher_to_exes.clear()

            for row in storage.list_apps():
                exe = normalize_exe_path(row["exe_path"])
                if not exe:
                    continue
                pub = str(row.get("publisher") or "")
                self._known_apps[exe] = (
                    str(row.get("install_root") or ""),
                    pub,
                    int(row.get("mtime") or 0),
                    int(row.get("size") or 0),
                    int(row.get("has_raw_sockets") or 0),
                )
                if pub and not is_system_runtime_publisher(pub):
                    self._publisher_to_exes.setdefault(pub.lower(), set()).add(exe)

            for edge in storage.get_app_edges():
                self._known_edges.add(
                    (
                        normalize_exe_path(edge["src_exe"]),
                        normalize_exe_path(edge["dst_exe"]),
                        str(edge["kind"]),
                    )
                )

            for dom_row in storage.get_app_domains():
                exe = normalize_exe_path(dom_row["exe_path"])
                dom = str(dom_row["domain"] or "").strip().lower()
                if exe and dom:
                    self._known_domains.add((exe, dom))
                    self._domain_to_exes.setdefault(dom, set()).add(exe)

            self._hydrated_db_key = str(storage.db_path)

    def _stat_exe(self, exe_path: str) -> tuple[int, int]:
        try:
            st = os.stat(exe_path)
            return int(st.st_mtime_ns), int(st.st_size)
        except OSError:
            return 0, 0

    def _insert_edge_if_new(
        self,
        storage: Storage,
        src_exe: str,
        dst_exe: str,
        kind: str,
        now_iso: str,
    ) -> bool:
        if not src_exe or not dst_exe or src_exe == dst_exe or kind not in APP_EDGE_KINDS:
            return False
        if kind in ("publisher", "shared_domain") and src_exe > dst_exe:
            src_exe, dst_exe = dst_exe, src_exe
        key = (src_exe, dst_exe, kind)
        if key in self._known_edges:
            return False
        storage.upsert_app_edge(src_exe, dst_exe, kind, last_seen=now_iso)
        self._known_edges.add(key)
        self.db_write_count += 1
        return True

    def observe_process(
        self,
        storage: Storage,
        exe_path: str,
        *,
        parent_exe: str = "",
        has_raw_sockets: bool = False,
        mtime: int | None = None,
        size: int | None = None,
        publisher: str | None = None,
        is_wrapper_service: bool = False,
        now_iso: str | None = None,
    ) -> bool:
        """Incrementally index an executable and its parent/publisher edges. 0 SQLite writes when already known."""
        exe_norm = normalize_exe_path(exe_path)
        if not exe_norm or is_self_excluded_process(exe_path):
            return False
        parent_norm = normalize_exe_path(parent_exe) if (parent_exe and not is_self_excluded_process(parent_exe)) else ""

        with self._lock:
            self._ensure_hydrated(storage)
            wrote = False
            ts_iso = now_iso or datetime.now(timezone.utc).isoformat(timespec="seconds")

            existing = self._known_apps.get(exe_norm)
            raw_flag = 1 if has_raw_sockets else (existing[4] if existing is not None else 0)

            if existing is not None and mtime is None and size is None and publisher is None:
                # Fast path: known executable with unchanged raw_sockets flag -> 0 disk/stat/DB work
                install_root, pub_val, f_mtime, f_size, prev_raw = existing
                if raw_flag != prev_raw:
                    storage.upsert_app(
                        exe_norm,
                        install_root=install_root,
                        publisher=pub_val,
                        mtime=f_mtime,
                        size=f_size,
                        has_raw_sockets=bool(raw_flag),
                        last_seen=ts_iso,
                    )
                    self._known_apps[exe_norm] = (install_root, pub_val, f_mtime, f_size, raw_flag)
                    self.db_write_count += 1
                    wrote = True
            else:
                if mtime is None or size is None:
                    st_m, st_s = self._stat_exe(exe_path)
                    f_mtime = int(mtime) if mtime is not None else st_m
                    f_size = int(size) if size is not None else st_s
                else:
                    f_mtime, f_size = int(mtime), int(size)

                install_root = derive_install_root(exe_norm)
                if publisher is not None:
                    pub_val = str(publisher).strip()
                elif existing is not None and existing[2] == f_mtime and existing[3] == f_size:
                    pub_val = existing[1]
                else:
                    pub_val = str(self._publisher_reader(exe_path, mtime=f_mtime, size=f_size) or "").strip()

                new_sig = (install_root, pub_val, f_mtime, f_size, raw_flag)
                if existing != new_sig:
                    storage.upsert_app(
                        exe_norm,
                        install_root=install_root,
                        publisher=pub_val,
                        mtime=f_mtime,
                        size=f_size,
                        has_raw_sockets=bool(raw_flag),
                        last_seen=ts_iso,
                    )
                    self._known_apps[exe_norm] = new_sig
                    self.db_write_count += 1
                    wrote = True

            if parent_norm and parent_norm != exe_norm and not is_system_shell_process(parent_norm):
                p_entry = self._known_apps.get(parent_norm)
                p_root = p_entry[0] if p_entry is not None else derive_install_root(parent_norm)
                p_pub = p_entry[1] if p_entry is not None else ""
                c_entry = self._known_apps[exe_norm]
                if should_link_parent_edge(
                    parent_norm,
                    p_root,
                    p_pub,
                    exe_norm,
                    c_entry[0],
                    c_entry[1],
                    is_wrapper_service=is_wrapper_service,
                ):
                    if self._insert_edge_if_new(storage, parent_norm, exe_norm, "parent", ts_iso):
                        wrote = True

            return wrote

    def observe_domain(
        self,
        storage: Storage,
        exe_path: str,
        domain: str,
        *,
        now_iso: str | None = None,
    ) -> bool:
        """Incrementally index (exe_path, eTLD+1) into app_domains and link shared_domain peers. 0 DB writes if cached."""
        exe_norm = normalize_exe_path(exe_path)
        dom_norm = normalize_app_domain(domain)
        if not exe_norm or not dom_norm or is_self_excluded_process(exe_path):
            return False
        with self._lock:
            if is_self_excluded_host(dom_norm, self._excluded_hosts, self._excluded_ips) or is_self_excluded_host(
                domain, self._excluded_hosts, self._excluded_ips
            ):
                return False
            self._ensure_hydrated(storage)
            key = (exe_norm, dom_norm)
            if key in self._known_domains:
                return False

            ts_iso = now_iso or datetime.now(timezone.utc).isoformat(timespec="seconds")
            if exe_norm not in self._known_apps:
                self.observe_process(storage, exe_path, now_iso=ts_iso)

            storage.upsert_app_domain(exe_norm, dom_norm, last_seen=ts_iso)
            self._known_domains.add(key)
            self.db_write_count += 1

            # Periodic TTL cleanup (at most once per hour)
            mono = time.monotonic()
            if mono - self._last_prune_ts >= 3600.0:
                self._last_prune_ts = mono
                self.prune_expired_domains(storage)
            return True

    def prune_expired_domains(self, storage: Storage, *, ttl_days: int | None = None) -> int:
        days = self._domain_ttl_days if ttl_days is None else max(1, int(ttl_days))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock:
            removed = storage.prune_expired_app_domains(cutoff_iso=cutoff)
            if removed > 0:
                self.db_write_count += 1
                self.hydrate(storage)
            return removed

    def record_failed_socket(
        self,
        exe_path: str,
        target: str,
        error: str,
        *,
        ts: float | None = None,
    ) -> None:
        """Store a recent/failed socket event strictly in RAM ring buffer (window ~5 min, cap ~200/proc)."""
        exe_norm = normalize_exe_path(exe_path)
        if not exe_norm or not target or is_self_excluded_process(exe_path):
            return
        raw_target = str(target).strip()
        target_host = raw_target.rsplit(":", 1)[0] if (":" in raw_target and raw_target.count(":") == 1) else raw_target
        now_ts = time.time() if ts is None else float(ts)
        with self._lock:
            if is_self_excluded_host(target_host, self._excluded_hosts, self._excluded_ips):
                return
            buf = self._failed_sockets.get(exe_norm)
            if buf is None:
                buf = deque(maxlen=self._failed_socket_limit)
                self._failed_sockets[exe_norm] = buf
            cutoff = now_ts - self._failed_socket_window_sec
            while buf and float(buf[0]["ts"]) < cutoff:
                buf.popleft()
            buf.append(
                {
                    "exe_path": exe_norm,
                    "target": str(target).strip(),
                    "error": str(error).strip() or "failed",
                    "ts": now_ts,
                }
            )

    def get_recent_failed_sockets(
        self,
        exe_path: str | None = None,
        *,
        window_sec: float | None = None,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        win = self._failed_socket_window_sec if window_sec is None else max(1.0, float(window_sec))
        now_ts = time.time() if now is None else float(now)
        cutoff = now_ts - win
        out: list[dict[str, Any]] = []
        with self._lock:
            keys = [normalize_exe_path(exe_path)] if exe_path else list(self._failed_sockets.keys())
            for k in keys:
                buf = self._failed_sockets.get(k)
                if not buf:
                    continue
                while buf and float(buf[0]["ts"]) < cutoff:
                    buf.popleft()
                out.extend(dict(item) for item in buf if float(item["ts"]) >= cutoff)
        out.sort(key=lambda item: float(item["ts"]))
        return out

    def list_app_groups(
        self,
        storage: Storage,
        *,
        running_exes: set[str] | None = None,
        running_names: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Build a read-only snapshot of dynamic app groups respecting H6 barrier isolation."""
        all_apps = storage.list_apps()
        all_edges = storage.get_app_edges()
        all_domains = storage.get_app_domains()
        recent_failed = self.get_recent_failed_sockets(window_sec=300.0)

        run_exes_low = {normalize_exe_path(p).lower() for p in (running_exes or ()) if p}
        run_names_low = {exe_basename(n).lower() for n in (running_names or ()) if n}

        def _is_running_exe(exe_norm: str) -> bool:
            base = exe_basename(exe_norm).lower()
            return exe_norm.lower() in run_exes_low or (bool(base) and base in run_names_low)

        mode_priority = {"vpn": 4, "tcp_vpn_udp_direct": 3, "direct_dpi": 2, "direct": 1, "auto": 0}
        apps_by_exe: dict[str, dict[str, Any]] = {}
        for row in all_apps:
            exe = normalize_exe_path(row.get("exe_path") or "")
            if not exe or is_self_excluded_process(exe) or is_system_shell_process(exe):
                continue
            item = dict(row)
            item["exe_path"] = exe
            prev = apps_by_exe.get(exe)
            if prev is None:
                apps_by_exe[exe] = item
            else:
                prev_mode = str(prev.get("route_mode") or "auto").strip().lower()
                cur_mode = str(item.get("route_mode") or "auto").strip().lower()
                if mode_priority.get(cur_mode, 0) > mode_priority.get(prev_mode, 0):
                    prev["route_mode"] = cur_mode
                prev["last_seen"] = max(str(prev.get("last_seen") or ""), str(item.get("last_seen") or ""))
                prev["has_raw_sockets"] = int(bool(prev.get("has_raw_sockets")) or bool(item.get("has_raw_sockets")))
                if not str(prev.get("publisher") or "").strip() and str(item.get("publisher") or "").strip():
                    prev["publisher"] = item["publisher"]
                if not str(prev.get("install_root") or "").strip() and str(item.get("install_root") or "").strip():
                    prev["install_root"] = item["install_root"]

        if not apps_by_exe:
            return []

        by_canonical_root: dict[str, list[str]] = {}
        for exe in apps_by_exe:
            if is_barrier_process(exe):
                continue
            c_root = derive_install_root(exe)
            if c_root and not is_generic_install_root(c_root):
                by_canonical_root.setdefault(c_root, []).append(exe)

        parent_edges: set[tuple[str, str]] = set()
        for edge in all_edges:
            if str(edge.get("kind") or "") != "parent":
                continue
            src = normalize_exe_path(edge.get("src_exe") or "")
            dst = normalize_exe_path(edge.get("dst_exe") or "")
            if src in apps_by_exe and dst in apps_by_exe and src != dst:
                parent_edges.add((src, dst))

        domains_by_exe: dict[str, set[str]] = {}
        for d_row in all_domains:
            exe = normalize_exe_path(d_row.get("exe_path") or "")
            dom = normalize_app_domain(str(d_row.get("domain") or ""))
            if exe in apps_by_exe and dom:
                domains_by_exe.setdefault(exe, set()).add(dom)

        ram_domains_by_exe: dict[str, set[str]] = {}
        ram_domains_by_name: dict[str, set[str]] = {}
        for ev in recent_failed:
            ev_exe = normalize_exe_path(ev.get("exe_path") or "")
            target = str(ev.get("target") or "").strip().lower()
            host_part = target.rsplit(":", 1)[0] if ":" in target and not target.startswith("[") else target
            dom = normalize_app_domain(host_part.strip("[]"))
            if not dom:
                continue
            if ev_exe:
                ram_domains_by_exe.setdefault(ev_exe, set()).add(dom)
                ram_domains_by_name.setdefault(exe_basename(ev_exe).lower(), set()).add(dom)

        ordered_exes = sorted(
            apps_by_exe.keys(),
            key=lambda e: (1 if is_barrier_process(e) else 0, e),
        )
        assigned: set[str] = set()
        groups: list[dict[str, Any]] = []

        for seed_exe in ordered_exes:
            if seed_exe in assigned:
                continue
            raw_group = storage.get_app_group(seed_exe)
            members = []
            seen_m: set[str] = set()
            seed_is_barrier = is_barrier_process(seed_exe)
            for g_row in raw_group:
                g_exe = normalize_exe_path(g_row.get("exe_path") or "")
                if not g_exe or g_exe in seen_m or g_exe not in apps_by_exe or g_exe in assigned:
                    continue
                if g_exe != seed_exe and is_barrier_process(g_exe) and not (seed_is_barrier and is_wrapper_service_exe(g_exe)):
                    continue
                seen_m.add(g_exe)
                members.append(apps_by_exe[g_exe])
            # Also merge non-barrier siblings sharing the same canonical (version-stripped) install_root
            if not seed_is_barrier:
                seed_root = derive_install_root(seed_exe)
                if seed_root and not is_generic_install_root(seed_root):
                    for sib_exe in by_canonical_root.get(seed_root, ()):
                        if sib_exe in seen_m or sib_exe in assigned or sib_exe not in apps_by_exe:
                            continue
                        seen_m.add(sib_exe)
                        members.append(apps_by_exe[sib_exe])
            if not members:
                members = [apps_by_exe[seed_exe]]
            for m in members:
                assigned.add(m["exe_path"])

            member_exes = sorted({m["exe_path"] for m in members})
            member_set = set(member_exes)
            in_deg = {e: 0 for e in member_exes}
            for src, dst in parent_edges:
                if src in member_set and dst in member_set:
                    in_deg[dst] += 1

            def _last_seen_ts(exe: str) -> str:
                return str(apps_by_exe.get(exe, {}).get("last_seen") or "")

            def _root_sort_key(exe: str) -> tuple[int, int, int, int, int, str]:
                # Prefer lower in_deg, non-barrier, non-wrapper, running, newest version (reverse last_seen via tuple negate unavailable for str -> use rank)
                return (
                    in_deg[exe],
                    1 if is_barrier_process(exe) else 0,
                    1 if is_wrapper_service_exe(exe) else 0,
                    0 if _is_running_exe(exe) else 1,
                    -last_seen_rank[exe],
                    exe,
                )

            last_seen_vals = sorted({_last_seen_ts(e) for e in member_exes})
            last_seen_rank = {e: last_seen_vals.index(_last_seen_ts(e)) for e in member_exes}
            root_exe = min(member_exes, key=_root_sort_key)
            root_name = exe_basename(root_exe) or root_exe
            stem = Path(root_name).stem or root_name
            display_name = stem if any(ch.isupper() for ch in stem) else stem.capitalize()

            processes = sorted({exe_basename(e) for e in member_exes if exe_basename(e)}, key=str.lower)
            running_processes = sorted(
                {exe_basename(e) for e in member_exes if _is_running_exe(e) and exe_basename(e)},
                key=str.lower,
            )

            best_mode = "auto"
            for m in members:
                m_mode = str(m.get("route_mode") or "auto").strip().lower()
                if m_mode not in APP_ROUTE_MODES:
                    m_mode = "auto"
                if mode_priority[m_mode] > mode_priority[best_mode]:
                    best_mode = m_mode

            publishers = [str(m.get("publisher") or "").strip() for m in members if str(m.get("publisher") or "").strip()]
            publisher = next((p for p in publishers if not is_system_runtime_publisher(p)), publishers[0] if publishers else "")
            has_raw_sockets = any(bool(m.get("has_raw_sockets")) for m in members)
            last_seen = max((str(m.get("last_seen") or "") for m in members), default="")

            doms: set[str] = set()
            for e in member_exes:
                doms.update(domains_by_exe.get(e, ()))
                doms.update(ram_domains_by_exe.get(e, ()))
                doms.update(ram_domains_by_name.get(exe_basename(e).lower(), ()))

            groups.append(
                {
                    "root_exe": root_exe,
                    "root_name": root_name,
                    "name": display_name,
                    "route_mode": best_mode,
                    "running": bool(running_processes),
                    "running_processes": running_processes,
                    "processes": processes,
                    "exe_paths": member_exes,
                    "publisher": publisher,
                    "has_raw_sockets": has_raw_sockets,
                    "domains": sorted(doms),
                    "last_seen": last_seen,
                }
            )

        # Merge duplicate cards sharing the same executable basename (case-insensitive).
        merged_by_name: dict[str, dict[str, Any]] = {}
        for g in groups:
            key = str(g.get("root_name") or "").strip().lower()
            if not key or key not in merged_by_name:
                if key:
                    merged_by_name[key] = g
                continue
            prev = merged_by_name[key]
            prev_mode = str(prev.get("route_mode") or "auto").strip().lower()
            cur_mode = str(g.get("route_mode") or "auto").strip().lower()
            if mode_priority.get(cur_mode, 0) > mode_priority.get(prev_mode, 0):
                prev["route_mode"] = cur_mode
            prev["running"] = bool(prev.get("running") or g.get("running"))
            prev["running_processes"] = sorted(
                set(prev.get("running_processes") or ()) | set(g.get("running_processes") or ()),
                key=str.lower,
            )
            prev["processes"] = sorted(
                set(prev.get("processes") or ()) | set(g.get("processes") or ()),
                key=str.lower,
            )
            prev["exe_paths"] = sorted(
                set(prev.get("exe_paths") or ()) | set(g.get("exe_paths") or ())
            )
            prev["domains"] = sorted(
                set(prev.get("domains") or ()) | set(g.get("domains") or ())
            )
            prev["has_raw_sockets"] = bool(prev.get("has_raw_sockets") or g.get("has_raw_sockets"))
            prev["last_seen"] = max(str(prev.get("last_seen") or ""), str(g.get("last_seen") or ""))
            prev_pub = str(prev.get("publisher") or "").strip()
            cur_pub = str(g.get("publisher") or "").strip()
            if cur_pub and (not prev_pub or (is_system_runtime_publisher(prev_pub) and not is_system_runtime_publisher(cur_pub))):
                prev["publisher"] = cur_pub
            prev_rich = (1 if prev_pub else 0, 1 if prev["has_raw_sockets"] else 0, len(prev["domains"]), len(prev["root_exe"]))
            cur_rich = (1 if cur_pub else 0, 1 if g.get("has_raw_sockets") else 0, len(g.get("domains") or ()), len(str(g.get("root_exe") or "")))
            if cur_rich > prev_rich:
                prev["root_exe"] = g["root_exe"]
                prev["root_name"] = g["root_name"]
                prev["name"] = g["name"]

        groups = list(merged_by_name.values())
        groups.sort(key=lambda g: (0 if g["running"] else 1, g["name"].lower(), g["root_exe"]))
        return groups

    def set_route_mode(
        self,
        storage: Storage,
        exe_path: str,
        route_mode: str,
        *,
        include_group: bool = True,
    ) -> list[str]:
        """Explicitly set one of the 4 APP_ROUTE_MODES for an app (and optionally its dynamic group)."""
        mode = str(route_mode or "auto").strip().lower()
        if mode not in APP_ROUTE_MODES:
            raise ValueError(f"Unsupported app route_mode: {route_mode!r}; expected one of {APP_ROUTE_MODES}")
        norm = normalize_exe_path(exe_path)
        if not norm:
            return []
        targets = [norm]
        if include_group:
            group_rows = storage.get_app_group(norm)
            base_low = exe_basename(norm).lower()
            same_name_exes = (
                [
                    normalize_exe_path(r.get("exe_path") or "")
                    for r in (storage.get_all_apps() or ())
                    if r.get("exe_path") and exe_basename(str(r.get("exe_path") or "")).lower() == base_low
                ]
                if base_low
                else []
            )
            targets = sorted(
                {
                    norm,
                    *(normalize_exe_path(r["exe_path"]) for r in group_rows if r.get("exe_path")),
                    *(e for e in same_name_exes if e),
                }
            )
        for exe in targets:
            if storage.get_app(exe) is None:
                self.observe_process(storage, exe)
            storage.set_app_route_mode(exe, mode)
        return targets

    def compile_vpn_group_rules(self, storage: Storage) -> dict[str, Any]:
        """Compile sing-box direct, VPN/TCP-VPN, and direct_dpi domain rules (0 process rules in 'auto' mode)."""
        vpn_apps = storage.get_vpn_apps()
        tcp_vpn_apps = storage.get_tcp_vpn_apps()
        direct_dpi_apps = storage.get_direct_dpi_apps()
        direct_apps = storage.get_direct_apps()

        def _collect_group(apps: list[dict[str, Any]]) -> tuple[list[str], list[str], list[str]]:
            if not apps:
                return [], [], []
            group_exes: dict[str, dict[str, Any]] = {}
            for app in apps:
                exe = normalize_exe_path(app["exe_path"])
                if not exe:
                    continue
                group_exes[exe] = app
                for peer in storage.get_app_group(exe):
                    p_exe = normalize_exe_path(peer["exe_path"])
                    if p_exe:
                        group_exes.setdefault(p_exe, peer)

            procs: list[str] = []
            seen_p: set[str] = set()
            regexes: list[str] = []
            seen_r: set[str] = set()
            domains: list[str] = []
            seen_d: set[str] = set()
            for exe, info in sorted(group_exes.items()):
                if is_self_excluded_process(exe):
                    continue
                base = exe_basename(exe)
                if base and base.lower() not in seen_p:
                    seen_p.add(base.lower())
                    procs.append(base)
                root = str(info.get("install_root") or "").strip()
                if root and len(root) > 6 and not root.lower().endswith("\\system32"):
                    rx = f"(?i)^{re.escape(root)}.*"
                    if rx not in seen_r:
                        seen_r.add(rx)
                        regexes.append(rx)
                for dom_row in storage.get_app_domains(exe):
                    dom = str(dom_row.get("domain") or "").strip().lower()
                    if dom and dom not in seen_d:
                        seen_d.add(dom)
                        domains.append(dom)
            return procs, regexes, domains

        vpn_procs, vpn_regexes, vpn_domains = _collect_group(vpn_apps)
        raw_tv_procs, raw_tv_regexes, raw_tv_domains = _collect_group(tcp_vpn_apps)
        _dpi_procs, _dpi_regexes, raw_dpi_domains = _collect_group(direct_dpi_apps)
        raw_dir_procs, raw_dir_regexes, _dir_domains = _collect_group(direct_apps)
        vpn_procs_low = {p.lower() for p in vpn_procs}
        vpn_rx_set = set(vpn_regexes)
        vpn_dom_set = set(vpn_domains)
        tcp_vpn_doms = [d for d in raw_tv_domains if d not in vpn_dom_set]
        tcp_vpn_dom_set = set(tcp_vpn_doms)
        tv_procs = [p for p in raw_tv_procs if p.lower() not in vpn_procs_low]
        tv_regexes = [rx for rx in raw_tv_regexes if rx not in vpn_rx_set]
        busy_procs_low = vpn_procs_low | {p.lower() for p in tv_procs}
        busy_rx_set = vpn_rx_set | set(tv_regexes)
        direct_procs = [p for p in raw_dir_procs if p.lower() not in busy_procs_low]
        direct_regexes = [rx for rx in raw_dir_regexes if rx not in busy_rx_set]

        return {
            "direct_processes": direct_procs,
            "direct_path_regexes": direct_regexes,
            "direct_domains": [],
            "vpn_processes": vpn_procs,
            "vpn_path_regexes": vpn_regexes,
            "vpn_domains": vpn_domains,
            "tcp_vpn_processes": tv_procs,
            "tcp_vpn_path_regexes": tv_regexes,
            "tcp_vpn_domains": tcp_vpn_doms,
            "pass_domains": [],
            "dpi_auth_domains": [d for d in raw_dpi_domains if d not in vpn_dom_set and d not in tcp_vpn_dom_set],
            "enable_game_udp_dpi": False,
        }
