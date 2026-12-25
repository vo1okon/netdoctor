"""Multi-region GeoIP manager (`geoip-{cc}.srs`) and physical-NIC country detection."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Callable

import httpx

logger = logging.getLogger(__name__)

BUILTIN_GEOIP_RU_PATH = Path(__file__).resolve().parent / "data" / "geoip-ru.srs"
GEOIP_SRS_URLS: tuple[str, ...] = (
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{cc}.srs",
    "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-{cc}.srs",
)
DIRECT_COUNTRY_CACHE_TTL_SEC = 86400.0
GEOIP_SRS_MAX_AGE_SEC = 30 * 86400.0
GEOIP_SRS_MIN_BYTES = 64
_CC_RE = re.compile(r"^[a-z]{2}$")
_TRACE_LOC_RE = re.compile(r"(?:^|\n)loc=([A-Za-z]{2})(?:\r|\n|$)")

_COUNTRY_PROBES: tuple[tuple[str, str, str], ...] = (
    ("cloudflare.com", "/cdn-cgi/trace", "trace"),
    ("api.country.is", "/", "json_country"),
    ("ipinfo.io", "/country", "plain"),
)


def normalize_country_code(raw: str | None) -> str | None:
    """Return lowercase 2-letter ISO country code or None."""
    if not raw:
        return None
    clean = str(raw).strip().lower()
    if _CC_RE.fullmatch(clean):
        return clean
    return None


def is_valid_geoip_srs(path: str | Path | None) -> bool:
    """Return True iff `path` exists, is larger than 64 bytes, and starts with b'SRS'."""
    if path is None:
        return False
    p = Path(path)
    try:
        st = p.stat()
        if not p.is_file() or st.st_size <= GEOIP_SRS_MIN_BYTES:
            return False
        with p.open("rb") as fh:
            return fh.read(3) == b"SRS"
    except OSError:
        return False


def _decode_http_body(raw: bytes) -> str:
    head_bytes, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return ""
    head_text = head_bytes.decode("latin-1", errors="ignore")
    status_line = head_text.splitlines()[0] if head_text else ""
    if " 200 " not in status_line:
        return ""
    if "transfer-encoding: chunked" in head_text.lower():
        decoded = bytearray()
        pos = 0
        while pos < len(body):
            eol = body.find(b"\r\n", pos)
            if eol < 0:
                break
            size_hex = body[pos:eol].split(b";", 1)[0].strip()
            try:
                chunk_len = int(size_hex, 16)
            except ValueError:
                break
            pos = eol + 2
            if chunk_len == 0:
                break
            decoded.extend(body[pos : pos + chunk_len])
            pos += chunk_len + 2
        body = bytes(decoded)
    return body.decode("utf-8", errors="replace")


def _parse_country_response(mode: str, body: str) -> str | None:
    if not body:
        return None
    if mode == "trace":
        m = _TRACE_LOC_RE.search(body)
        return normalize_country_code(m.group(1) if m else None)
    if mode == "json_country":
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                return normalize_country_code(data.get("country"))
        except (ValueError, TypeError):
            return None
        return None
    if mode == "plain":
        return normalize_country_code(body.strip().splitlines()[0] if body.strip() else None)
    return None


def _atomic_write_bytes(dest: Path, data: bytes) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dest)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
    return dest.resolve()


class GeoRegionManager:
    """Manages provider country detection, bundled geoip-ru.srs deployment, and dynamic geoip-{cc}.srs downloads."""

    def __init__(
        self,
        *,
        rules_dir: str | Path = "configs/rules",
        storage: Any | None = None,
        on_srs_updated: Callable[[str, Path], Any] | None = None,
        on_country_detected: Callable[[str, str], Any] | None = None,
    ) -> None:
        self.rules_dir = Path(rules_dir)
        self.storage = storage
        self.on_srs_updated = on_srs_updated
        self.on_country_detected = on_country_detected
        self._bg_lock = threading.Lock()
        self._bg_inflight: set[str] = set()
        self._country_inflight: set[str] = set()
        self._country_last_attempt: dict[str, float] = {}

    def _srs_path(self, cc: str) -> Path:
        return self.rules_dir / f"geoip-{cc}.srs"

    def ensure_bundled_geoip_ru(self) -> Path | None:
        """Deploy bundled geoip-ru.srs into rules_dir if missing or corrupted."""
        dest = self._srs_path("ru")
        if is_valid_geoip_srs(dest):
            return dest.resolve()
        if not is_valid_geoip_srs(BUILTIN_GEOIP_RU_PATH):
            return None
        try:
            data = BUILTIN_GEOIP_RU_PATH.read_bytes()
            if len(data) <= GEOIP_SRS_MIN_BYTES or data[:3] != b"SRS":
                return None
            return _atomic_write_bytes(dest, data)
        except OSError as exc:
            logger.warning("Failed to deploy bundled geoip-ru.srs to %s: %s", dest, exc)
            return None

    def get_valid_geoip_srs_path(self, cc: str | None) -> Path | None:
        """Return resolved path to a valid local geoip-{cc}.srs, or None if missing/invalid."""
        norm = normalize_country_code(cc)
        if not norm:
            return None
        if norm == "ru":
            return self.ensure_bundled_geoip_ru()
        cand = self._srs_path(norm)
        return cand.resolve() if is_valid_geoip_srs(cand) else None

    def _eff_storage(self, storage: Any | None) -> Any | None:
        return storage if storage is not None else self.storage

    def get_local_country_setting(self, storage: Any | None = None) -> str:
        """Return normalized `local_country` setting: 'auto', 'off', or 2-letter lowercase cc."""
        st = self._eff_storage(storage)
        if st is None:
            return "auto"
        raw = str(st.get_setting("local_country", "auto") or "auto").strip().lower()
        if raw in ("auto", "off"):
            return raw
        return normalize_country_code(raw) or "auto"

    def get_effective_country(
        self,
        network_key: str | None = None,
        *,
        storage: Any | None = None,
        now: float | None = None,
    ) -> str | None:
        """Return effective local country without performing network I/O."""
        setting = self.get_local_country_setting(storage)
        if setting == "off":
            return None
        if setting != "auto":
            return setting
        st = self._eff_storage(storage)
        nk = (network_key or "").strip()
        if st is None or not nk:
            return None
        cached = self._read_country_cache(st, nk, now=now)
        return cached

    def _read_country_cache(self, storage: Any, network_key: str, *, now: float | None = None) -> str | None:
        raw = str(storage.get_setting(f"direct_country_cache:{network_key}", "") or "").strip()
        if not raw:
            return None
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        cc = normalize_country_code(payload.get("cc"))
        ts = float(payload.get("ts") or 0.0)
        eff_now = time.time() if now is None else float(now)
        if cc and ts > 0.0 and (eff_now - ts) < DIRECT_COUNTRY_CACHE_TTL_SEC:
            return cc
        return None

    def _write_country_cache(self, storage: Any, network_key: str, cc: str, *, now: float | None = None) -> None:
        eff_now = time.time() if now is None else float(now)
        payload = json.dumps({"cc": cc, "ts": eff_now}, separators=(",", ":"))
        try:
            storage.set_setting(f"direct_country_cache:{network_key}", payload)
        except Exception as exc:
            logger.debug("Failed to cache direct_country for %s: %s", network_key, exc)

    async def _probe_country_physical(self, host: str, path: str, mode: str, *, timeout: float) -> str | None:
        import socket

        from netdoctor.config_gen import detect_physical_egress_iface
        from netdoctor.probes import _open_physical_connection

        phys_idx = detect_physical_egress_iface()
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM),
                timeout=timeout,
            )
            ips = list(dict.fromkeys(str(info[4][0]) for info in infos if info and info[4]))
        except Exception:
            ips = []
        if host == "cloudflare.com" and not ips:
            ips = ["1.1.1.1", "104.16.132.229"]
        if not ips:
            return None

        ctx = ssl.create_default_context()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: Netdoctor-GeoRegion/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")

        for ip in ips[:2]:
            writer: asyncio.StreamWriter | None = None
            try:
                reader, writer = await _open_physical_connection(
                    ip,
                    443,
                    timeout=timeout,
                    ssl_ctx=ctx,
                    server_hostname=host,
                    iface_idx=phys_idx,
                )
                writer.write(req)
                await asyncio.wait_for(writer.drain(), timeout=timeout)
                raw = await asyncio.wait_for(reader.read(8192), timeout=timeout)
                cc = _parse_country_response(mode, _decode_http_body(raw))
                if cc:
                    return cc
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

    async def detect_direct_country(
        self,
        network_key: str | None = None,
        *,
        storage: Any | None = None,
        force: bool = False,
        timeout: float = 3.0,
        now: float | None = None,
    ) -> str | None:
        """Detect physical-ISP country code (bypassing VPN/TUN) with 24h SQLite cache."""
        st = self._eff_storage(storage)
        setting = self.get_local_country_setting(st)
        if setting == "off":
            return None
        if setting != "auto":
            return setting

        nk = (network_key or "").strip()
        if not force and st is not None and nk:
            cached = self._read_country_cache(st, nk, now=now)
            if cached:
                return cached

        for host, path, mode in _COUNTRY_PROBES:
            cc = await self._probe_country_physical(host, path, mode, timeout=timeout)
            if cc:
                if st is not None and nk:
                    self._write_country_cache(st, nk, cc, now=now)
                return cc
        return None

    async def ensure_geoip_srs(
        self,
        cc: str,
        *,
        proxy_url: str | None = None,
        force: bool = False,
        timeout: float = 15.0,
    ) -> Path | None:
        """Ensure a fresh valid geoip-{cc}.srs exists in rules_dir, downloading direct then via proxy."""
        norm = normalize_country_code(cc)
        if not norm:
            return None
        dest = self._srs_path(norm)
        if not force and is_valid_geoip_srs(dest):
            try:
                age = time.time() - dest.stat().st_mtime
                if age < GEOIP_SRS_MAX_AGE_SEC:
                    return dest.resolve()
            except OSError:
                pass
        if not force and norm == "ru":
            bundled = self.ensure_bundled_geoip_ru()
            if bundled is not None:
                try:
                    if (time.time() - bundled.stat().st_mtime) < GEOIP_SRS_MAX_AGE_SEC:
                        return bundled
                except OSError:
                    return bundled

        urls = [tpl.format(cc=norm) for tpl in GEOIP_SRS_URLS]
        proxy_candidates: list[str | None] = [None]
        if proxy_url and str(proxy_url).strip():
            proxy_candidates.append(str(proxy_url).strip())

        for proxy in proxy_candidates:
            client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": True}
            if proxy:
                client_kwargs["proxy"] = proxy
            try:
                async with httpx.AsyncClient(**client_kwargs) as client:
                    for url in urls:
                        try:
                            resp = await client.get(url)
                            if resp.status_code != 200:
                                continue
                            data = resp.content
                            if len(data) <= GEOIP_SRS_MIN_BYTES or data[:3] != b"SRS":
                                continue
                            written = _atomic_write_bytes(dest, data)
                            if self.on_srs_updated is not None:
                                try:
                                    self.on_srs_updated(norm, written)
                                except Exception as cb_exc:
                                    logger.warning("on_srs_updated callback failed for %s: %s", norm, cb_exc)
                            return written
                        except Exception as exc:
                            logger.debug("geoip-%s.srs fetch failed (%s via %s): %s", norm, url, proxy or "direct", exc)
                            continue
            except Exception as exc:
                logger.debug("httpx client error for geoip-%s.srs (proxy=%s): %s", norm, proxy, exc)
                continue

        if is_valid_geoip_srs(dest):
            return dest.resolve()
        if norm == "ru":
            return self.ensure_bundled_geoip_ru()
        return None

    def schedule_ensure_geoip_srs(self, cc: str, *, proxy_url: str | None = None) -> None:
        """Kick off a deduplicated background download for geoip-{cc}.srs without blocking startup."""
        norm = normalize_country_code(cc)
        if not norm:
            return
        with self._bg_lock:
            if norm in self._bg_inflight:
                return
            self._bg_inflight.add(norm)

        def _done() -> None:
            with self._bg_lock:
                self._bg_inflight.discard(norm)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            async def _run_in_loop() -> None:
                try:
                    await self.ensure_geoip_srs(norm, proxy_url=proxy_url)
                finally:
                    _done()

            loop.create_task(_run_in_loop())
            return

        def _thread_main() -> None:
            try:
                asyncio.run(self.ensure_geoip_srs(norm, proxy_url=proxy_url))
            except Exception as exc:
                logger.debug("Background geoip-%s.srs thread failed: %s", norm, exc)
            finally:
                _done()

        t = threading.Thread(target=_thread_main, name=f"geoip-srs-{norm}", daemon=True)
        t.start()

    def schedule_detect_direct_country(
        self,
        network_key: str,
        *,
        db_path: str | Path | None = None,
        storage: Any | None = None,
        proxy_url: str | None = None,
        timeout: float = 3.0,
        retry_cooldown_sec: float = 300.0,
    ) -> None:
        """Kick off deduplicated background detection of physical-ISP country code without blocking."""
        nk = (network_key or "").strip()
        if not nk:
            return
        now_mono = time.monotonic()
        with self._bg_lock:
            if nk in self._country_inflight:
                return
            last_ts = self._country_last_attempt.get(nk, 0.0)
            if last_ts > 0.0 and (now_mono - last_ts) < retry_cooldown_sec:
                return
            self._country_inflight.add(nk)
            self._country_last_attempt[nk] = now_mono

        async def _run() -> None:
            own_storage = None
            try:
                if db_path is not None:
                    from netdoctor.storage import Storage

                    own_storage = Storage(db_path)
                    st = own_storage
                else:
                    st = self._eff_storage(storage)
                cc = await self.detect_direct_country(nk, storage=st, timeout=timeout)
                if cc:
                    srs = self.get_valid_geoip_srs_path(cc)
                    written = None
                    if srs is None:
                        written = await self.ensure_geoip_srs(cc, proxy_url=proxy_url)
                    if self.on_country_detected is not None and (
                        srs is not None or written is None or self.on_srs_updated is None
                    ):
                        try:
                            self.on_country_detected(nk, cc)
                        except Exception as cb_exc:
                            logger.warning("on_country_detected callback failed for %s (%s): %s", nk, cc, cb_exc)
            except Exception as exc:
                logger.debug("Background detect_direct_country failed for %s: %s", nk, exc)
            finally:
                if own_storage is not None:
                    try:
                        own_storage.close()
                    except Exception:
                        pass
                with self._bg_lock:
                    self._country_inflight.discard(nk)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            loop.create_task(_run())
            return

        def _thread_main() -> None:
            try:
                asyncio.run(_run())
            except Exception as exc:
                logger.debug("Background geoip-country thread failed for %s: %s", nk, exc)

        safe_nk = re.sub(r"[^A-Za-z0-9_.-]+", "_", nk)[:16]
        t = threading.Thread(target=_thread_main, name=f"geoip-country-{safe_nk}", daemon=True)
        t.start()
