"""Async and sync client for sing-box Clash API (proxies, delay tests, outbound selection, connections)."""

from __future__ import annotations

import asyncio
import ipaddress
import math
import os
import subprocess
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Mapping

import httpx

from netdoctor.core.domain_utils import is_ip_address, lookup_dpi_slot, normalize_host
from netdoctor.paths import hidden_subprocess_kwargs

_NON_VPN_OUTBOUND_TAGS: frozenset[str] = frozenset(
    {
        "direct",
        "direct-out",
        "block",
        "reject",
        "dns",
        "dns-out",
        "dns-local",
        "dns-remote",
        "dns-vpn",
        "dns-ai",
        "bypass",
        "compatible",
        "pass",
    }
)
_DPI_OUTBOUND_PREFIXES: tuple[str, ...] = ("dpi", "winws", "byedpi")


def _host_matches_any_suffix(host: str, domains: Iterable[str] | None) -> bool:
    if not host or not domains:
        return False
    for raw in domains:
        d = str(raw or "").strip().lower().rstrip(".")
        if not d:
            continue
        if host == d or host.endswith("." + d):
            return True
    return False


def _is_private_or_local_ip(ip_str: str) -> bool:
    raw = str(ip_str or "").strip().strip("[]")
    if not raw:
        return True
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_winws2_udp_dpi_port(port: int, *, game_filter: bool = False) -> bool:
    if port <= 0 or port in (53, 123, 443):
        return False
    if (19294 <= port <= 19344) or (50000 <= port <= 50100):
        return True
    return bool(game_filter and (1024 <= port <= 65535))


def classify_clash_connection(
    conn: dict[str, Any],
    dpi_domains: Iterable[str] | None = None,
    ai_domains: Iterable[str] | None = None,
    smartdns_domains: Iterable[str] | None = None,
    *,
    dpi_routes_map: Mapping[str, int] | None = None,
    default_on_dpi: bool = False,
    winws2_udp_active: bool = False,
    game_filter: bool = False,
) -> tuple[str, str]:
    """Classify a Clash API `/connections` object into `(effective_layer, matched_outbound)`.

    Priority order:
      1) AI: `vpn-ai`/`ai-vpn`/`ai-proxy` in chains OR `rs-ai` in rule/payload -> `"ai"`
      2) VPN: `vpn-select`/`vpn-auto` OR any real VPN node tag (not direct/block/dns-out/dpi*)
         in chains -> `"vpn"` (or `"ai"` if `host` matches `ai_domains`)
      3) DPI: `dpi*`/`winws*`/`byedpi*` outbound OR `rs-dpi`/`dpi` in rule OR host matches
         active DPI slot > 0 in `dpi_routes_map` (slot == 0 strictly means DIRECT/PASS)
         or `dpi_domains` -> `"dpi"`
      3b) DNS (SmartDNS): `rs-smartdns`/`smartdns` in rule OR host matches `smartdns_domains` -> `"dns"`
      4) DIRECT: everything else -> `"direct"`
    """
    eff_dpi_map: Mapping[str, int] | None = dpi_routes_map
    eff_dpi_domains: Iterable[str] | None = dpi_domains
    if eff_dpi_map is None and isinstance(dpi_domains, Mapping):
        eff_dpi_map = dpi_domains
        eff_dpi_domains = None
    raw_chains = [
        str(x).strip()
        for x in (conn.get("chains") or conn.get("clash_chains") or [])
        if str(x).strip()
    ]
    chains_low = [c.lower() for c in raw_chains]
    rule_low = " ".join(
        str(conn.get(k) or "").lower()
        for k in ("rule", "clash_rule", "rule_display", "rulePayload", "clash_rule_payload")
    )
    meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
    host = normalize_host(
        meta.get("host")
        or meta.get("sniffHost")
        or conn.get("host")
        or conn.get("domain")
        or conn.get("matched_domain")
        or ""
    )
    if host == "—":
        host = ""

    # 1) Unified VPN layer (legacy vpn-ai / rs-ai traffic is honestly classified as "vpn")
    if (
        any(tok in c for c in chains_low for tok in ("vpn-ai", "ai-vpn", "ai-proxy"))
        or "rs-ai" in rule_low
    ):
        return "vpn", (raw_chains[0] if raw_chains else "vpn-select")

    # 2) VPN layer (any selector, rs-vpn rule, or real VPN node tag — never demote to direct)
    has_vpn_chain = any(
        tag in ("vpn-select", "vpn-auto")
        or (tag not in _NON_VPN_OUTBOUND_TAGS and not tag.startswith(_DPI_OUTBOUND_PREFIXES))
        for tag in chains_low
    )
    if has_vpn_chain or "rs-vpn" in rule_low:
        return "vpn", (raw_chains[0] if raw_chains else "vpn-select")

    # 3) DPI layer
    dpi_slot: int | None = None
    if eff_dpi_map is not None:
        dpi_slot = lookup_dpi_slot(host, eff_dpi_map)
        if dpi_slot == 0:
            dpi_host_match = False
        elif dpi_slot is not None and dpi_slot > 0:
            dpi_host_match = True
        else:
            dpi_host_match = _host_matches_any_suffix(host, eff_dpi_domains)
    else:
        dpi_host_match = _host_matches_any_suffix(host, eff_dpi_domains)

    if (
        any(tag.startswith(_DPI_OUTBOUND_PREFIXES) for tag in chains_low)
        or "rs-dpi" in rule_low
        or "dpi" in rule_low
        or dpi_host_match
    ):
        return "dpi", (raw_chains[0] if raw_chains else "dpi")

    # 3b) SmartDNS layer
    if (
        "rs-smartdns" in rule_low
        or "smartdns" in rule_low
        or _host_matches_any_suffix(host, smartdns_domains)
    ):
        return "dns", (raw_chains[0] if raw_chains else "direct")

    # 3c) Default-on-DPI catch-all for unknown non-excluded TCP hosts
    if default_on_dpi and dpi_slot is None:
        net_low = str(meta.get("network") or conn.get("network") or conn.get("protocol") or "").strip().lower()
        explicit_direct = (
            "geosite-ru" in rule_low
            or "rs-direct" in rule_low
            or "rs-exclude" in rule_low
            or net_low == "udp"
            or not host
            or is_ip_address(host)
            or host.endswith((".local", ".localhost", ".lan", ".internal", ".home.arpa", ".in-addr.arpa", ".ip6.arpa"))
        )
        if not explicit_direct:
            try:
                from netdoctor.core.services import get_ru_direct_domains

                if _host_matches_any_suffix(host, get_ru_direct_domains()):
                    explicit_direct = True
            except Exception:  # noqa: BLE001
                pass
        if not explicit_direct:
            return "dpi", (raw_chains[0] if raw_chains else "dpi")

    # 3d) winws2-udp DPI (Discord voice/STUN + optional Game Filter UDP ports on external IPs)
    if winws2_udp_active:
        net_low = str(meta.get("network") or conn.get("network") or conn.get("protocol") or "").strip().lower()
        if net_low == "udp":
            dst_ip = str(
                meta.get("destinationIP")
                or conn.get("destinationIP")
                or conn.get("dst_ip")
                or conn.get("remote_ip")
                or conn.get("ip")
                or ""
            ).strip()
            raw_port = (
                meta.get("destinationPort")
                if meta.get("destinationPort") is not None
                else (
                    conn.get("destinationPort")
                    if conn.get("destinationPort") is not None
                    else (
                        conn.get("dst_port")
                        if conn.get("dst_port") is not None
                        else (conn.get("remote_port") if conn.get("remote_port") is not None else conn.get("port"))
                    )
                )
            )
            try:
                dst_port = int(str(raw_port).strip()) if raw_port is not None and str(raw_port).strip() else 0
            except (TypeError, ValueError):
                dst_port = 0
            if not _is_private_or_local_ip(dst_ip) and _is_winws2_udp_dpi_port(dst_port, game_filter=game_filter):
                return "dpi", "winws2-udp"

    # 4) Direct layer
    return "direct", (raw_chains[0] if raw_chains else "direct")


def _flush_windows_dns_cache_quiet() -> None:
    """Silently flush Windows DNS cache after switching active vpn-select node."""
    if os.name != "nt":
        return
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        pass


class ClashApiClient:
    """Client for sing-box's experimental Clash API controller."""

    def __init__(
        self,
        controller_addr: str = "127.0.0.1:19090",
        secret: str = "",
        timeout: float = 3.0,
        flush_dns_on_switch: bool = True,
    ) -> None:
        raw_addr = (controller_addr or "127.0.0.1:19090").strip().rstrip("/")
        if raw_addr.startswith(("http://", "https://")):
            self.base_url = raw_addr
        else:
            self.base_url = f"http://{raw_addr}"
        self.controller_addr = raw_addr
        self.secret = secret
        self.timeout = float(timeout)
        self.flush_dns_on_switch = bool(flush_dns_on_switch)
        self._headers: dict[str, str] = {"Authorization": f"Bearer {secret}"} if secret else {}
        self._verify_ssl: bool = not self.base_url.lower().startswith("http://")
        self._sync_lock = threading.Lock()
        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None
        self._async_client_loop: asyncio.AbstractEventLoop | None = None

    def _get_async_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if (
            self._async_client is None
            or getattr(self._async_client, "is_closed", False)
            or self._async_client_loop is not loop
        ):
            self._async_client = httpx.AsyncClient(
                base_url=self.base_url,
                headers=self._headers,
                timeout=self.timeout,
                limits=httpx.Limits(max_connections=48, max_keepalive_connections=24),
                trust_env=False,
                verify=self._verify_ssl,
            )
            self._async_client_loop = loop
        return self._async_client

    async def aclose(self) -> None:
        """Close the pooled asynchronous HTTP client."""
        client = self._async_client
        self._async_client = None
        self._async_client_loop = None
        if client is not None and not getattr(client, "is_closed", False):
            await client.aclose()

    def _get_sync_client(self) -> httpx.Client:
        with self._sync_lock:
            if self._sync_client is None or self._sync_client.is_closed:
                self._sync_client = httpx.Client(
                    base_url=self.base_url,
                    headers=self._headers,
                    timeout=self.timeout,
                    trust_env=False,
                    verify=self._verify_ssl,
                )
            return self._sync_client

    def close(self) -> None:
        """Close the pooled synchronous HTTP client."""
        with self._sync_lock:
            if self._sync_client is not None and not self._sync_client.is_closed:
                self._sync_client.close()
            self._sync_client = None

    @staticmethod
    def _quote(value: str) -> str:
        return urllib.parse.quote(value, safe="")

    @staticmethod
    def _parse_json_dict(resp: httpx.Response) -> dict[str, Any]:
        if not (200 <= resp.status_code < 300):
            return {}
        try:
            data = resp.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def unwrap_proxies(data: dict[str, Any]) -> dict[str, Any]:
        """Unwrap sing-box Clash API `{"proxies": {...}}` envelope if present."""
        if not isinstance(data, dict):
            return {}
        inner = data.get("proxies")
        # Avoid unwrapping a single proxy entry literally named "proxies"
        if isinstance(inner, dict) and not any(k in inner for k in ("type", "now", "all")):
            return inner
        return data

    @staticmethod
    def resolve_active_proxy(
        proxies: dict[str, Any],
        selector_tag: str = "vpn-select",
    ) -> tuple[str | None, str | None, float | None]:
        """Return `(direct_selected, resolved_leaf, last_delay_ms)` for a selector outbound."""
        pmap = ClashApiClient.unwrap_proxies(proxies)
        sel = pmap.get(selector_tag)
        if not isinstance(sel, dict) or not sel.get("now"):
            return None, None, None

        direct_selected = str(sel["now"])
        cur = direct_selected
        visited: set[str] = {selector_tag}
        for _ in range(6):
            if cur in visited:
                break
            visited.add(cur)
            info = pmap.get(cur)
            if not isinstance(info, dict) or not info.get("now"):
                break
            cur = str(info["now"])

        last_delay_ms: float | None = None
        leaf_info = pmap.get(cur)
        if isinstance(leaf_info, dict) and isinstance(leaf_info.get("history"), list):
            for entry in reversed(leaf_info["history"]):
                if isinstance(entry, dict) and entry.get("delay") is not None:
                    try:
                        val = float(entry["delay"])
                        if val > 0:
                            last_delay_ms = val
                            break
                    except (TypeError, ValueError):
                        continue
        return direct_selected, cur, last_delay_ms

    @staticmethod
    def _parse_delay_response(resp: httpx.Response) -> dict[str, Any]:
        try:
            payload = resp.json()
        except ValueError:
            payload = None

        if resp.status_code == 200 and isinstance(payload, dict) and payload.get("delay") is not None:
            try:
                val = float(payload["delay"])
                if math.isfinite(val) and val > 0:
                    return {"ok": True, "delay_ms": val, "error": None, "controller_error": False}
            except (TypeError, ValueError):
                pass

        err_msg: str
        if isinstance(payload, dict) and payload.get("message"):
            err_msg = str(payload["message"])
        elif isinstance(payload, dict) and payload.get("error"):
            err_msg = str(payload["error"])
        else:
            err_msg = resp.text.strip() or f"HTTP {resp.status_code}"
        return {"ok": False, "delay_ms": None, "error": err_msg, "controller_error": False}

    def _delay_timeout(self, timeout_ms: int) -> float:
        return max(self.timeout, (max(int(timeout_ms), 100) / 1000.0) + 1.5)

    # ------------------------------------------------------------------
    # Async API
    # ------------------------------------------------------------------

    async def get_proxies(self) -> dict[str, Any]:
        """Return `GET /proxies` payload or `{}` if Clash API is unavailable."""
        try:
            client = self._get_async_client()
            resp = await client.get("/proxies")
            return self.unwrap_proxies(self._parse_json_dict(resp))
        except Exception:
            return {}

    async def measure_node_delay(
        self,
        tag: str,
        url: str = "https://www.gstatic.com/generate_204",
        timeout_ms: int = 3500,
    ) -> dict[str, Any]:
        """Measure delay of a single proxy/outbound tag via Clash API."""
        req_timeout = self._delay_timeout(timeout_ms)
        try:
            client = self._get_async_client()
            resp = await client.get(
                f"/proxies/{self._quote(tag)}/delay",
                params={"url": url, "timeout": int(timeout_ms)},
                timeout=req_timeout,
            )
            return self._parse_delay_response(resp)
        except Exception as exc:
            is_ctrl_err = isinstance(
                exc,
                (
                    httpx.ConnectError,
                    httpx.ConnectTimeout,
                    httpx.RemoteProtocolError,
                    httpx.ReadError,
                    httpx.CloseError,
                ),
            )
            return {"ok": False, "delay_ms": None, "error": str(exc), "controller_error": is_ctrl_err}

    async def test_group_delay(
        self,
        group_tag: str,
        url: str = "https://www.gstatic.com/generate_204",
        timeout_ms: int = 3500,
    ) -> dict[str, Any]:
        """Trigger Clash API URLTest re-evaluation for a group (`GET /group/{group}/delay`)."""
        req_timeout = self._delay_timeout(timeout_ms)
        try:
            client = self._get_async_client()
            resp = await client.get(
                f"/group/{self._quote(group_tag)}/delay",
                params={"url": url, "timeout": int(timeout_ms)},
                timeout=req_timeout,
            )
            return self._parse_json_dict(resp)
        except Exception:
            return {}

    async def select_outbound(self, selector_tag: str, target_tag: str) -> bool:
        """Select `target_tag` inside a Clash selector outbound (`PUT /proxies/{selector}`)."""
        try:
            client = self._get_async_client()
            resp = await client.put(
                f"/proxies/{self._quote(selector_tag)}",
                json={"name": target_tag},
            )
            ok = 200 <= resp.status_code < 300
            if ok and selector_tag in ("vpn-select", "vpn-ai") and self.flush_dns_on_switch:
                await asyncio.to_thread(_flush_windows_dns_cache_quiet)
            return ok
        except Exception:
            return False

    async def get_connections(self) -> dict[str, Any]:
        """Return `GET /connections` snapshot or `{}` if Clash API is unavailable."""
        try:
            client = self._get_async_client()
            resp = await client.get("/connections")
            return self._parse_json_dict(resp)
        except Exception:
            return {}

    async def close_connections_by_node(self, node_tag: str) -> int:
        """Close all active connections passing through `node_tag` and return closed count."""
        closed = 0
        try:
            client = self._get_async_client()
            resp = await client.get("/connections")
            data = self._parse_json_dict(resp)
            for conn in data.get("connections") or []:
                if not isinstance(conn, dict):
                    continue
                chains = conn.get("chains") or []
                conn_id = conn.get("id")
                if conn_id and node_tag in chains:
                    del_resp = await client.delete(f"/connections/{self._quote(str(conn_id))}")
                    if 200 <= del_resp.status_code < 300:
                        closed += 1
        except Exception:
            return closed
        return closed

    async def close_all_connections(self) -> bool:
        """Close all active connections via `DELETE /connections` (e.g. after internet outage recovery)."""
        try:
            client = self._get_async_client()
            resp = await client.delete("/connections")
            return 200 <= resp.status_code < 300
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Synchronous helpers (pooled Client, safe across threads via _sync_lock)
    # ------------------------------------------------------------------

    def get_proxies_sync(self) -> dict[str, Any]:
        """Synchronous counterpart of `get_proxies()`."""
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/proxies")
            return self.unwrap_proxies(self._parse_json_dict(resp))
        except Exception:
            return {}

    def _get_sync_client_unlocked(self) -> httpx.Client:
        if self._sync_client is None or self._sync_client.is_closed:
            self._sync_client = httpx.Client(
                base_url=self.base_url,
                headers=self._headers,
                timeout=self.timeout,
                trust_env=False,
                verify=self._verify_ssl,
            )
        return self._sync_client

    def select_outbound_sync(self, selector_tag: str, target_tag: str) -> bool:
        """Synchronous counterpart of `select_outbound()`."""
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().put(
                    f"/proxies/{self._quote(selector_tag)}",
                    json={"name": target_tag},
                )
            ok = 200 <= resp.status_code < 300
            if ok and selector_tag in ("vpn-select", "vpn-ai") and self.flush_dns_on_switch:
                _flush_windows_dns_cache_quiet()
            return ok
        except Exception:
            return False

    def get_connections_sync(self, timeout: float | None = None) -> dict[str, Any]:
        """Synchronous counterpart of `get_connections()`."""
        try:
            with self._sync_lock:
                client = self._get_sync_client_unlocked()
                if timeout is not None:
                    resp = client.get("/connections", timeout=float(timeout))
                else:
                    resp = client.get("/connections")
            return self._parse_json_dict(resp)
        except Exception:
            with self._sync_lock:
                if self._sync_client is not None and not self._sync_client.is_closed:
                    try:
                        self._sync_client.close()
                    except Exception:
                        pass
                self._sync_client = None
            return {}

    def close_connections_by_node_sync(self, node_tag: str) -> int:
        """Synchronous counterpart of `close_connections_by_node()`."""
        closed = 0
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/connections")
            data = self._parse_json_dict(resp)
            conn_ids = [
                str(conn["id"])
                for conn in (data.get("connections") or [])
                if isinstance(conn, dict) and conn.get("id") and node_tag in (conn.get("chains") or [])
            ]
            for conn_id in conn_ids:
                with self._sync_lock:
                    del_resp = self._get_sync_client_unlocked().delete(f"/connections/{self._quote(conn_id)}")
                if 200 <= del_resp.status_code < 300:
                    closed += 1
        except Exception:
            return closed
        return closed

    def close_connections_by_ids_sync(self, conn_ids: Iterable[str]) -> int:
        """Surgically close specific Clash connection IDs via `DELETE /connections/{id}`."""
        unique_ids = [str(cid).strip() for cid in dict.fromkeys(conn_ids) if str(cid or "").strip()]
        if not unique_ids:
            return 0
        closed = 0
        try:
            for conn_id in unique_ids:
                with self._sync_lock:
                    del_resp = self._get_sync_client_unlocked().delete(f"/connections/{self._quote(conn_id)}")
                if 200 <= del_resp.status_code < 300:
                    closed += 1
        except Exception:
            return closed
        return closed

    def close_direct_connections_for_domains_sync(
        self,
        domains: Iterable[str],
        *,
        processes: Iterable[str] | None = None,
        quic_only_domains: Iterable[str] | None = None,
        exclude_processes: Iterable[str] | None = None,
        tcp_only_processes: Iterable[str] | None = None,
        udp_only_processes: Iterable[str] | None = None,
    ) -> int:
        """Close active `direct`-chain connections matching `domains`, `processes`, or UDP:443 `quic_only_domains`."""
        dom_list = [str(d or "").strip().lower().rstrip(".") for d in domains if str(d or "").strip()]
        quic_dom_list = [
            str(d or "").strip().lower().rstrip(".") for d in (quic_only_domains or ()) if str(d or "").strip()
        ]

        def _norm_procs(items: Iterable[str] | None) -> set[str]:
            return {
                Path(str(p or "").strip().replace("\\", "/")).name.lower()
                for p in (items or ())
                if str(p or "").strip()
            }

        proc_set = _norm_procs(processes)
        excl_set = _norm_procs(exclude_processes)
        tcp_only_set = _norm_procs(tcp_only_processes)
        udp_only_set = _norm_procs(udp_only_processes)
        if not dom_list and not proc_set and not quic_dom_list and not tcp_only_set and not udp_only_set:
            return 0
        closed = 0
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/connections")
            data = self._parse_json_dict(resp)
            conn_ids: list[str] = []
            for conn in data.get("connections") or []:
                if not isinstance(conn, dict) or not conn.get("id"):
                    continue
                chains_low = [str(ch).strip().lower() for ch in (conn.get("chains") or [])]
                if "direct" not in chains_low or "vpn-select" in chains_low:
                    continue
                meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
                raw_proc = str(meta.get("process") or meta.get("processPath") or "").strip()
                proc_name = Path(raw_proc.replace("\\", "/")).name.lower() if raw_proc else ""
                if proc_name and proc_name in excl_set:
                    continue
                net_proto = str(meta.get("network") or "").strip().lower()
                dest_port = str(meta.get("destinationPort") or "").strip()
                dom_match = bool(host and any(host == d or host.endswith("." + d) for d in dom_list))
                proc_match = bool(proc_name and proc_name in proc_set)
                tcp_proc_match = bool(proc_name and proc_name in tcp_only_set and net_proto == "tcp")
                udp_proc_match = bool(
                    proc_name
                    and proc_name in udp_only_set
                    and net_proto == "udp"
                    and dest_port not in ("53", "443")
                )
                quic_match = bool(
                    quic_dom_list
                    and net_proto == "udp"
                    and dest_port == "443"
                    and host
                    and any(host == d or host.endswith("." + d) for d in quic_dom_list)
                )
                # Never kill bare-IP connections unless the process itself is explicitly in VPN / scoped mode.
                if not host and not (proc_match or tcp_proc_match or udp_proc_match):
                    continue
                if dom_match or proc_match or tcp_proc_match or udp_proc_match or quic_match:
                    conn_ids.append(str(conn["id"]))
            closed = self.close_connections_by_ids_sync(conn_ids)
        except Exception:
            return closed
        return closed

    def close_vpn_connections_for_domains_sync(self, domains: Iterable[str]) -> int:
        """Close active VPN-routed (`vpn-select`/`vpn-auto`) connections matching `domains`."""
        dom_list = [str(d or "").strip().lower().rstrip(".") for d in domains if str(d or "").strip()]
        if not dom_list:
            return 0
        closed = 0
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/connections")
            data = self._parse_json_dict(resp)
            conn_ids: list[str] = []
            for conn in data.get("connections") or []:
                if not isinstance(conn, dict) or not conn.get("id"):
                    continue
                chains_low = [str(ch).strip().lower() for ch in (conn.get("chains") or [])]
                if "direct" in chains_low:
                    continue
                if not any(tag in chains_low for tag in ("vpn-select", "vpn-auto")):
                    continue
                meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
                if host and any(host == d or host.endswith("." + d) for d in dom_list):
                    conn_ids.append(str(conn["id"]))
            closed = self.close_connections_by_ids_sync(conn_ids)
        except Exception:
            return closed
        return closed

    def close_connections_for_ai_sync(
        self,
        ai_domains: Iterable[str],
        chain_tags: Iterable[str] = ("vpn-select",),
    ) -> int:
        """Close active connections routed via `chain_tags` or matching `ai_domains`."""
        dom_list = [str(d or "").strip().lower().rstrip(".") for d in ai_domains if str(d or "").strip()]
        chain_set = {str(t or "").strip() for t in chain_tags if str(t or "").strip()}
        if not dom_list and not chain_set:
            return 0
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/connections")
            data = self._parse_json_dict(resp)
            conn_ids: list[str] = []
            for conn in data.get("connections") or []:
                if not isinstance(conn, dict) or not conn.get("id"):
                    continue
                chains = {str(ch).strip() for ch in (conn.get("chains") or [])}
                meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
                dom_match = bool(host and any(host == d or host.endswith("." + d) for d in dom_list))
                if (chains & chain_set) or dom_match:
                    conn_ids.append(str(conn["id"]))
            return self.close_connections_by_ids_sync(conn_ids)
        except Exception:
            return 0

    def close_connections_for_targets_sync(
        self,
        *,
        domains: Iterable[str] = (),
        processes: Iterable[str] = (),
    ) -> int:
        """Close active Clash connections on ANY chain matching `domains` or `processes` (best-effort)."""
        dom_list = [str(d or "").strip().lower().rstrip(".") for d in domains if str(d or "").strip()]
        proc_set = {
            Path(str(p or "").strip().replace("\\", "/")).name.lower()
            for p in processes
            if str(p or "").strip()
        }
        if not dom_list and not proc_set:
            return 0
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().get("/connections")
            data = self._parse_json_dict(resp)
            conn_ids: list[str] = []
            for conn in data.get("connections") or []:
                if not isinstance(conn, dict) or not conn.get("id"):
                    continue
                meta = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
                host = str(meta.get("host") or meta.get("sniffHost") or "").strip().lower().rstrip(".")
                raw_proc = str(meta.get("process") or meta.get("processPath") or "").strip()
                proc_name = Path(raw_proc.replace("\\", "/")).name.lower() if raw_proc else ""
                dom_match = bool(host and any(host == d or host.endswith("." + d) for d in dom_list))
                proc_match = bool(proc_name and proc_name in proc_set)
                if dom_match or proc_match:
                    conn_ids.append(str(conn["id"]))
            return self.close_connections_by_ids_sync(conn_ids)
        except Exception:
            return 0

    def close_all_connections_sync(self) -> bool:
        """Synchronous counterpart of `close_all_connections()`."""
        try:
            with self._sync_lock:
                resp = self._get_sync_client_unlocked().delete("/connections")
            return 200 <= resp.status_code < 300
        except Exception:
            return False
