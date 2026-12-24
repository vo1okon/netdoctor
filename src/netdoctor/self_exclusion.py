"""Global self-exclusion registry and structural app-graph barrier definitions."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Iterable, Sequence

PROBE_PORT_START = 62000
PROBE_PORT_END = 62999

INFRA_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "sing-box.exe",
        "sing-box",
        "winws2.exe",
        "winws2",
        "winws2-tcp",
        "winws2-udp",
        "winws.exe",
        "winws",
        "ciadpi.exe",
        "ciadpi",
        "tg-ws-proxy.exe",
        "tg-ws-proxy",
        "tgwsproxy_windows.exe",
        "xray.exe",
        "xray",
        "netdoctor.exe",
        "netdoctor",
        "netdoctor-gui.exe",
        "netdoctor-gui",
    }
)

TG_WS_PROXY_PROCESSES: tuple[str, ...] = (
    "TgWsProxy_windows.exe",
    "tg-ws-proxy.exe",
)
TG_WS_PROXY_PATH_REGEX = r"(?i).*tg[-_]?ws[-_]?proxy.*"

PROTECTED_UNLOCKER_PROCESSES: tuple[str, ...] = (
    "Antigravity.exe",
    "language_server_windows_x64.exe",
    "Cursor.exe",
    "Windsurf.exe",
    "Code.exe",
    "xray.exe",
    "v2ray.exe",
    "mihomo.exe",
    "clash.exe",
    "happd.exe",
    "Happ.exe",
    "goodbyedpi.exe",
    "AmneziaVPN.exe",
    "AmneziaVPN-service.exe",
    "Zapret.exe",
    "ag_dns.exe",
)

DEFAULT_BYPASS_PROCESSES: tuple[str, ...] = tuple(
    dict.fromkeys(
        [
            "sing-box.exe",
            "winws2.exe",
            "winws.exe",
            "ciadpi.exe",
            *TG_WS_PROXY_PROCESSES,
            "netdoctor.exe",
            "netdoctor-gui.exe",
            *PROTECTED_UNLOCKER_PROCESSES,
        ]
    )
)

NON_AUTO_VPN_PROCESSES: frozenset[str] = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "opera.exe",
        "brave.exe",
        "yandex.exe",
        "browser.exe",
        "vivaldi.exe",
        "svchost.exe",
        "system",
        "explorer.exe",
        "searchhost.exe",
        "onedrive.exe",
        "msmpeng.exe",
        "tiworker.exe",
        "wuauclt.exe",
        "backgroundtaskhost.exe",
        "qbittorrent.exe",
        "utorrent.exe",
        "bittorrent.exe",
        "transmission-qt.exe",
        "crossdeviceservice.exe",
        "phoneexperiencehost.exe",
        "widgets.exe",
        "msedgewebview2.exe",
        "runtimebroker.exe",
        "startmenuexperiencehost.exe",
    }
)


def is_probe_port(port: int | None) -> bool:
    """Return True if TCP/UDP port belongs to the isolated 2nd-layer probing window."""
    if port is None:
        return False
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    return PROBE_PORT_START <= p <= PROBE_PORT_END


def _is_ip_or_cidr(val: str) -> bool:
    clean = val.strip().strip("[]")
    if not clean:
        return False
    try:
        if "/" in clean:
            ipaddress.ip_network(clean, strict=False)
        else:
            ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_self_excluded_process(
    exe_or_name: str | None,
    *,
    pid: int | None = None,
    cmdline: str | Sequence[str] | None = None,
    self_exe_paths: Iterable[str] = (),
) -> bool:
    """Return True if a process belongs to Netdoctor or its own proxy/DPI/VPN infrastructure."""
    if pid is not None and int(pid) == os.getpid():
        return True
    raw = str(exe_or_name or "").strip()
    if not raw:
        return False
    base = Path(raw.replace("\\", "/")).name.lower()
    if base in INFRA_PROCESS_NAMES or "tgwsproxy" in base:
        return True
    if self_exe_paths:
        try:
            norm = os.path.normcase(os.path.abspath(raw))
            if norm in set(self_exe_paths):
                return True
        except (OSError, ValueError):
            pass
    if base in ("python.exe", "pythonw.exe", "python3.exe", "python"):
        cmd_text = " ".join(str(x) for x in cmdline) if isinstance(cmdline, (list, tuple)) else str(cmdline or "")
        low_cmd = cmd_text.lower()
        if "tg_ws_proxy" in low_cmd or "netdoctor" in low_cmd:
            return True
    return False


def _collect_target_addr(
    raw: Any,
    hosts: set[str],
    ips: set[str],
    non_routable_nets: Iterable[Any],
) -> None:
    s = str(raw or "").strip().lower().rstrip(".")
    if not s or s in ("127.0.0.1", "::1", "localhost"):
        return
    if _is_ip_or_cidr(s):
        ip_clean = s.strip("[]")
        try:
            addr = ipaddress.ip_address(ip_clean.split("/", 1)[0])
            if any(addr in net for net in non_routable_nets):
                return
        except ValueError:
            pass
        ips.add(ip_clean)
    elif "." in s:
        hosts.add(s)


def extract_vpn_node_targets(vpn_nodes: Iterable[Any]) -> tuple[set[str], set[str]]:
    """Extract (hostnames, ips) of real VPN server/peer endpoints from subscriptions."""
    from netdoctor.vpn import _NON_ROUTABLE_IP_NETS, is_placeholder_node

    hosts: set[str] = set()
    ips: set[str] = set()

    for node in vpn_nodes or ():
        if is_placeholder_node(node):
            continue
        if isinstance(node, dict):
            _collect_target_addr(node.get("server"), hosts, ips, _NON_ROUTABLE_IP_NETS)
            raw_ob = node.get("raw_outbound")
        else:
            _collect_target_addr(getattr(node, "server", None), hosts, ips, _NON_ROUTABLE_IP_NETS)
            raw_ob = getattr(node, "raw_outbound", None)
        if isinstance(raw_ob, dict):
            _collect_target_addr(raw_ob.get("server"), hosts, ips, _NON_ROUTABLE_IP_NETS)
            for peer in raw_ob.get("peers") or ():
                if isinstance(peer, dict):
                    _collect_target_addr(peer.get("address"), hosts, ips, _NON_ROUTABLE_IP_NETS)
            settings = raw_ob.get("settings")
            if isinstance(settings, dict):
                for key in ("vnext", "servers"):
                    for entry in settings.get(key) or ():
                        if isinstance(entry, dict):
                            _collect_target_addr(entry.get("address"), hosts, ips, _NON_ROUTABLE_IP_NETS)
    return hosts, ips


def collect_vpn_infrastructure_domains(
    vpn_nodes: Iterable[Any],
    subscriptions: Iterable[Any] = (),
) -> set[str]:
    """Collect VPN server hostnames, non-Reality TLS SNIs, and subscription URL hostnames."""
    import urllib.parse
    from netdoctor.vpn import _NON_ROUTABLE_IP_NETS, is_placeholder_node

    hosts: set[str] = set()
    _ips: set[str] = set()
    node_hosts, _node_ips = extract_vpn_node_targets(vpn_nodes)
    hosts.update(node_hosts)

    for node in vpn_nodes or ():
        if is_placeholder_node(node):
            continue
        raw_ob = node.get("raw_outbound") if isinstance(node, dict) else getattr(node, "raw_outbound", None)
        if not isinstance(raw_ob, dict):
            continue
        tls = raw_ob.get("tls")
        if isinstance(tls, dict):
            reality = tls.get("reality")
            is_reality = isinstance(reality, dict) and bool(reality.get("enabled", False))
            if not is_reality:
                sni = tls.get("server_name") or tls.get("serverName")
                _collect_target_addr(sni, hosts, _ips, _NON_ROUTABLE_IP_NETS)
        stream = raw_ob.get("streamSettings")
        if isinstance(stream, dict):
            security = str(stream.get("security") or "").strip().lower()
            if security == "tls":
                tls_s = stream.get("tlsSettings")
                if isinstance(tls_s, dict):
                    _collect_target_addr(tls_s.get("serverName"), hosts, _ips, _NON_ROUTABLE_IP_NETS)

    for sub in subscriptions or ():
        url = str((sub.get("url_or_uri") if isinstance(sub, dict) else sub) or "").strip()
        if not url:
            continue
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            continue
        _collect_target_addr(parsed.hostname, hosts, _ips, _NON_ROUTABLE_IP_NETS)

    return hosts


def extract_xray_server_targets(xray_source: dict[str, Any] | str | Path | None) -> tuple[set[str], set[str]]:
    """Extract (hostnames, ips) of real Xray proxy servers (never Reality/TLS SNI)."""
    from netdoctor.vpn import _NON_ROUTABLE_IP_NETS

    hosts: set[str] = set()
    ips: set[str] = set()
    if xray_source is None:
        return hosts, ips
    cfg: Any = xray_source
    if isinstance(xray_source, (str, Path)):
        p = Path(xray_source)
        if not p.is_file():
            return hosts, ips
        try:
            cfg = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError):
            return hosts, ips
    if not isinstance(cfg, dict):
        return hosts, ips

    for ob in cfg.get("outbounds") or ():
        if not isinstance(ob, dict):
            continue
        proto = str(ob.get("protocol") or ob.get("type") or "").strip().lower()
        if proto in ("freedom", "blackhole", "direct", "block"):
            continue
        settings = ob.get("settings")
        if isinstance(settings, dict):
            for key in ("vnext", "servers"):
                for entry in settings.get(key) or ():
                    if isinstance(entry, dict):
                        _collect_target_addr(entry.get("address"), hosts, ips, _NON_ROUTABLE_IP_NETS)
    return hosts, ips


def is_self_excluded_host(
    host_or_ip: str | None,
    vpn_hosts: Iterable[str] = (),
    vpn_ips: Iterable[str] = (),
) -> bool:
    """Return True if host_or_ip matches any excluded VPN node domain/subdomain or IP."""
    clean = str(host_or_ip or "").strip().lower().rstrip(".").strip("[]")
    if not clean:
        return False
    if clean in {str(ip).strip().lower().strip("[]") for ip in vpn_ips if ip}:
        return True
    for vh in vpn_hosts:
        v = str(vh or "").strip().lower().rstrip(".")
        if not v:
            continue
        if clean == v or clean.endswith("." + v):
            return True
    return False


RUNTIME_BARRIER_NAMES: frozenset[str] = frozenset(
    {
        "javaw.exe",
        "java.exe",
        "python.exe",
        "pythonw.exe",
        "python3.exe",
        "node.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
    }
)

BARRIER_PROCESS_NAMES: frozenset[str] = RUNTIME_BARRIER_NAMES | frozenset(
    {
        # System hosts
        "svchost.exe",
        "explorer.exe",
        "backgroundtaskhost.exe",
        "taskhostw.exe",
        "msmpeng.exe",
        "services.exe",
        "runtimebroker.exe",
        "sihost.exe",
        "conhost.exe",
        "dllhost.exe",
        "rundll32.exe",
        "msiexec.exe",
        "wmiprvse.exe",
        "wininit.exe",
        "winlogon.exe",
        "csrss.exe",
        "smss.exe",
        "schtasks.exe",
        "system",
        # Browsers / WebView
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "browser.exe",
        "yandex.exe",
        "msedgewebview2.exe",
        "webview2.exe",
        "iexplore.exe",
        # Multi-launchers
        "steam.exe",
        "steamwebhelper.exe",
        "epicgameslauncher.exe",
        "epicwebhelper.exe",
        "eadesktop.exe",
        "galaxyclient.exe",
        "battle.net.exe",
    }
)

_GENERIC_INSTALL_DIRS: frozenset[str] = frozenset(
    {
        "windows",
        "system32",
        "syswow64",
        "program files",
        "program files (x86)",
        "programs",
        "appdata",
        "local",
        "roaming",
        "locallow",
        "downloads",
        "desktop",
        "documents",
        "users",
        "temp",
        "tmp",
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


def is_barrier_process(exe_or_name: str | None) -> bool:
    """Return True if process is a structural barrier node (must not bridge transitive groups)."""
    raw = str(exe_or_name or "").strip().replace("\\", "/")
    if not raw:
        return False
    base = raw.rsplit("/", 1)[-1].strip().lower()
    return base in BARRIER_PROCESS_NAMES


def is_runtime_barrier_process(exe_or_name: str | None) -> bool:
    """Return True if process is a universal runtime barrier (e.g. javaw.exe, python.exe, node.exe)."""
    raw = str(exe_or_name or "").strip().replace("\\", "/")
    if not raw:
        return False
    base = raw.rsplit("/", 1)[-1].strip().lower()
    return base in RUNTIME_BARRIER_NAMES


_WRAPPER_SERVICE_KEYWORDS: tuple[str, ...] = (
    "service",
    "svc",
    "helper",
    "wrapper",
    "daemon",
    "anticheat",
    "battleye",
    "beservice",
    "easyanticheat",
    "vgc",
    "vgtray",
    "crashhandler",
    "crashreporter",
)


def is_wrapper_service_exe(exe_or_name: str | None) -> bool:
    """Return True if executable name matches a helper/wrapper/service/anticheat binary."""
    raw = str(exe_or_name or "").strip().replace("\\", "/")
    if not raw:
        return False
    base = raw.rsplit("/", 1)[-1].strip().lower()
    if not base:
        return False
    stem = base[:-4] if base.endswith(".exe") else base
    return any(kw in stem for kw in _WRAPPER_SERVICE_KEYWORDS)


def is_generic_install_root(root_path: str | None) -> bool:
    """Return True if root_path is a shared OS/container folder rather than a dedicated app directory."""
    raw = str(root_path or "").strip()
    if not raw:
        return True
    norm = raw.replace("\\", "/").rstrip("/").lower()
    if not norm or (len(norm) == 2 and norm[1] == ":"):
        return True
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return True
    leaf = parts[-1]
    if leaf in _GENERIC_INSTALL_DIRS:
        return True
    if norm.endswith(("appdata/local/programs", "windows/system32", "windows/syswow64")):
        return True
    return False
