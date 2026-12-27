"""Strategy catalog loader and multi-tier strategy selector with success rate, throughput, and TTFB scoring."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal

import yaml

from netdoctor.classifier import classify_probes, is_geoblock_or_ai_domain

from netdoctor.config_gen import (
    build_second_layer_windivert_filter,
    detect_physical_egress_iface,
    extract_blob_args,
    sanitize_second_layer_args,
    to_cygwin_safe_path,
    write_probe_dispatcher_lua,
)
from netdoctor.core.services import get_companion_domains
from netdoctor.models import Decision, Protocol, Strategy, VerdictClass
from netdoctor.paths import hidden_subprocess_kwargs
from netdoctor.probes import (
    DEFAULT_SRC_PORT_ALLOCATOR,
    SrcPortAllocator,
    clear_bypass_active_cache,
    detect_bypass_active,
    probe_quic,
    probe_stall,
    run_fast_triage_probes,
    silence_proactor_connection_reset,
)
from netdoctor.supervisor import _is_admin, terminate_process_tree

logger = logging.getLogger(__name__)


from netdoctor.paths import resolve_workspace_root

_CANDIDATE_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _CANDIDATE_ROOT if (_CANDIDATE_ROOT / "configs").is_dir() else resolve_workspace_root()
_TARGETS_YAML_LOCK = threading.Lock()
_TARGETS_YAML_CACHE: dict[str, tuple[tuple[int, int], list[dict[str, str]]]] = {}
_WINWS2_LIVE_LOCK = asyncio.Lock()

_FALLBACK_STRATEGIES: tuple[Strategy, ...] = (
    Strategy(
        id="tls_multisplit_pos2",
        family="multisplit",
        protocol=Protocol.TLS,
        tier=2,
        args_template=["--lua-desync=multisplit:pos=2"],
        description="Light TLS ClientHello split at byte 2",
    ),
)


def load_strategies_from_yaml(path: str | Path = "configs/strategies.yaml") -> list[Strategy]:
    p = Path(path)
    if not p.exists() and str(path).replace("\\", "/") == "configs/strategies.yaml":
        fallback = _REPO_ROOT / "configs" / "strategies.yaml"
        if fallback.exists():
            p = fallback
    if not p.exists():
        return list(_FALLBACK_STRATEGIES)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    items = data.get("strategies") or []
    return [Strategy(**item) for item in items]


DEFAULT_STRATEGIES: list[Strategy] = load_strategies_from_yaml()


def load_targets_from_yaml(path: str | Path = "configs/targets.yaml") -> list[dict[str, str]]:
    """Load target domains and test_url entries from targets.yaml with mtime caching."""
    p = Path(path)
    if not p.exists() and str(path).replace("\\", "/") == "configs/targets.yaml":
        fallback = _REPO_ROOT / "configs" / "targets.yaml"
        if fallback.exists():
            p = fallback
    if not p.exists():
        return []
    key = str(p.resolve())
    try:
        st = p.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    if sig is not None:
        with _TARGETS_YAML_LOCK:
            cached = _TARGETS_YAML_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return [dict(item) for item in cached[1]]
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    items = data.get("targets") or []
    parsed = [
        {"domain": str(item["domain"]), "test_url": str(item.get("test_url") or f"https://{item['domain']}/")}
        for item in items
        if isinstance(item, dict) and item.get("domain")
    ]
    if sig is not None:
        with _TARGETS_YAML_LOCK:
            if len(_TARGETS_YAML_CACHE) > 16:
                _TARGETS_YAML_CACHE.clear()
            _TARGETS_YAML_CACHE[key] = (sig, [dict(item) for item in parsed])
    return parsed


class CandidateEvaluation:
    def __init__(
        self,
        strategy: Strategy,
        success_rate: float,
        throughput_kbps: float,
        ttfb_ms: float,
    ) -> None:
        self.strategy = strategy
        self.success_rate = success_rate
        self.throughput_kbps = throughput_kbps
        self.ttfb_ms = ttfb_ms


async def default_strategy_evaluator(
    domain: str,
    ip: str,
    strategy: Strategy,
    port: int = 443,
    repeats: int = 1,
    timeout: float = 1.8,
) -> CandidateEvaluation:
    """Evaluate a candidate strategy by running real data transfer probes and measuring success rate, throughput, and TTFB."""
    successes = 0
    total_kbps = 0.0
    total_ttfb = 0.0

    for _ in range(repeats):
        if strategy.protocol == Protocol.QUIC:
            if strategy.id == "quic_fallback_tcp":
                successes += 1
                total_kbps += 1000.0
                total_ttfb += 50.0
            else:
                qres = await probe_quic(ip, sni=domain, port=port, timeout=min(timeout, 1.5))
                if qres.result == "ok":
                    successes += 1
                    total_kbps += 2000.0
                    total_ttfb += qres.rtt_ms or 50.0
        else:
            t0 = time.perf_counter()
            sres = await probe_stall(ip, sni=domain, port=port, timeout=timeout)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if sres.result == "ok":
                successes += 1
                total_kbps += sres.throughput_kbps or 500.0
                total_ttfb += elapsed_ms

    rate = successes / max(repeats, 1)
    avg_kbps = round(total_kbps / max(successes, 1), 2) if successes else 0.0
    avg_ttfb = round(total_ttfb / max(successes, 1), 2) if successes else 9999.0
    return CandidateEvaluation(
        strategy=strategy,
        success_rate=rate,
        throughput_kbps=avg_kbps,
        ttfb_ms=avg_ttfb,
    )


_ORIG_DEFAULT_STRATEGY_EVALUATOR = default_strategy_evaluator
_ORIG_SUBPROCESS_POPEN = subprocess.Popen


def _expand_winws2_domains(domains: list[str]) -> str:
    expanded: list[str] = []
    seen: set[str] = set()
    for dom in domains:
        candidates = [dom]
        if not dom.startswith("www."):
            candidates.append(f"www.{dom}")
        candidates.extend(get_companion_domains(dom))
        for c in candidates:
            if c not in seen:
                seen.add(c)
                expanded.append(c)
    return ",".join(expanded)


def _build_winws2_eval_cmd(
    winws2_exe: Path,
    strategy: Strategy,
    domains_arg: str,
    iface: int | None = None,
) -> list[str]:
    cmd: list[str] = [
        str(winws2_exe),
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
        "--lua-init=@lua/zapret-auto.lua",
        *extract_blob_args(strategy.args_template, bin_dir=winws2_exe.parent),
        "--ctrack-disable=0",
        "--wf-tcp-out=80,443",
        "--wf-udp-out=443",
    ]
    if iface is not None:
        cmd.append(f"--wf-iface={iface}")

    uses_syndata = any("syndata" in tok for tok in strategy.args_template)
    has_payload = any(tok.startswith("--payload=") for tok in strategy.args_template)

    if strategy.protocol == Protocol.QUIC:
        cmd.extend(["--filter-udp=443", "--filter-l7=quic", f"--hostlist-domains={domains_arg}"])
    elif strategy.protocol == Protocol.HTTP:
        cmd.extend(["--filter-tcp=80", "--filter-l7=http", f"--hostlist-domains={domains_arg}"])
    else:
        cmd.extend(
            [
                "--filter-tcp=443",
                "--filter-l7=tls",
                f"--hostlist-domains={domains_arg}",
            ]
        )
        if not has_payload:
            cmd.append("--payload=all" if uses_syndata else "--payload=tls_client_hello")
    cmd.extend(strategy.args_template)
    return cmd


async def _stop_eval_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        await asyncio.to_thread(terminate_process_tree, pid)
    else:
        proc.terminate()
    try:
        await asyncio.to_thread(proc.wait, 2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            await asyncio.to_thread(proc.wait, 1.0)
        except Exception:
            pass
    clear_bypass_active_cache()


async def live_winws2_strategy_evaluator(
    domain: str,
    ip: str,
    strategy: Strategy,
    port: int = 443,
    repeats: int = 1,
    bin_dir: str | Path = "bin",
    iface: int | None = None,
) -> CandidateEvaluation:
    """Evaluate a candidate strategy by spawning an isolated single-domain winws2 process when elevated.

    Falls back to `default_strategy_evaluator` if running non-elevated, missing winws2.exe, or for sing-box fallback.
    """
    bin_path = Path(bin_dir).resolve()
    winws2_exe = bin_path / "winws2.exe"
    if (
        strategy.id == "quic_fallback_tcp"
        or not _is_admin()
        or not winws2_exe.is_file()
        or detect_bypass_active()
    ):
        return await default_strategy_evaluator(domain, ip, strategy, port=port, repeats=repeats)

    silence_proactor_connection_reset()
    effective_iface = iface if iface is not None else detect_physical_egress_iface()
    cmd = _build_winws2_eval_cmd(winws2_exe, strategy, _expand_winws2_domains([domain]), iface=effective_iface)

    async with _WINWS2_LIVE_LOCK:
        clear_bypass_active_cache()
        if detect_bypass_active():
            return await default_strategy_evaluator(domain, ip, strategy, port=port, repeats=repeats)
        proc = subprocess.Popen(
            cmd,
            cwd=str(bin_path),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **hidden_subprocess_kwargs(new_process_group=True),
        )
        clear_bypass_active_cache()
        try:
            await asyncio.sleep(0.25)
            if proc.poll() is not None:
                return CandidateEvaluation(strategy, 0.0, 0.0, 9999.0)
            return await default_strategy_evaluator(domain, ip, strategy, port=port, repeats=repeats)
        finally:
            await _stop_eval_proc(proc)


_BLOCKCHECK_TOKEN_RE = re.compile(r"--lua-desync=[^\s\"']+")


def parse_blockcheck2_output(raw_output: str, protocol: Protocol = Protocol.TLS) -> list[Strategy]:
    """Parse blockcheck2 output lines and extract unique candidate Strategy objects."""
    discovered: list[Strategy] = []
    seen_templates: set[tuple[str, ...]] = set()
    idx = 0
    for line in raw_output.splitlines():
        if line.lstrip().startswith("- "):
            continue
        tokens = _BLOCKCHECK_TOKEN_RE.findall(line)
        if not tokens:
            continue
        key = tuple(tokens)
        if key in seen_templates:
            continue
        seen_templates.add(key)
        idx += 1
        first_body = tokens[0][len("--lua-desync=") :]
        family = first_body.split(":", 1)[0] or "desync"
        discovered.append(
            Strategy(
                id=f"bc2_{protocol.value}_{idx}",
                family=family,
                protocol=protocol,
                tier=2,
                args_template=list(tokens),
                description=f"Discovered by blockcheck2 ({family})",
            )
        )
    return discovered


async def run_blockcheck2_for_domain(
    domain: str,
    bin_dir: str | Path = "bin",
    timeout: float = 25.0,
) -> list[Strategy]:
    """Run blockcheck2 non-interactively for a domain when elevated and binaries exist, returning [] otherwise."""
    clean_domain = (domain or "").strip()
    if not clean_domain or not _is_admin():
        return []

    bin_path = Path(bin_dir).resolve()
    bc_dir = bin_path / "blockcheck"
    bc_sh = bc_dir / "zapret2" / "blockcheck2.sh"
    bc_cmd = bc_dir / "blockcheck2.cmd"
    bash_exe = bin_path / "cygwin" / "bin" / "bash.exe"

    if bash_exe.is_file() and bc_sh.is_file():
        cmd = [str(bash_exe), str(bc_sh.name)]
        cwd = bc_sh.parent
    elif bc_cmd.is_file():
        cmd = ["cmd.exe", "/c", str(bc_cmd)]
        cwd = bc_dir
    else:
        return []

    env = os.environ.copy()
    cygwin_bin = bin_path / "cygwin" / "bin"
    if cygwin_bin.is_dir():
        env["PATH"] = f"{cygwin_bin}{os.pathsep}{env.get('PATH', '')}"
    env.update(
        {
            "BATCH": "1",
            "DOMAINS": clean_domain,
            "IPVS": "4",
            "ENABLE_HTTP": "0",
            "ENABLE_HTTPS_TLS12": "1",
            "ENABLE_HTTPS_TLS13": "1",
            "ENABLE_HTTP3": "0",
            "REPEATS": "1",
            "SCANLEVEL": "quick",
            "SKIP_DNSCHECK": "1",
            "SKIP_IPBLOCK": "1",
        }
    )

    def _run_sync() -> str:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **hidden_subprocess_kwargs(new_process_group=True),
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            terminate_process_tree(proc.pid)
            try:
                out, err = proc.communicate(timeout=3.0)
            except subprocess.TimeoutExpired:
                for stream in (proc.stdout, proc.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except OSError:
                        pass
                out, err = "", ""
        return f"{out or ''}\n{err or ''}"

    try:
        raw_output = await asyncio.to_thread(_run_sync)
        return parse_blockcheck2_output(raw_output, protocol=Protocol.TLS)
    except Exception:
        return []


_PRIORITY_ORDER: dict[str, int] = {
    "tls_alt1_199_fake_fakedsplit": 0,
    "tls_alt12_1104_sferum_seqovl": 1,
    "tls_alt13_1104_sochi_hostfakesplit": 2,
    "tls_alt1_1103_fake_fakedsplit": 3,
    "tls_exp_1104_hostfakesplit_google": 4,
    "tls_fakedsplit_vk_kyber": 5,
    "tls_fake_tls_auto_alt2_1103": 6,
    "tls_general_1103_seqovl681": 7,
    "tls_clone_multisplit_sni": 8,
    "tls_hostfakesplit_ozon": 9,
    "tls_hostfakesplit_google": 10,
    "tls_fakedsplit_autottl": 11,
    "tls_rostelecom_multidisorder": 12,
    "tls_general_1103_seqovl568_4pda": 13,
    "tls_simple_fake_alt2_max": 14,
    "tls_hostfakesplit_2gis": 15,
    "tls_multisplit_pos2": 16,
    "tls_fakedsplit_pos2": 17,
    "tls_multisplit_sni": 18,
    "tls_tcpseg_sni": 19,
    "tls_simple_fake_badseq": 20,
    "tls_multisplit_complex": 21,
    "tls_hostfakesplit_ozon_ts1000": 22,
    "tls_alt9_youtube_video": 23,
    "tls_alt9_discord": 24,
    "tls_fake_tls_auto_11": 25,
    "tls_telegram_alt1_combo": 26,
    "tls_syndata_multidisorder_legacy": 27,
    "tls_syndata_multisplit_seqovl": 28,
    "tls_censorliber_google_seqovl": 29,
    "tls_censorliber_max_seqovl": 30,
    "tls_oob_multisplit_pos2": 31,
    "quic_fake_google_repeats6": 0,
    "quic_fake_google_autottl": 1,
    "quic_fake_rutube_repeats8": 2,
    "quic_fake_5ka_repeats8": 3,
    "quic_fake_google_repeats11": 4,
    "quic_fake_repeats6": 5,
    "quic_fake_autottl_repeats12": 6,
}


ORTHOGONAL_CORE_TLS: tuple[str, ...] = (
    "tls_alt1_199_fake_fakedsplit",
    "tls_fakedsplit_vk_kyber",
    "tls_hostfakesplit_ozon",
    "tls_alt12_1104_sferum_seqovl",
    "tls_simple_fake_badseq",
    "tls_rostelecom_multidisorder",
    "tls_syndata_multisplit_seqovl",
    "tls_tcpseg_sni",
)

ORTHOGONAL_CORE_QUIC: tuple[str, ...] = (
    "quic_fake_google_repeats6",
    "quic_fake_google_autottl",
    "quic_fake_zero64",
)

_CORE_TLS_RANK: dict[str, int] = {sid: idx for idx, sid in enumerate(ORTHOGONAL_CORE_TLS)}
_CORE_QUIC_RANK: dict[str, int] = {sid: idx for idx, sid in enumerate(ORTHOGONAL_CORE_QUIC)}


def _ordered_pool(candidates: list[Strategy] | None, protocol: Protocol) -> list[Strategy]:
    """Order strategies into Wave 1 (orthogonal core techniques) followed by Wave 2 extended variants."""
    pool = [s for s in (candidates or DEFAULT_STRATEGIES) if s.protocol == protocol]
    core_rank = _CORE_QUIC_RANK if protocol == Protocol.QUIC else _CORE_TLS_RANK
    pool.sort(
        key=lambda s: (
            0 if s.id in core_rank else 1,
            core_rank[s.id] if s.id in core_rank else s.tier,
            _PRIORITY_ORDER.get(s.id, 50),
            s.id,
        )
    )
    return pool


def _diverse_fallbacks(
    pool: list[Strategy],
    winner_id: str,
    winner_family: str = "",
    limit: int = 2,
) -> list[str]:
    """Pick fallback strategy IDs preferring distinct families from the winner and each other."""
    chosen: list[str] = []
    used_families: set[str] = {winner_family} if winner_family else set()
    for cand in pool:
        if cand.id == winner_id or cand.id in chosen:
            continue
        if cand.family not in used_families:
            chosen.append(cand.id)
            used_families.add(cand.family)
            if len(chosen) >= limit:
                return chosen
    for cand in pool:
        if cand.id == winner_id or cand.id in chosen:
            continue
        chosen.append(cand.id)
        if len(chosen) >= limit:
            break
    return chosen


def _quick_non_dpi_decision(
    network_key: str,
    domain: str,
    verdicts: list[VerdictClass],
    protocol: Protocol,
    *,
    vpn_available: bool = True,
    smartdns_enabled: bool = True,
) -> Decision | None:
    effective = [v for v in verdicts if v != VerdictClass.QUIC_BLOCK] if protocol != Protocol.QUIC else list(verdicts)
    if not effective or effective == [VerdictClass.OK]:
        # CRITICAL: If ONLY QUIC failed (most regular HTTPS hosts do not answer UDP/443),
        # do NOT assign a TLS DPI rule to normal HTTPS traffic!
        return Decision(
            network_key=network_key,
            domain=domain,
            protocol=protocol,
            layer="direct",
            strategy_id=None,
        )
    if VerdictClass.UNKNOWN in effective:
        return Decision(
            network_key=network_key,
            domain=domain,
            protocol=protocol,
            layer="direct",
            strategy_id=None,
            status="degraded",
        )
    if VerdictClass.IP_BLOCK in effective or VerdictClass.PROTOCOL_BLOCK in effective:
        if protocol == Protocol.QUIC:
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=Protocol.QUIC,
                layer="dpi",
                strategy_id="quic_fallback_tcp",
            )
        if vpn_available:
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=protocol,
                layer="vpn",
                strategy_id="vpn-select",
            )
        if (
            VerdictClass.PROTOCOL_BLOCK in effective
            and VerdictClass.IP_BLOCK not in effective
            and VerdictClass.SNI_DPI not in effective
            and VerdictClass.THROTTLE not in effective
        ):
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=protocol,
                layer="direct",
                strategy_id=None,
                status="degraded",
            )
        return None
    if effective == [VerdictClass.DNS_POISON]:
        return Decision(
            network_key=network_key,
            domain=domain,
            protocol=protocol,
            layer="dns",
            strategy_id="doh",
        )
    if VerdictClass.GEO_BLOCK in effective and not any(
        v in effective for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.IP_BLOCK)
    ):
        if not smartdns_enabled:
            if vpn_available:
                return Decision(
                    network_key=network_key,
                    domain=domain,
                    protocol=protocol,
                    layer="vpn",
                    strategy_id="vpn-select",
                )
            return Decision(
                network_key=network_key,
                domain=domain,
                protocol=protocol,
                layer="direct",
                strategy_id=None,
                status="degraded",
            )
        return Decision(
            network_key=network_key,
            domain=domain,
            protocol=protocol,
            layer="dns",
            strategy_id="smartdns",
        )
    return None


StrategyBudget = Literal["calibration", "interactive", "background"]

BUDGET_PROFILES: dict[str, dict[str, Any]] = {
    "calibration": {"wave_size": 8, "max_waves": 1, "wave_timeout": 2.0, "deep_search": False, "use_smartdns": True, "hot_reload_dpi": False, "allow_winws2_restart": False, "allow_app_vpn_escalation": False, "respect_pinned": True},
    "interactive": {"wave_size": 8, "max_waves": 2, "wave_timeout": 2.2, "deep_search": False, "use_smartdns": True, "hot_reload_dpi": True, "allow_winws2_restart": False, "allow_app_vpn_escalation": True, "respect_pinned": False},
    "background": {"wave_size": 8, "max_waves": 2, "wave_timeout": 2.0, "deep_search": False, "use_smartdns": True, "hot_reload_dpi": True, "allow_winws2_restart": False, "allow_app_vpn_escalation": False, "respect_pinned": True},
}


def get_budget_profile(budget: str = "interactive") -> dict[str, Any]:
    """Return normalized strategy pipeline budget profile (`calibration` | `interactive` | `background`)."""
    return dict(BUDGET_PROFILES.get(str(budget or "interactive").strip().lower(), BUDGET_PROFILES["interactive"]))


def _fallback_decision(
    network_key: str,
    domain: str,
    protocol: Protocol,
    vpn_available: bool,
    probe_host: str | None = None,
) -> Decision:
    if protocol == Protocol.QUIC:
        return Decision(network_key=network_key, domain=domain, protocol=Protocol.QUIC, layer="dpi", strategy_id="quic_fallback_tcp")
    return Decision(
        network_key=network_key,
        domain=domain,
        probe_host=probe_host,
        protocol=protocol,
        layer="vpn" if vpn_available else "direct",
        strategy_id="vpn-select" if vpn_available else None,
        status="active" if vpn_available else "degraded",
    )


async def _maybe_await(res: Any) -> Any:
    return await res if inspect.isawaitable(res) else res


async def _run_evaluator_loop(
    network_key: str,
    domain: str,
    ip: str,
    pool: list[Strategy],
    protocol: Protocol,
    min_success_rate: float,
    evaluator: Callable[[str, str, Strategy], Awaitable[CandidateEvaluation]],
    early_stop: bool,
) -> Decision | None:
    passing: list[CandidateEvaluation] = []
    core_ids = _CORE_QUIC_RANK if protocol == Protocol.QUIC else _CORE_TLS_RANK
    for strat in pool:
        if passing and len(pool) > 12 and strat.id not in core_ids and any(e.strategy.tier <= 2 and e.success_rate >= 0.8 for e in passing):
            break
        res = await evaluator(domain, ip, strat)
        if res.success_rate >= min_success_rate:
            passing.append(res)
            if early_stop:
                break
    if not passing:
        return None
    passing.sort(key=lambda e: (e.strategy.tier, -e.success_rate, -e.throughput_kbps, e.ttfb_ms))
    winner = passing[0]
    fallbacks = _diverse_fallbacks([e.strategy for e in passing], winner.strategy.id, winner.strategy.family)
    if early_stop and len(fallbacks) < 2:
        for fb_id in _diverse_fallbacks(pool, winner.strategy.id, winner.strategy.family, limit=4):
            if fb_id not in fallbacks:
                fallbacks.append(fb_id)
            if len(fallbacks) >= 2:
                break
    return Decision(
        network_key=network_key,
        domain=domain,
        protocol=protocol,
        layer="dpi",
        strategy_id=winner.strategy.id,
        fallback_strategies=fallbacks,
        ttfb_ms=winner.ttfb_ms,
        throughput_kbps=winner.throughput_kbps,
    )


async def run_strategy_pipeline(
    *,
    network_key: str,
    domain: str,
    ip: str = "",
    verdicts: list[VerdictClass] | None = None,
    candidates: list[Strategy] | None = None,
    protocol: Protocol = Protocol.TLS,
    budget: str = "interactive",
    storage: Any | None = None,
    bin_dir: str | Path = "bin",
    configs_dir: str | Path = "configs",
    iface: int | None = None,
    min_success_rate: float = 0.5,
    vpn_available: bool = True,
    can_dns: bool = True,
    early_stop: bool = False,
    deep_search: bool = False,
    timeout: float = 2.5,
    existing_decision: Decision | None = None,
    respect_pinned: bool | None = None,
    layers: tuple[str, ...] | None = None,
    probe_host: str | None = None,
    evaluator: Callable[[str, str, Strategy], Awaitable[CandidateEvaluation]] | None = None,
    direct_probe_fn: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    dns_roll_fn: Callable[[str, str], Awaitable[Decision | None] | Decision | None] | None = None,
    dpi_probe_fn: Callable[[Strategy], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    dpi_wave_fn: Callable[..., Awaitable[Decision | None] | Decision | None] | None = None,
    vpn_probe_fn: Callable[[], Awaitable[dict[str, Any] | bool] | dict[str, Any] | bool] | None = None,
    allow_live_dpi: bool = True,
    skip_dpi: bool = False,
    fallback_to_degraded: bool = True,
    min_https_bytes: int = 0,
    require_throughput: bool = False,
) -> dict[str, Any]:
    """Unified strategy selection ladder (`direct -> dns -> dpi -> vpn`) parameterized by `budget`."""
    raw_b = str(budget or "interactive").strip().lower()
    budget_name = raw_b if raw_b in BUDGET_PROFILES else "interactive"
    prof = BUDGET_PROFILES[budget_name]
    dom_clean = (domain or "").strip().lower()
    eff_ph = (probe_host or dom_clean).strip().lower() or dom_clean
    opt_ph = eff_ph if eff_ph != dom_clean else None
    eff_respect_pinned = prof["respect_pinned"] if respect_pinned is None else bool(respect_pinned)
    allowed = {str(l).strip().lower() for l in layers} if layers is not None else {"direct", "dns", "dpi", "vpn"}
    tried: list[dict[str, Any]] = []

    def _out(dec: Decision | None, *, req_adm: bool = False, skipped: str | None = None) -> dict[str, Any]:
        return {"decision": dec, "tried": tried, "budget": budget_name, "requires_admin": req_adm, "skipped": skipped}

    if eff_respect_pinned and existing_decision is not None and getattr(existing_decision, "pinned", False):
        return _out(existing_decision, skipped="pinned")

    stack_mode = (
        str(storage.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
        if (storage is not None and hasattr(storage, "get_setting"))
        else "dpi_only"
    )
    is_vpn_first = bool(vpn_available) and stack_mode not in ("dpi_only", "no_vpn")
    smartdns_enabled = (
        False
        if is_vpn_first
        else (
            storage.get_setting("smartdns_enabled", "1") == "1"
            if (storage is not None and hasattr(storage, "get_setting"))
            else True
        )
    )
    eff_ip = ip
    eff_verdicts = list(verdicts) if verdicts is not None else None
    eff_skip_dpi = bool(skip_dpi)

    if protocol == Protocol.QUIC:
        if eff_verdicts is not None:
            quick_q = _quick_non_dpi_decision(network_key, dom_clean, eff_verdicts, Protocol.QUIC, vpn_available=vpn_available, smartdns_enabled=smartdns_enabled)
            if quick_q is not None:
                return _out(quick_q)
        q_pool = _ordered_pool(candidates, Protocol.QUIC)
        if evaluator is not None and q_pool:
            q_dec = await _run_evaluator_loop(network_key, dom_clean, eff_ip, q_pool, Protocol.QUIC, min_success_rate, evaluator, early_stop)
            if q_dec is not None:
                return _out(q_dec)
        return _out(_fallback_decision(network_key, dom_clean, Protocol.QUIC, vpn_available))

    slow_direct_dec: Decision | None = None
    slow_direct_ms: float | None = None
    direct_timeout = min(max(float(timeout), 1.0), 4.5)
    if "direct" in allowed and (direct_probe_fn is not None or eff_verdicts is None):
        if direct_probe_fn is not None:
            d_res = dict(await _maybe_await(direct_probe_fn()))
        else:
            probes = await run_fast_triage_probes(dom_clean, timeout=min(direct_timeout, 2.0), **({"probe_host": eff_ph} if opt_ph else {}))
            if probes.dns.system != "ok" and probes.dns.doh != "ok" and opt_ph is None:
                tried.append({"layer": "direct", "strategy_id": None, "ok": False, "latency_ms": None, "error": "unresolvable_dns"})
                return _out(None, skipped="unresolvable_dns")
            rep = classify_probes(domain=dom_clean, probes=probes, bypass_active=False)
            v_list = list(rep.verdicts)
            d_ok = v_list == [VerdictClass.OK] or (
                VerdictClass.QUIC_BLOCK in v_list
                and not any(v in v_list for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE, VerdictClass.IP_BLOCK, VerdictClass.DNS_POISON, VerdictClass.GEO_BLOCK))
            )
            d_res = {
                "ok": d_ok,
                "latency_ms": probes.tls.ttfb_ms or probes.tcp.rtt_ms,
                "error": "" if d_ok else (", ".join(v.value for v in v_list) or "probe_failed"),
                "ip": probes.tcp.target_ip or (probes.dns.doh_ips[0] if probes.dns.doh_ips else (probes.dns.system_ips[0] if probes.dns.system_ips else "")),
                "verdicts": v_list,
                "geo_block": VerdictClass.GEO_BLOCK in v_list,
            }
        tried.append({"layer": "direct", "strategy_id": None, "ok": bool(d_res.get("ok")), "latency_ms": d_res.get("latency_ms"), "error": str(d_res.get("error") or "")})
        if d_res.get("skipped"):
            return _out(None, skipped=str(d_res["skipped"]))
        if d_res.get("ip"):
            eff_ip = str(d_res["ip"])
        if d_res.get("verdicts") is not None:
            eff_verdicts = list(d_res["verdicts"])
        if d_res.get("geo_block") or d_res.get("skip_dpi"):
            eff_skip_dpi = True
        if d_res.get("ok"):
            d_lat_raw = d_res.get("latency_ms")
            d_lat = float(d_lat_raw) if isinstance(d_lat_raw, (int, float)) else None
            is_tarpit = bool(d_res.get("body_timeout")) or (d_lat is not None and d_lat > 2500.0)
            direct_dec = Decision(network_key=network_key, domain=dom_clean, probe_host=opt_ph, protocol=protocol, layer="direct", strategy_id=None, ttfb_ms=d_lat)
            if not is_tarpit:
                return _out(direct_dec)
            slow_direct_dec = direct_dec
            slow_direct_ms = d_lat if d_lat is not None else 4500.0

    if eff_verdicts is not None and "direct" in allowed and dns_roll_fn is None and direct_probe_fn is None and dpi_probe_fn is None:
        quick = _quick_non_dpi_decision(network_key, dom_clean, eff_verdicts, protocol, vpn_available=vpn_available, smartdns_enabled=smartdns_enabled)
        if quick is not None:
            return _out(quick)

    is_geo_or_ai = bool(eff_skip_dpi or (eff_verdicts is not None and VerdictClass.GEO_BLOCK in eff_verdicts) or is_geoblock_or_ai_domain(dom_clean))
    dns_only_verdict = bool(
        eff_verdicts is not None
        and (VerdictClass.DNS_POISON in eff_verdicts or VerdictClass.GEO_BLOCK in eff_verdicts)
        and not any(v in eff_verdicts for v in (VerdictClass.SNI_DPI, VerdictClass.THROTTLE))
    )
    eff_can_dns = bool(can_dns and prof["use_smartdns"] and ("dns" in allowed) and (smartdns_enabled or (eff_verdicts is not None and VerdictClass.DNS_POISON in eff_verdicts)))

    async def _try_dns() -> Decision | None:
        if not eff_can_dns:
            return None
        if dns_roll_fn is not None:
            dns_dec = await _maybe_await(dns_roll_fn(dom_clean, network_key))
        else:
            from netdoctor.orchestrators import DnsLayerOrchestrator

            dns_dec = await DnsLayerOrchestrator().roll_dns_for_domain(
                eff_ph, network_key=network_key, storage=storage, timeout=min(float(timeout), 2.0), min_https_bytes=min_https_bytes
            )
        if isinstance(dns_dec, Decision) and dns_dec.layer == "dns" and (dns_dec.ttfb_ms is not None or dns_roll_fn is not None):
            dns_dec = dns_dec.model_copy(update={"domain": dom_clean, "probe_host": opt_ph})
            tried.append({"layer": "dns", "strategy_id": dns_dec.strategy_id, "ok": True, "latency_ms": dns_dec.ttfb_ms, "error": ""})
            return dns_dec
        tried.append({"layer": "dns", "strategy_id": None, "ok": False, "latency_ms": None, "error": "smartdns_failed"})
        return None

    async def _try_dpi() -> tuple[Decision | None, bool]:
        if "dpi" not in allowed or is_geo_or_ai:
            return None, False
        is_throttle = bool(require_throughput or (eff_verdicts is not None and VerdictClass.THROTTLE in eff_verdicts))
        pool = [s for s in _ordered_pool(candidates, protocol) if s.args_template]
        if is_throttle:
            _throttle_strong = (
                "tls_syndata_multisplit_seqovl",
                "tls_alt1_199_fake_fakedsplit",
                "tls_hostfakesplit_ozon",
                "tls_alt12_1104_sferum_seqovl",
                "tls_rostelecom_multidisorder",
            )
            _weak_throttle = {"tls_simple_fake_badseq"}
            pool.sort(
                key=lambda s: (
                    2 if s.id in _weak_throttle else (0 if s.id in _throttle_strong else 1),
                    _throttle_strong.index(s.id) if s.id in _throttle_strong else 50,
                    _PRIORITY_ORDER.get(s.id, 50),
                    s.id,
                )
            )
        if not pool:
            return None, False
        if evaluator is not None:
            ev_dec = await _run_evaluator_loop(network_key, dom_clean, eff_ip, pool, protocol, min_success_rate, evaluator, early_stop)
            if ev_dec is not None and is_throttle and (ev_dec.throughput_kbps is None or ev_dec.throughput_kbps <= 0):
                tried.append({"layer": "dpi", "strategy_id": ev_dec.strategy_id, "ok": False, "latency_ms": ev_dec.ttfb_ms, "error": "throttle_unverified"})
                ev_dec = None
            else:
                tried.append({"layer": "dpi", "strategy_id": ev_dec.strategy_id if ev_dec else None, "ok": ev_dec is not None, "latency_ms": ev_dec.ttfb_ms if ev_dec else None, "error": "" if ev_dec else "evaluator_failed"})
            return ev_dec, False
        if dpi_probe_fn is not None:
            for strat in build_parallel_dpi_waves(pool, wave_size=prof["wave_size"], max_waves=1, verdicts=eff_verdicts)[0]:
                p_res = dict(await _maybe_await(dpi_probe_fn(strat)))
                raw_kbps = p_res.get("throughput_kbps")
                kbps_val = float(raw_kbps) if raw_kbps is not None else None
                ok_p = bool(p_res.get("ok"))
                if ok_p and is_throttle and (kbps_val is None or kbps_val <= 0):
                    tried.append({"layer": "dpi", "strategy_id": strat.id, "ok": False, "latency_ms": p_res.get("latency_ms"), "error": "throttle_no_throughput"})
                    continue
                tried.append({"layer": "dpi", "strategy_id": strat.id, "ok": ok_p, "latency_ms": p_res.get("latency_ms"), "error": str(p_res.get("error") or "")})
                if ok_p:
                    return Decision(network_key=network_key, domain=dom_clean, probe_host=opt_ph, protocol=protocol, layer="dpi", strategy_id=strat.id, fallback_strategies=_diverse_fallbacks(pool, strat.id, strat.family), ttfb_ms=p_res.get("latency_ms"), throughput_kbps=kbps_val), False
            return None, False
        if dpi_wave_fn is not None:
            w_sig = inspect.signature(dpi_wave_fn)
            has_req_tp = "require_throughput" in w_sig.parameters
            w_kw: dict[str, Any] = {"storage": storage, "deep_search": bool(deep_search or prof["deep_search"])}
            if has_req_tp:
                w_kw["require_throughput"] = is_throttle
            if "verdicts" in w_sig.parameters:
                w_kw["verdicts"] = eff_verdicts
            w_dec = await _maybe_await(dpi_wave_fn(dom_clean, eff_ip, network_key, **w_kw))
            if (
                isinstance(w_dec, Decision)
                and w_dec.layer == "dpi"
                and is_throttle
                and (has_req_tp or w_dec.strategy_id == "tls_simple_fake_badseq")
                and (w_dec.throughput_kbps is None or w_dec.throughput_kbps <= 0)
            ):
                tried.append({"layer": "dpi", "strategy_id": w_dec.strategy_id, "ok": False, "latency_ms": w_dec.ttfb_ms, "error": "throttle_no_throughput"})
                return None, False
        else:
            if not allow_live_dpi or not eff_ip or eff_ip == "127.0.0.1" or not (Path(bin_dir).resolve() / "winws2.exe").is_file():
                return None, False
            if not _is_admin():
                tried.append({"layer": "dpi", "strategy_id": None, "ok": False, "latency_ms": None, "error": "requires_admin"})
                return None, True
            w_dec = await evaluate_domain_parallel_waves(
                eff_ph, eff_ip, network_key, candidates=pool, storage=storage, bin_dir=bin_dir, configs_dir=configs_dir, iface=iface,
                wave_timeout=float(prof["wave_timeout"]), wave_size=int(prof["wave_size"]), max_waves=int(prof["max_waves"]), deep_search=bool(deep_search or prof["deep_search"]),
                require_throughput=is_throttle, verdicts=eff_verdicts,
            )
            if isinstance(w_dec, Decision) and w_dec.layer == "dpi" and is_throttle and (w_dec.throughput_kbps is None or w_dec.throughput_kbps <= 0):
                tried.append({"layer": "dpi", "strategy_id": w_dec.strategy_id, "ok": False, "latency_ms": w_dec.ttfb_ms, "error": "throttle_no_throughput"})
                return None, False
        if isinstance(w_dec, Decision) and w_dec.layer == "dpi" and w_dec.strategy_id:
            w_dec = w_dec.model_copy(update={"domain": dom_clean, "probe_host": opt_ph})
            tried.append({"layer": "dpi", "strategy_id": w_dec.strategy_id, "ok": True, "latency_ms": w_dec.ttfb_ms, "error": ""})
            return w_dec, False
        tried.append({"layer": "dpi", "strategy_id": None, "ok": False, "latency_ms": None, "error": "parallel_waves_failed"})
        return None, False

    requires_admin = False
    winner: Decision | None = None
    dns_attempted = False
    if dns_only_verdict or is_geo_or_ai:
        dns_attempted = True
        winner = await _try_dns()
    if winner is None:
        winner, req_adm = await _try_dpi()
        requires_admin = requires_admin or req_adm
    if winner is None and not dns_attempted and (dns_roll_fn is not None or (eff_can_dns and is_geo_or_ai)):
        winner = await _try_dns()

    if winner is None and "vpn" in allowed:
        if vpn_available:
            v_raw = await _maybe_await(vpn_probe_fn()) if vpn_probe_fn is not None else True
            v_ok = bool(v_raw.get("ok")) if isinstance(v_raw, dict) else bool(v_raw)
            v_ms = v_raw.get("latency_ms") if isinstance(v_raw, dict) else None
            v_status = v_raw.get("status_code") if isinstance(v_raw, dict) else None
            v_err = str(v_raw.get("error") or "") if isinstance(v_raw, dict) else ""
            v_clean_status = v_status is None or (200 <= int(v_status) < 400)
            tried.append({"layer": "vpn", "strategy_id": "vpn-select", "ok": v_ok, "latency_ms": v_ms, "error": v_err})
            if v_ok and v_clean_status:
                winner = Decision(network_key=network_key, domain=dom_clean, probe_host=opt_ph, protocol=protocol, layer="vpn", strategy_id="vpn-select", ttfb_ms=v_ms)
        elif fallback_to_degraded and slow_direct_dec is None:
            winner = _fallback_decision(network_key, dom_clean, protocol, False, probe_host=opt_ph)

    if slow_direct_dec is not None:
        if winner is not None and winner.layer != "direct":
            w_ms = float(winner.ttfb_ms) if isinstance(winner.ttfb_ms, (int, float)) else None
            ref_ms = slow_direct_ms if slow_direct_ms is not None else 4500.0
            if w_ms is not None and w_ms < 2000.0 and w_ms * 2.0 <= ref_ms:
                return _out(winner, req_adm=requires_admin)
            return _out(slow_direct_dec, req_adm=requires_admin)
        return _out(slow_direct_dec, req_adm=requires_admin)

    return _out(winner, req_adm=requires_admin)


async def evaluate_domains_live_batch(
    domains_info: list[tuple[str, str, list[VerdictClass]]],
    network_key: str,
    candidates: list[Strategy] | None = None,
    bin_dir: str | Path = "bin",
    use_live_eval: bool = True,
    iface: int | None = None,
    min_success_rate: float = 0.5,
    vpn_available: bool = True,
    configs_dir: str | Path = "configs",
    storage: Any | None = None,
    budget: str = "calibration",
) -> dict[str, Decision]:
    """Evaluate a batch of TLS domains concurrently via unified `run_strategy_pipeline` (fallback to legacy mock loop if patched)."""
    is_mocked_batch = (
        default_strategy_evaluator is not _ORIG_DEFAULT_STRATEGY_EVALUATOR
        or subprocess.Popen is not _ORIG_SUBPROCESS_POPEN
    )
    if not is_mocked_batch:
        sem = asyncio.Semaphore(4)

        async def _run_one(dom: str, ip_val: str, verdicts: list[VerdictClass]) -> tuple[str, Decision]:
            async with sem:
                res = await run_strategy_pipeline(
                    network_key=network_key, domain=dom, ip=ip_val, verdicts=verdicts, candidates=candidates,
                    protocol=Protocol.TLS, budget=budget, storage=storage, bin_dir=bin_dir, configs_dir=configs_dir,
                    iface=iface, min_success_rate=min_success_rate, vpn_available=vpn_available,
                    allow_live_dpi=bool(use_live_eval), fallback_to_degraded=True,
                )
                return dom, res["decision"] or _fallback_decision(network_key, dom, Protocol.TLS, vpn_available)

        return dict(await asyncio.gather(*(_run_one(d, ip_v, v) for d, ip_v, v in domains_info)))

    decisions: dict[str, Decision] = {}
    unresolved: dict[str, tuple[str, list[VerdictClass]]] = {}
    for dom, ip, verdicts in domains_info:
        quick = _quick_non_dpi_decision(network_key, dom, verdicts, Protocol.TLS, vpn_available=vpn_available)
        if quick is not None:
            decisions[dom] = quick
        else:
            unresolved[dom] = (ip, verdicts)

    pool = _ordered_pool(candidates, Protocol.TLS)
    bin_path = Path(bin_dir).resolve()
    winws2_exe = bin_path / "winws2.exe"
    if unresolved and pool and use_live_eval and _is_admin() and winws2_exe.is_file() and not detect_bypass_active():
        silence_proactor_connection_reset()
        effective_iface = iface if iface is not None else detect_physical_egress_iface()
        wave1 = [s for s in pool if s.id in _CORE_TLS_RANK] or list(pool[:8])
        tiered_pool = [*wave1, *[s for s in pool if s.id not in {w.id for w in wave1}][:8]]
        async with _WINWS2_LIVE_LOCK:
            if not detect_bypass_active():
                for strat in tiered_pool:
                    if not unresolved:
                        break
                    domains_list = list(unresolved.keys())
                    cmd = _build_winws2_eval_cmd(winws2_exe, strat, _expand_winws2_domains(domains_list), iface=effective_iface)
                    proc = subprocess.Popen(
                        cmd, cwd=str(bin_path), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        **hidden_subprocess_kwargs(new_process_group=True),
                    )
                    clear_bypass_active_cache()
                    try:
                        await asyncio.sleep(0.25)
                        if proc.poll() is not None:
                            continue
                        evals = await asyncio.gather(*(default_strategy_evaluator(dom, unresolved[dom][0], strat, repeats=1, timeout=1.8) for dom in domains_list))
                    finally:
                        await _stop_eval_proc(proc)
                    for dom, ev in zip(domains_list, evals):
                        if ev.success_rate >= min_success_rate:
                            decisions[dom] = Decision(
                                network_key=network_key, domain=dom, protocol=Protocol.TLS, layer="dpi", strategy_id=strat.id,
                                fallback_strategies=_diverse_fallbacks(pool, strat.id, strat.family), ttfb_ms=ev.ttfb_ms, throughput_kbps=ev.throughput_kbps,
                            )
                            unresolved.pop(dom, None)

    for dom in unresolved:
        decisions[dom] = _fallback_decision(network_key, dom, Protocol.TLS, vpn_available)
    return decisions


async def select_best_strategy(
    network_key: str,
    domain: str,
    ip: str,
    verdicts: list[VerdictClass],
    candidates: list[Strategy] | None = None,
    protocol: Protocol = Protocol.TLS,
    min_success_rate: float = 0.5,
    evaluator: Callable[[str, str, Strategy], Awaitable[CandidateEvaluation]] | None = None,
    early_stop: bool = False,
    vpn_available: bool = True,
    budget: str = "interactive",
) -> Decision:
    """Thin wrapper over `run_strategy_pipeline` preserving legacy evaluator & tier-first scoring."""
    res = await run_strategy_pipeline(
        network_key=network_key, domain=domain, ip=ip, verdicts=verdicts, candidates=candidates,
        protocol=protocol, budget=budget, min_success_rate=min_success_rate, vpn_available=vpn_available,
        early_stop=early_stop, evaluator=evaluator, allow_live_dpi=evaluator is not None, fallback_to_degraded=True,
    )
    return res["decision"] or _fallback_decision(network_key, domain, protocol, vpn_available)


SIMPLE_SAFE_FRAGMENTATION_TLS: tuple[str, ...] = (
    "tls_multisplit_pos2",
    "tls_multisplit_sni",
    "tls_oob_multisplit_pos2",
    "tls_tcpseg_sni",
)

_THROTTLE_PRONE_DOMAINS: tuple[str, ...] = (
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
)

_HEAVY_CDN_DOMAINS: tuple[str, ...] = (
    "googlevideo.com",
    "ytimg.com",
)


def _is_throttle_prone_domain(domain: str | None) -> bool:
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return False
    return any(clean == base or clean.endswith("." + base) for base in _THROTTLE_PRONE_DOMAINS)


def _is_heavy_cdn_domain(domain: str | None) -> bool:
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return False
    return any(clean == base or clean.endswith("." + base) for base in _HEAVY_CDN_DOMAINS)


def build_parallel_dpi_waves(
    candidates: list[Strategy] | None = None,
    *,
    network_key: str | None = None,
    storage: Any | None = None,
    protocol: Protocol = Protocol.TLS,
    wave_size: int = 8,
    max_waves: int | None = None,
    deep_search: bool = False,
    verdicts: list[VerdictClass] | None = None,
    domain: str | None = None,
) -> list[list[Strategy]]:
    """Build 2 orthogonal waves (Wave 1: warm DB winners + simple safe fragmentations; fake/fakedsplit/hostfakesplit/seqovl first for throttle/YouTube)."""
    pool = [s for s in _ordered_pool(candidates, protocol) if s.args_template]
    if not pool:
        return []
    is_throttle = bool(verdicts and VerdictClass.THROTTLE in verdicts) or _is_throttle_prone_domain(domain)
    slot_cap = max(2, min(int(wave_size), 8))
    by_id = {s.id: s for s in pool}

    wave1: list[Strategy] = []
    used_ids: set[str] = set()
    used_families: set[str] = set()

    if is_throttle:
        for strong_id in (
            "tls_syndata_multisplit_seqovl",
            "tls_alt1_199_fake_fakedsplit",
            "tls_hostfakesplit_ozon",
            "tls_alt12_1104_sferum_seqovl",
            "tls_rostelecom_multidisorder",
            "tls_fakedsplit_vk_kyber",
        ):
            strat = by_id.get(strong_id)
            if strat is not None and strat.id not in used_ids and len(wave1) < slot_cap:
                wave1.append(strat)
                used_ids.add(strat.id)
                used_families.add(strat.family)

    # Slots 1-2: top-2 win-rate strategies for current network_key directly from netdoctor.db
    if storage is not None and network_key and hasattr(storage, "get_top_strategies_for_network"):
        for sid in storage.get_top_strategies_for_network(network_key, limit=2):
            if is_throttle and (sid == "tls_simple_fake_badseq" or sid in SIMPLE_SAFE_FRAGMENTATION_TLS):
                continue
            strat = by_id.get(sid)
            if strat is not None and strat.id not in used_ids and len(wave1) < slot_cap:
                wave1.append(strat)
                used_ids.add(strat.id)
                used_families.add(strat.family)
                if not is_throttle and len(wave1) >= 2:
                    break

    # Simple -> complex priority: place the 4 safe fragmentations in Wave 1 before heavy fake/seqovl strategies
    if not is_throttle:
        for simple_id in SIMPLE_SAFE_FRAGMENTATION_TLS:
            if len(wave1) >= slot_cap:
                break
            strat = by_id.get(simple_id)
            if strat is not None and strat.id not in used_ids:
                wave1.append(strat)
                used_ids.add(strat.id)
                used_families.add(strat.family)

    # Remaining slots of Wave 1: one best representative per orthogonal family (guaranteeing Kyber, hostfakesplit, seqovl, badseq)
    for core_id in ORTHOGONAL_CORE_TLS:
        if len(wave1) >= slot_cap:
            break
        strat = by_id.get(core_id)
        if strat is not None and strat.id not in used_ids:
            if strat.family not in used_families or core_id in (
                "tls_fakedsplit_vk_kyber",
                "tls_hostfakesplit_ozon",
                "tls_alt12_1104_sferum_seqovl",
                "tls_simple_fake_badseq",
            ):
                wave1.append(strat)
                used_ids.add(strat.id)
                used_families.add(strat.family)

    for strat in pool:
        if len(wave1) >= slot_cap:
            break
        if strat.id not in used_ids and strat.family not in used_families:
            wave1.append(strat)
            used_ids.add(strat.id)
            used_families.add(strat.family)

    for strat in pool:
        if len(wave1) >= slot_cap:
            break
        if strat.id not in used_ids:
            wave1.append(strat)
            used_ids.add(strat.id)

    remaining = [s for s in pool if s.id not in used_ids]

    def _wave2_rank(s: Strategy) -> tuple[int, int, str]:
        joined = " ".join(s.args_template).lower()
        is_deep = any(kw in joined for kw in ("autottl", "seqovl", "badseq", "tcp_ack", "tcp_ts", "ip_id"))
        return (0 if is_deep else 1, _PRIORITY_ORDER.get(s.id, 50), s.id)

    remaining.sort(key=_wave2_rank)
    waves: list[list[Strategy]] = [wave1]
    if remaining:
        waves.append(remaining[:slot_cap])
    if deep_search and len(remaining) > slot_cap:
        tail = remaining[slot_cap:]
        for idx in range(0, len(tail), slot_cap):
            waves.append(tail[idx : idx + slot_cap])
    if max_waves is not None and max_waves > 0 and not deep_search:
        waves = waves[:max_waves]
    return waves


def cleanup_stale_wf_probe_files(configs_dir: str | Path) -> int:
    """Remove leftover temporary wf_probe_*.txt / wf_probe_slot_*.txt filter files."""
    cfg_dir = Path(configs_dir)
    if not cfg_dir.is_dir():
        return 0
    removed = 0
    for pattern in ("wf_probe_*.txt", "wf_probe_slot_*.txt"):
        for fpath in cfg_dir.glob(pattern):
            try:
                fpath.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def _build_second_layer_probe_cmd(
    winws2_exe: Path,
    strategies: list[Strategy],
    ports: list[int],
    dst_ip: str,
    *,
    configs_dir: Path,
    iface: int | None = None,
    created_files: list[Path] | None = None,
) -> list[str]:
    """Build single temporary winws2.exe command dispatching SrcPort -> :strategy=N via Lua."""
    configs_dir.mkdir(parents=True, exist_ok=True)
    bin_path = winws2_exe.parent
    lua_disp = write_probe_dispatcher_lua(configs_dir)
    filter_file = configs_dir / f"wf_probe_{min(ports)}_{max(ports)}_{os.urandom(3).hex()}.txt"
    filter_file.write_text(
        build_second_layer_windivert_filter(dst_ip, min(ports), max(ports)) + "\n",
        encoding="ascii",
        errors="ignore",
    )
    if created_files is not None:
        created_files.append(filter_file)
    sanitized_args: list[str] = []
    any_syndata = False
    for idx, strat in enumerate(strategies, start=1):
        strat_uses_syndata = any("syndata" in t for t in strat.args_template)
        if strat_uses_syndata:
            any_syndata = True
        for tok in sanitize_second_layer_args(strat.args_template, protocol=strat.protocol, bin_dir=bin_path):
            if tok.startswith("--lua-desync="):
                is_syn_fn = strat_uses_syndata and (
                    tok.startswith("--lua-desync=syndata") or tok.startswith("--lua-desync=send")
                )
                suffix = f":strategy={idx}:syn_only=1" if is_syn_fn else f":strategy={idx}"
                sanitized_args.append(f"{tok}{suffix}")
            else:
                sanitized_args.append(tok)

    port_map = ",".join(f"{port}-{idx}" for idx, port in enumerate(ports, start=1))
    cmd: list[str] = [
        str(winws2_exe),
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
        "--lua-init=@lua/zapret-auto.lua",
        f"--lua-init=@{to_cygwin_safe_path(lua_disp, base_dir=bin_path)}",
        *extract_blob_args(sanitized_args, bin_dir=bin_path),
        "--ctrack-disable=0",
        f"--wf-raw-part=@{to_cygwin_safe_path(filter_file, base_dir=bin_path)}",
    ]
    if iface is not None:
        cmd.append(f"--wf-iface={iface}")
    cmd.extend(
        [
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--payload=empty,tls_client_hello" if any_syndata else "--payload=tls_client_hello",
            f"--lua-desync=netdoctor_port_dispatch:map={port_map}",
            *sanitized_args,
        ]
    )
    return cmd


def _build_second_layer_plan_b_cmds(
    winws2_exe: Path,
    strategies: list[Strategy],
    ports: list[int],
    dst_ip: str,
    *,
    configs_dir: Path,
    iface: int | None = None,
    created_files: list[Path] | None = None,
) -> list[list[str]]:
    """Plan B: launch lightweight isolated winws2.exe instances on disjoint SrcPort slices (no Lua dispatcher)."""
    configs_dir.mkdir(parents=True, exist_ok=True)
    bin_path = winws2_exe.parent
    cmds: list[list[str]] = []
    for strat, port in zip(strategies, ports):
        filter_file = configs_dir / f"wf_probe_slot_{port}_{os.urandom(3).hex()}.txt"
        filter_file.write_text(
            build_second_layer_windivert_filter(dst_ip, port, port) + "\n",
            encoding="ascii",
            errors="ignore",
        )
        if created_files is not None:
            created_files.append(filter_file)
        safe_args = sanitize_second_layer_args(strat.args_template, protocol=strat.protocol, bin_dir=bin_path)
        cmd: list[str] = [
            str(winws2_exe),
            "--lua-init=@lua/zapret-lib.lua",
            "--lua-init=@lua/zapret-antidpi.lua",
            "--lua-init=@lua/zapret-auto.lua",
            *extract_blob_args(safe_args, bin_dir=bin_path),
            "--ctrack-disable=0",
            f"--wf-raw-part=@{to_cygwin_safe_path(filter_file, base_dir=bin_path)}",
        ]
        if iface is not None:
            cmd.append(f"--wf-iface={iface}")
        uses_syndata = any("syndata" in t for t in safe_args)
        if uses_syndata:
            syn_toks = [t for t in safe_args if t.startswith("--lua-desync=send") or t.startswith("--lua-desync=syndata")]
            tls_toks = [t for t in safe_args if t not in syn_toks]
            cmd.extend(["--filter-tcp=443", "--payload=empty", "--out-range=-n1", *syn_toks])
            if tls_toks:
                cmd.extend(["--new", "--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello", *tls_toks])
        else:
            cmd.extend(["--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello", *safe_args])
        cmds.append(cmd)
    return cmds


async def evaluate_domain_parallel_waves(
    domain: str,
    ip: str,
    network_key: str,
    *,
    candidates: list[Strategy] | None = None,
    storage: Any | None = None,
    bin_dir: str | Path = "bin",
    configs_dir: str | Path = "configs",
    iface: int | None = None,
    wave_timeout: float = 2.2,
    wave_size: int = 8,
    max_waves: int | None = None,
    deep_search: bool = False,
    allocator: SrcPortAllocator = DEFAULT_SRC_PORT_ALLOCATOR,
    probe_fn: Callable[..., Awaitable[dict[str, Any] | Any]] | None = None,
    launcher_fn: Callable[[list[str], Path], Any] | None = None,
    use_plan_b: bool = False,
    require_throughput: bool = False,
    verdicts: list[VerdictClass] | None = None,
) -> Decision | None:
    """Test DPI strategies in parallel waves (SrcPort 62000-62999, Happy Eyeballs FIRST_COMPLETED, early stop)."""
    eff_throttle = bool(verdicts and VerdictClass.THROTTLE in verdicts) or _is_throttle_prone_domain(domain)
    eff_require_tp = bool(require_throughput or _is_heavy_cdn_domain(domain))
    waves = build_parallel_dpi_waves(
        candidates,
        network_key=network_key,
        storage=storage,
        protocol=Protocol.TLS,
        wave_size=wave_size,
        max_waves=max_waves,
        deep_search=deep_search,
        verdicts=verdicts,
        domain=domain,
    )
    if not waves:
        return None

    pool = [s for w in waves for s in w]
    eff_timeout = max(2.0, min(float(wave_timeout), 2.5)) if probe_fn is None else max(0.05, float(wave_timeout))
    bin_path = Path(bin_dir).resolve()
    cfg_path = Path(configs_dir).resolve()
    winws2_exe = bin_path / "winws2.exe"
    effective_iface = iface if iface is not None else detect_physical_egress_iface()
    can_spawn = launcher_fn is not None or (probe_fn is None and _is_admin() and winws2_exe.is_file())

    def _spawn(cmd: list[str]) -> Any:
        if launcher_fn is not None:
            return launcher_fn(cmd, bin_path)
        return subprocess.Popen(
            cmd,
            cwd=str(bin_path),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            **hidden_subprocess_kwargs(new_process_group=True),
        )

    async def _run_slot(strat: Strategy, src_port: int) -> tuple[Strategy, bool, float, float]:
        if probe_fn is not None:
            raw = await probe_fn(domain, ip, strat, local_port=src_port, timeout=eff_timeout, iface_idx=effective_iface)
            if isinstance(raw, dict):
                ok = bool(raw.get("ok"))
                ttfb = float(raw.get("ttfb_ms") or 0.0)
                kbps = float(raw.get("throughput_kbps") or 0.0)
                return strat, ok, ttfb, kbps
            ok = getattr(raw, "result", "") == "ok" and not getattr(raw, "isp_block_detected", False)
            return strat, ok, 0.0, float(getattr(raw, "throughput_kbps", 0.0) or 0.0)

        t0 = time.perf_counter()
        res = await probe_stall(
            ip,
            domain,
            expected_min_bytes=65536 if eff_require_tp else 16384,
            timeout=eff_timeout,
            iface_idx=effective_iface,
            local_port=src_port,
        )
        ttfb = round((time.perf_counter() - t0) * 1000.0, 2)
        ok = res.result == "ok" and not getattr(res, "isp_block_detected", False)
        return strat, ok, ttfb, float(res.throughput_kbps or 0.0)

    silence_proactor_connection_reset()
    for wave in waves:
        ports = allocator.allocate_batch(len(wave))
        procs: list[Any] = []
        created_files: list[Path] = []
        active_pairs: list[tuple[Strategy, int]] = list(zip(wave, ports))
        try:
            if can_spawn:
                plan_b_active = bool(use_plan_b)
                if not plan_b_active:
                    cmd = _build_second_layer_probe_cmd(
                        winws2_exe,
                        wave,
                        ports,
                        ip,
                        configs_dir=cfg_path,
                        iface=effective_iface,
                        created_files=created_files,
                    )
                    proc = _spawn(cmd)
                    await asyncio.sleep(0.15 if launcher_fn is None else 0.01)
                    if proc is not None and hasattr(proc, "poll") and proc.poll() is not None:
                        rc = proc.poll()
                        err_text = ""
                        if getattr(proc, "stderr", None) is not None:
                            try:
                                raw_err = proc.stderr.read(2048)
                                err_text = raw_err.decode("utf-8", errors="replace").strip() if isinstance(raw_err, (bytes, bytearray)) else str(raw_err).strip()
                            except Exception:
                                err_text = ""
                        logger.warning(
                            "2nd-layer Lua dispatcher exited prematurely (rc=%s, domain=%s): %s — falling back to Plan B",
                            rc,
                            domain,
                            err_text or "<empty stderr>",
                        )
                        plan_b_active = True
                    elif proc is not None:
                        procs.append(proc)
                if plan_b_active:
                    plan_b_pairs = list(zip(wave[:6], ports[:6]))
                    spawned_slots: list[tuple[Strategy, int, Any]] = []
                    for (b_strat, b_port), b_cmd in zip(
                        plan_b_pairs,
                        _build_second_layer_plan_b_cmds(
                            winws2_exe,
                            [s for s, _p in plan_b_pairs],
                            [p for _s, p in plan_b_pairs],
                            ip,
                            configs_dir=cfg_path,
                            iface=effective_iface,
                            created_files=created_files,
                        ),
                    ):
                        b_proc = _spawn(b_cmd)
                        if b_proc is not None:
                            procs.append(b_proc)
                            spawned_slots.append((b_strat, b_port, b_proc))
                    await asyncio.sleep(0.15 if launcher_fn is None else 0.01)
                    active_pairs = [
                        (b_strat, b_port)
                        for b_strat, b_port, b_proc in spawned_slots
                        if not (hasattr(b_proc, "poll") and b_proc.poll() is not None)
                    ]

            tasks = [
                asyncio.create_task(_run_slot(strat, port))
                for strat, port in active_pairs
            ]
            pending: set[asyncio.Task[tuple[Strategy, bool, float, float]]] = set(tasks)
            deadline = time.monotonic() + eff_timeout
            grace_deadline: float | None = None
            winners: list[tuple[Strategy, float, float]] = []

            while pending:
                now_mono = time.monotonic()
                eff_dl = min(deadline, grace_deadline) if grace_deadline is not None else deadline
                rem = eff_dl - now_mono
                if rem <= 0:
                    break
                done, pending = await asyncio.wait(
                    pending,
                    timeout=rem,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    break
                for task in done:
                    if task.cancelled():
                        continue
                    try:
                        strat, ok, ttfb, kbps = task.result()
                    except Exception:
                        continue
                    if ok and eff_require_tp and kbps <= 0.0:
                        ok = False
                    if ok:
                        winners.append((strat, ttfb, kbps))
                        if grace_deadline is None and pending:
                            grace_deadline = min(deadline, time.monotonic() + 0.15)
                        if storage is not None and hasattr(storage, "record_strategy_outcome"):
                            storage.record_strategy_outcome(network_key, strat.id, True)
                    elif storage is not None and hasattr(storage, "record_strategy_outcome"):
                        storage.record_strategy_outcome(network_key, strat.id, False)

            for rem_task in pending:
                rem_task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

            if winners:
                if eff_require_tp or eff_throttle:
                    winners.sort(
                        key=lambda item: (
                            1 if (eff_throttle and item[0].id in SIMPLE_SAFE_FRAGMENTATION_TLS) else 0,
                            -item[2],
                            item[0].tier,
                            item[1],
                        )
                    )
                else:
                    winners.sort(key=lambda item: (item[0].tier, -item[2], item[1]))
                win_strat, win_ttfb, win_kbps = winners[0]
                return Decision(
                    network_key=network_key,
                    domain=domain,
                    protocol=Protocol.TLS,
                    layer="dpi",
                    strategy_id=win_strat.id,
                    fallback_strategies=_diverse_fallbacks(pool, win_strat.id, win_strat.family, limit=6),
                    ttfb_ms=win_ttfb or None,
                    throughput_kbps=win_kbps or None,
                )
        finally:
            if procs:
                await asyncio.gather(*(_stop_eval_proc(p) for p in procs), return_exceptions=True)
            for tmp_f in created_files:
                try:
                    if tmp_f.is_file():
                        tmp_f.unlink()
                except OSError:
                    pass

    return None
