"""Bayesian / EWMA StrategyRanker backed by SQLite `strategy_stats`."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

logger = logging.getLogger(__name__)

DECAY = 0.85
EWMA_MAX_WEIGHT = 6.0
PRIOR_ALPHA = 2.0
FAIL_STREAK_COOLDOWN_SEC = 1800.0
FAIL_STREAK_THRESHOLD = 2
_PRIOR_HIGH = 0.60
_PRIOR_LOW = 0.35
_PRIOR_UNLISTED = 0.25
_TTFB_TIE_WEIGHT = 1e-6

_NON_DPI_STAGES: frozenset[str] = frozenset(
    {
        "http_400",
        "http_403",
        "http_404",
        "dns_stub",
        "dns_poison",
        "cert_mismatch",
        "russian_trusted_ca",
        "isp_stub_cert",
        "isp_block",
        "ip_block",
        "syn_timeout",
        "needs_vpn",
    }
)
_NON_DPI_ERROR_MARKERS: tuple[str, ...] = (
    "sslcertverificationerror",
    "certificate_verify_failed",
    "cert_mismatch",
    "russian_trusted_ca",
    "dns_stub",
    "isp_stub_cert",
)


def normalize_ewma_weights(
    ewma_wins: float,
    ewma_fails: float,
    max_weight: float = EWMA_MAX_WEIGHT,
) -> tuple[float, float]:
    """Scale (ewma_wins, ewma_fails) down proportionally when their sum exceeds max_weight."""
    w = max(0.0, float(ewma_wins or 0.0))
    f = max(0.0, float(ewma_fails or 0.0))
    total = w + f
    if total > max_weight:
        scale = max_weight / total
        w *= scale
        f *= scale
    return w, f


def is_non_dpi_failure(*, stage: str | None = None, error: str | None = None) -> bool:
    """Return True for deterministic non-DPI errors that must not penalize a DPI strategy."""
    err_low = str(error or "").lower()
    st = str(stage or "").strip().lower()
    if any(marker in err_low for marker in _NON_DPI_ERROR_MARKERS):
        return True
    if st in _NON_DPI_STAGES:
        return True
    return False


class StrategyRanker:
    """Per-network, per-family EWMA/Bayesian strategy scorer with failure cooldowns."""

    def __init__(self, storage: Any) -> None:
        self.storage = storage

    def record_outcome(
        self,
        network_key: str,
        strategy_family: str,
        strategy_id: str,
        ok: bool,
        ttfb_ms: float | None = None,
        *,
        stage: str | None = None,
        error: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Record a strategy win or failure. Returns False if skipped (e.g. non-DPI error)."""
        nk = str(network_key or "").strip()
        fam = str(strategy_family or "general").strip().lower() or "general"
        sid = str(strategy_id or "").strip()
        if not nk or not sid:
            return False
        if not ok and is_non_dpi_failure(stage=stage, error=error):
            logger.debug("StrategyRanker skipping non-DPI failure (%s/%s): stage=%s error=%s", fam, sid, stage, error)
            return False

        eff_now = time.time() if now is None else float(now)
        ts_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        self.storage.record_strategy_stat_outcome(
            nk,
            fam,
            sid,
            ok=ok,
            ttfb_ms=ttfb_ms,
            now=eff_now,
            ts_iso=ts_iso,
            decay=DECAY,
            fail_streak_threshold=FAIL_STREAK_THRESHOLD,
            fail_streak_cooldown_sec=FAIL_STREAK_COOLDOWN_SEC,
            normalize_weights_fn=normalize_ewma_weights,
        )
        return True

    def _load_stats(self, network_key: str, strategy_family: str) -> dict[str, dict[str, Any]]:
        nk = str(network_key or "").strip()
        fam = str(strategy_family or "general").strip().lower() or "general"
        if not nk:
            return {}
        rows = self.storage.list_strategy_stats_for_family(nk, fam)
        result: dict[str, dict[str, Any]] = {}
        for r in rows:
            ew_w, ew_f = normalize_ewma_weights(r["ewma_wins"], r["ewma_fails"])
            result[str(r["strategy_id"])] = {
                "ewma_wins": ew_w,
                "ewma_fails": ew_f,
                "consecutive_fails": int(r["consecutive_fails"] or 0),
                "ewma_ttfb_ms": (float(r["ewma_ttfb_ms"]) if r["ewma_ttfb_ms"] is not None else None),
                "cooldown_until": float(r["cooldown_until"] or 0.0),
            }
        return result

    def rank_candidates(
        self,
        network_key: str,
        strategy_family: str,
        candidates: Iterable[str],
        prior_order: Sequence[str] = (),
        *,
        now: float | None = None,
    ) -> list[str]:
        """Rank candidate strategy_ids by Bayesian EWMA posterior with cooldown tail-pushing."""
        eff_now = time.time() if now is None else float(now)
        unique_cands: list[str] = []
        seen: set[str] = set()
        for raw in candidates:
            sid = str(raw or "").strip()
            if sid and sid not in seen:
                seen.add(sid)
                unique_cands.append(sid)
        if not unique_cands:
            return []

        clean_prior: list[str] = []
        prior_seen: set[str] = set()
        for raw in prior_order:
            sid = str(raw or "").strip()
            if sid and sid not in prior_seen:
                prior_seen.add(sid)
                clean_prior.append(sid)

        prior_map: dict[str, float] = {}
        n_prior = len(clean_prior)
        if n_prior == 1:
            prior_map[clean_prior[0]] = _PRIOR_HIGH
        elif n_prior > 1:
            step = (_PRIOR_HIGH - _PRIOR_LOW) / float(n_prior - 1)
            for idx, sid in enumerate(clean_prior):
                prior_map[sid] = _PRIOR_HIGH - step * idx

        stats = self._load_stats(network_key, strategy_family)

        scored: list[tuple[int, float, int, str]] = []
        for orig_idx, sid in enumerate(unique_cands):
            prior = prior_map.get(sid, _PRIOR_UNLISTED)
            rec = stats.get(sid)
            if rec is None:
                ewma_wins = 0.0
                ewma_fails = 0.0
                ttfb = None
                cooldown = 0.0
            else:
                ewma_wins = rec["ewma_wins"]
                ewma_fails = rec["ewma_fails"]
                ttfb = rec["ewma_ttfb_ms"]
                cooldown = rec["cooldown_until"]

            score = (ewma_wins + PRIOR_ALPHA * prior) / (ewma_wins + ewma_fails + PRIOR_ALPHA)
            if ttfb is not None:
                score -= min(max(ttfb, 0.0), 5000.0) * _TTFB_TIE_WEIGHT
            in_cooldown = 1 if cooldown > eff_now else 0
            # Sort: not in cooldown first, higher score first, original order tie-break
            scored.append((in_cooldown, -score, orig_idx, sid))

        scored.sort()
        return [item[3] for item in scored]
