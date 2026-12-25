"""UI-agnostic PolicyEngine unifying routing_policies, service regions, and effective layer resolution."""

from __future__ import annotations

import ctypes
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from netdoctor.core.services import (
    get_service_specs,
    is_service_active_for_country,
)

logger = logging.getLogger(__name__)

VALID_SCOPES: frozenset[str] = frozenset({"domain", "app", "service", "country", "default"})
VALID_ACTIONS: frozenset[str] = frozenset({"auto", "direct", "dpi", "vpn", "ai", "tcp_vpn", "block", "off"})
VALID_SOURCES: frozenset[str] = frozenset({"user", "adaptive", "catalog"})

BROWSER_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "browser.exe",
        "vivaldi.exe",
    }
)


def flush_windows_dns_cache() -> bool:
    """Best-effort OS DNS cache flush via dnsapi.DnsFlushResolverCache (no subprocess)."""
    if sys.platform != "win32":
        return False
    try:
        res = ctypes.windll.dnsapi.DnsFlushResolverCache()
        return bool(res)
    except Exception as exc:
        logger.debug("DnsFlushResolverCache failed: %s", exc)
        return False


def _norm_host(raw: str | None) -> str:
    return str(raw or "").strip().lower().rstrip(".")


def _norm_proc(raw: str | None) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    if not s:
        return ""
    return Path(s).name.strip().lower()


def _domain_matches(domain: str, pattern: str) -> bool:
    d = _norm_host(domain)
    p = _norm_host(pattern)
    if not d or not p:
        return False
    return d == p or d.endswith("." + p)


def _match_dpi_slot(domain: str, active_dpi_routes: Mapping[str, int] | None) -> tuple[str, int] | None:
    if not active_dpi_routes:
        return None
    d = _norm_host(domain)
    if not d:
        return None
    parts = d.split(".")
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        slot = active_dpi_routes.get(cand)
        if slot is not None and int(slot) > 0:
            return cand, int(slot)
    return None


def _action_to_layer(action: str) -> str:
    act = str(action or "").strip().lower()
    if act == "tcp_vpn":
        return "vpn"
    if act in ("direct", "dpi", "vpn", "ai", "block"):
        return act
    return "direct"


@dataclass(frozen=True)
class RoutingPolicy:
    scope: str
    target: str
    action: str
    source: str = "user"
    priority: int = 100
    enabled: bool = True
    meta: dict[str, Any] = field(default_factory=dict)
    id: int | None = None
    updated_at: str = ""

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> RoutingPolicy:
        return cls(
            id=int(row["id"]) if row.get("id") is not None else None,
            scope=str(row["scope"]),
            target=str(row["target"]),
            action=str(row["action"]),
            source=str(row.get("source") or "user"),
            priority=int(row.get("priority") if row.get("priority") is not None else 100),
            enabled=bool(row.get("enabled", True)),
            meta=dict(row.get("meta") or {}),
            updated_at=str(row.get("updated_at") or ""),
        )


@dataclass(frozen=True)
class DefaultPolicy:
    action: str = "vpn"  # "vpn" | "direct"
    auto_escalate: bool = True


@dataclass(frozen=True)
class EffectiveRoute:
    layer: str  # "direct" | "dpi" | "vpn" | "ai" | "block"
    reason: str
    strategy_id: str | None = None
    policy_scope: str = "default"


@dataclass(frozen=True)
class CompiledPolicySnapshot:
    network_key: str
    country_cc: str | None
    user_domains: dict[str, RoutingPolicy]
    user_apps: dict[str, RoutingPolicy]
    user_services: dict[str, RoutingPolicy]
    adaptive_domains: dict[str, RoutingPolicy]
    catalog_services: dict[str, dict[str, Any]]
    country_local_action: str  # "direct" | "vpn" | "off"
    default_policy: DefaultPolicy
    precedence: tuple[str, ...] = (
        "infra",
        "user:domain",
        "user:app",
        "user:service",
        "adaptive",
        "catalog:service",
        "country:local",
        "default",
    )


class PolicyEngine:
    """Single source of truth for routing policies, precedence compilation, and effective layer resolution."""

    def __init__(self, storage: Any, *, auto_migrate: bool = True) -> None:
        self.storage = storage
        if auto_migrate and hasattr(storage, "migrate_legacy_policies_if_empty"):
            storage.migrate_legacy_policies_if_empty()

    def list_policies(
        self,
        *,
        scope: str | None = None,
        source: str | None = None,
        enabled_only: bool = True,
    ) -> list[RoutingPolicy]:
        rows = self.storage.list_routing_policies(scope=scope, source=source, enabled_only=enabled_only)
        return [RoutingPolicy.from_row(r) for r in rows]

    def upsert_policy(
        self,
        scope: str,
        target: str,
        action: str,
        *,
        source: str = "user",
        meta: dict[str, Any] | None = None,
        priority: int = 100,
        enabled: bool = True,
    ) -> RoutingPolicy:
        clean_scope = str(scope or "").strip().lower()
        clean_action = str(action or "").strip().lower()
        clean_source = str(source or "user").strip().lower()
        if clean_scope not in VALID_SCOPES:
            raise ValueError(f"Unsupported policy scope: {scope!r}")
        if clean_action not in VALID_ACTIONS:
            raise ValueError(f"Unsupported policy action: {action!r}")
        if clean_source not in VALID_SOURCES:
            raise ValueError(f"Unsupported policy source: {source!r}")

        clean_target = _norm_proc(target) if clean_scope == "app" else _norm_host(target)
        if not clean_target:
            raise ValueError(f"Empty policy target for scope={clean_scope!r}")

        eff_meta = dict(meta or {})
        if clean_scope == "app" and clean_target in BROWSER_PROCESS_NAMES and "yield_to_domain" not in eff_meta:
            eff_meta["yield_to_domain"] = True

        row = self.storage.upsert_routing_policy(
            clean_scope,
            clean_target,
            clean_action,
            source=clean_source,
            priority=priority,
            enabled=enabled,
            meta=eff_meta,
        )
        if clean_source == "user":
            flush_windows_dns_cache()
        return RoutingPolicy.from_row(row)

    def delete_policy(self, scope: str, target: str, *, source: str = "user") -> bool:
        clean_scope = str(scope or "").strip().lower()
        clean_target = _norm_proc(target) if clean_scope == "app" else _norm_host(target)
        deleted = bool(self.storage.delete_routing_policy(clean_scope, clean_target, source=source))
        if deleted:
            flush_windows_dns_cache()
        return deleted

    def get_default_policy(self) -> DefaultPolicy:
        policies = self.list_policies(scope="default", source="user", enabled_only=True)
        for p in policies:
            if p.target == "*":
                act = p.action if p.action in ("vpn", "dpi", "direct") else "vpn"
                auto_esc = bool(p.meta.get("auto_escalate", True))
                return DefaultPolicy(action=act, auto_escalate=auto_esc)
        raw_mode = str(self.storage.get_setting("stack_mode", "hybrid") or "hybrid").strip().lower()
        return DefaultPolicy(action=("direct" if raw_mode in ("dpi_only", "no_vpn", "direct") else "vpn"), auto_escalate=True)

    def set_default_policy(self, action: str, *, auto_escalate: bool = True) -> DefaultPolicy:
        clean = str(action or "").strip().lower()
        if clean not in ("vpn", "dpi", "direct"):
            raise ValueError(f"Default policy action must be 'vpn', 'dpi', or 'direct', got {action!r}")
        self.upsert_policy(
            "default",
            "*",
            clean,
            source="user",
            meta={"auto_escalate": bool(auto_escalate)},
        )
        return DefaultPolicy(action=clean, auto_escalate=bool(auto_escalate))

    def get_country_local_action(self) -> str:
        policies = self.list_policies(scope="country", source="user", enabled_only=True)
        for p in policies:
            if p.target == "local" and p.action in ("direct", "vpn", "off"):
                return p.action
        raw_setting = str(self.storage.get_setting("local_country", "auto") or "auto").strip().lower()
        if raw_setting == "off":
            return "off"
        return "direct"

    def compile_snapshot(
        self,
        network_key: str,
        country_cc: str | None = None,
        *,
        services_path: str | Path | None = None,
    ) -> CompiledPolicySnapshot:
        all_policies = self.list_policies(enabled_only=True)
        user_domains: dict[str, RoutingPolicy] = {}
        user_apps: dict[str, RoutingPolicy] = {}
        user_services: dict[str, RoutingPolicy] = {}
        adaptive_domains: dict[str, RoutingPolicy] = {}
        country_local_action: str | None = None
        default_policy: DefaultPolicy | None = None

        for p in all_policies:
            if p.source == "user":
                if p.scope == "domain":
                    user_domains[p.target] = p
                elif p.scope == "app":
                    user_apps[p.target] = p
                elif p.scope == "service":
                    user_services[p.target] = p
                elif p.scope == "country" and p.target == "local" and p.action in ("direct", "vpn", "off"):
                    country_local_action = p.action
                elif p.scope == "default" and p.target == "*":
                    act = p.action if p.action in ("vpn", "dpi", "direct") else "vpn"
                    default_policy = DefaultPolicy(action=act, auto_escalate=bool(p.meta.get("auto_escalate", True)))
            elif p.source == "adaptive" and p.scope == "domain":
                adaptive_domains[p.target] = p

        # Include adaptive/offloaded decisions from SQLite if not already present.
        if network_key and hasattr(self.storage, "get_decisions"):
            try:
                for dec in self.storage.get_decisions(network_key, active_only=True):
                    dom = _norm_host(dec.domain)
                    if not dom:
                        continue
                    if getattr(dec, "status", "") == "offloaded" and dom not in adaptive_domains:
                        adaptive_domains[dom] = RoutingPolicy(
                            scope="domain",
                            target=dom,
                            action=_action_to_layer(dec.layer),
                            source="adaptive",
                            meta={"strategy_id": dec.strategy_id},
                        )
                    elif not getattr(dec, "pinned", False) and dec.layer in ("dpi", "vpn", "ai") and dom not in adaptive_domains:
                        adaptive_domains[dom] = RoutingPolicy(
                            scope="domain",
                            target=dom,
                            action=_action_to_layer(dec.layer),
                            source="adaptive",
                            meta={"strategy_id": dec.strategy_id},
                        )
            except Exception as exc:
                logger.debug("Failed to read decisions during compile_snapshot: %s", exc)

        if country_local_action is None:
            raw_cc = str(self.storage.get_setting("local_country", "auto") or "auto").strip().lower()
            country_local_action = "off" if raw_cc == "off" else "direct"
        if default_policy is None:
            default_policy = self.get_default_policy()

        catalog_services: dict[str, dict[str, Any]] = {}
        for spec in get_service_specs(services_path):
            if not is_service_active_for_country(spec, country_cc):
                continue
            action: str | None = None
            if spec.default_layer_vpn_first == "direct":
                action = "direct"
            elif spec.id.startswith("ai_"):
                action = "ai"
            elif spec.archetype == "geo_vpn" or spec.default_layer_vpn_first == "vpn":
                action = "vpn"
            if action is None:
                continue
            catalog_services[spec.id] = {
                "id": spec.id,
                "action": action,
                "domains": (*spec.domains, *spec.companion_domains),
                "regions": spec.regions,
                "archetype": spec.archetype,
            }

        return CompiledPolicySnapshot(
            network_key=network_key,
            country_cc=(str(country_cc).strip().lower() if country_cc else None),
            user_domains=user_domains,
            user_apps=user_apps,
            user_services=user_services,
            adaptive_domains=adaptive_domains,
            catalog_services=catalog_services,
            country_local_action=country_local_action,
            default_policy=default_policy,
        )

    def _match_service_for_domain(self, domain: str, services_path: str | Path | None = None) -> tuple[str | None, Any | None]:
        for spec in get_service_specs(services_path):
            members = (*spec.domains, *spec.companion_domains)
            if any(_domain_matches(domain, m) for m in members):
                return spec.id, spec
        return None, None

    def resolve_effective_route(
        self,
        domain: str,
        process_name: str | None = None,
        active_dpi_routes: Mapping[str, int] | None = None,
        country_cc: str | None = None,
        *,
        network_key: str | None = None,
        singbox_outbound: str | None = None,
        strategy_palette: Mapping[int, str] | None = None,
        services_path: str | Path | None = None,
    ) -> EffectiveRoute:
        """Resolve the honest effective routing layer following strict precedence + DPI slot overlay."""
        dom = _norm_host(domain)
        proc = _norm_proc(process_name)
        dpi_hit = _match_dpi_slot(dom, active_dpi_routes)
        dpi_sid = (
            strategy_palette.get(dpi_hit[1]) if (dpi_hit is not None and strategy_palette) else None
        )

        def _apply_dpi_overlay(route: EffectiveRoute) -> EffectiveRoute:
            if route.layer == "direct" and dpi_hit is not None:
                return EffectiveRoute(
                    layer="dpi",
                    reason="dpi_routes_slot",
                    strategy_id=dpi_sid or route.strategy_id,
                    policy_scope=route.policy_scope,
                )
            return route

        # If caller provides explicit sing-box outbound="direct" and DPI slot covers host, report dpi immediately.
        sb_out = str(singbox_outbound or "").strip().lower()
        if sb_out in ("direct", "direct-out") and dpi_hit is not None:
            return EffectiveRoute(
                layer="dpi",
                reason="dpi_routes_slot",
                strategy_id=dpi_sid,
                policy_scope="dpi_overlay",
            )

        snap = self.compile_snapshot(network_key or "", country_cc=country_cc, services_path=services_path)

        # 1. user:domain (exact then longest suffix match)
        best_dom_pol: RoutingPolicy | None = None
        best_dom_len = -1
        for pat, pol in snap.user_domains.items():
            if _domain_matches(dom, pat) and len(pat) > best_dom_len:
                best_dom_pol = pol
                best_dom_len = len(pat)
        if best_dom_pol is not None and best_dom_pol.action != "auto":
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(best_dom_pol.action),
                    reason=f"user:domain:{best_dom_pol.target}",
                    strategy_id=best_dom_pol.meta.get("strategy_id"),
                    policy_scope="user:domain",
                )
            )

        # 2. user:app (browsers with yield_to_domain=True defer to more specific domain/service rules)
        app_pol = snap.user_apps.get(proc) if proc else None
        app_yields = bool(app_pol.meta.get("yield_to_domain", proc in BROWSER_PROCESS_NAMES)) if app_pol else False
        if app_pol is not None and app_pol.action != "auto" and not app_yields:
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(app_pol.action),
                    reason=f"user:app:{proc}",
                    strategy_id=app_pol.meta.get("strategy_id"),
                    policy_scope="user:app",
                )
            )

        # 3. user:service
        svc_id, _ = self._match_service_for_domain(dom, services_path=services_path) if dom else (None, None)
        if svc_id and svc_id in snap.user_services:
            svc_pol = snap.user_services[svc_id]
            if svc_pol.action != "auto":
                return _apply_dpi_overlay(
                    EffectiveRoute(
                        layer=_action_to_layer(svc_pol.action),
                        reason=f"user:service:{svc_id}",
                        strategy_id=svc_pol.meta.get("strategy_id"),
                        policy_scope="user:service",
                    )
                )

        # 4. adaptive (auto-heal / offloaded)
        best_ad_pol: RoutingPolicy | None = None
        best_ad_len = -1
        for pat, pol in snap.adaptive_domains.items():
            if _domain_matches(dom, pat) and len(pat) > best_ad_len:
                best_ad_pol = pol
                best_ad_len = len(pat)
        if best_ad_pol is not None and best_ad_pol.action != "auto":
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(best_ad_pol.action),
                    reason=f"adaptive:{best_ad_pol.target}",
                    strategy_id=best_ad_pol.meta.get("strategy_id"),
                    policy_scope="adaptive",
                )
            )

        # 5. catalog:service (region-filtered)
        if svc_id and svc_id in snap.catalog_services:
            cat_entry = snap.catalog_services[svc_id]
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(cat_entry["action"]),
                    reason=f"catalog:service:{svc_id}",
                    policy_scope="catalog:service",
                )
            )

        # 6. country:local (cc TLD heuristic when local country policy is active)
        eff_cc = snap.country_cc
        if eff_cc and snap.country_local_action != "off" and dom.endswith(f".{eff_cc}"):
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(snap.country_local_action),
                    reason=f"country:local:{eff_cc}",
                    policy_scope="country:local",
                )
            )

        # 6b. browser user:app fallback if nothing more specific matched
        if app_pol is not None and app_pol.action != "auto" and app_yields:
            return _apply_dpi_overlay(
                EffectiveRoute(
                    layer=_action_to_layer(app_pol.action),
                    reason=f"user:app:{proc}",
                    strategy_id=app_pol.meta.get("strategy_id"),
                    policy_scope="user:app",
                )
            )

        # 7. default (*)
        if sb_out:
            if "ai" in sb_out:
                return EffectiveRoute(layer="ai", reason="singbox_outbound", policy_scope="default")
            if "vpn" in sb_out:
                return EffectiveRoute(layer="vpn", reason="singbox_outbound", policy_scope="default")
            if "block" in sb_out or "reject" in sb_out:
                return EffectiveRoute(layer="block", reason="singbox_outbound", policy_scope="default")
            if "direct" in sb_out:
                return _apply_dpi_overlay(
                    EffectiveRoute(layer="direct", reason="singbox_outbound", policy_scope="default")
                )

        return _apply_dpi_overlay(
            EffectiveRoute(
                layer=_action_to_layer(snap.default_policy.action),
                reason="default:*",
                policy_scope="default",
            )
        )
