"""Pydantic v2 schemas for Netdoctor UI v2 REST/WS API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ProcessState(BaseModel):
    running: bool = False
    pid: int | None = None
    memory_mb: float | None = None
    uptime_sec: float | None = None
    detail: str = ""


class VpnNodeBrief(BaseModel):
    tag: str
    display_name: str = ""
    region: str = "other"
    ping_ms: float | None = None
    clean_egress: bool = False
    alive: bool = False


class DefaultPolicyInfo(BaseModel):
    action: Literal["vpn", "direct"] = "vpn"
    auto_escalate: bool = True


class StatusCounts(BaseModel):
    domains: int = 0
    apps: int = 0
    live_sockets: int = 0
    vpn_nodes: int = 0
    subscriptions: int = 0


class StatusResponse(BaseModel):
    version: str
    admin: bool
    running: bool
    stack_mode: Literal["hybrid", "dpi_only"] = "hybrid"
    default_policy: DefaultPolicyInfo = Field(default_factory=DefaultPolicyInfo)
    expert_mode: bool = False
    direct_country: str | None = None
    local_country_setting: str = "auto"
    network_key: str = ""
    network_isp: str = ""
    network_asn: int = 0
    processes: dict[str, ProcessState] = Field(default_factory=dict)
    active_main_node: VpnNodeBrief | None = None
    active_ai_node: VpnNodeBrief | None = None
    counts: StatusCounts = Field(default_factory=StatusCounts)
    vpn_degraded: bool = False
    vpn_degraded_reason: str = ""
    vpn_refresh_phase: str = "idle"
    dns_alert: str | None = None
    pending_changes_count: int = 0


class ActionResult(BaseModel):
    ok: bool = True
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


class StackModeRequest(BaseModel):
    mode: Literal["hybrid", "dpi_only"]


class DiagnosticCheckItem(BaseModel):
    domain: str
    label: str = ""
    service_group: str = ""
    ok: bool = False
    layer: str = ""
    strategy_id: str = ""
    latency_ms: float | None = None
    error: str = ""
    status_code: int | None = None


class DiagnosticCheckResponse(BaseModel):
    ok: bool = True
    passed: int = 0
    total: int = 0
    success_rate: float = 0.0
    checked_at: str | None = None
    results: list[DiagnosticCheckItem] = Field(default_factory=list)


class DiagnosticBundleRequest(BaseModel):
    comment: str = ""


class DiagnosticBundleResponse(BaseModel):
    ok: bool = True
    path: str
    filename: str
    folder: str


DomainFixMode = Literal["auto", "dpi", "vpn", "direct"]


class DomainFixRequest(BaseModel):
    domain: str = Field(..., min_length=1)
    mode: DomainFixMode = "auto"


class UserDomainRuleItem(BaseModel):
    domain: str
    action: str
    updated_at: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class DomainFixResponse(BaseModel):
    ok: bool = False
    domain: str
    layer: str | None = None
    strategy_id: str | None = None
    latency_ms: float | None = None
    detail: str = ""
    requires_admin: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)


ApiAppRouteMode = Literal["auto", "direct", "dpi", "tcp_vpn", "vpn"]
AnyAppRouteMode = Literal["auto", "direct", "dpi", "tcp_vpn", "vpn", "direct_dpi", "tcp_vpn_udp_direct"]


class AppGroupItem(BaseModel):
    app_key: str
    name: str
    display_name: str = ""
    root_name: str
    root_exe: str
    running: bool = False
    route_mode: ApiAppRouteMode = "auto"
    publisher: str = ""
    has_raw_sockets: bool = False
    has_icon: bool = False
    is_system: bool = False
    domains: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)


class AppRouteUpdateRequest(BaseModel):
    mode: AnyAppRouteMode


class AppCustomAddRequest(BaseModel):
    exe_path: str = Field(..., min_length=1)
    mode: AnyAppRouteMode = "vpn"


class VpnSubscriptionItem(BaseModel):
    id: str
    name: str
    url_or_uri: str = ""
    updated_at: str = ""
    last_status: str = ""
    nodes_count: int = 0


class VpnNodeItem(BaseModel):
    tag: str
    display_name: str = ""
    protocol: str = ""
    region: str = "other"
    ping_ms: float | None = None
    ewma_rtt_ms: float | None = None
    tcp_ping_ms: float | None = None
    alive: bool = False
    status: Literal["alive", "unknown", "quarantined", "dead"] = "unknown"
    cb_state: str = "closed"
    protocol_ok: bool = True
    consecutive_fails: int = 0
    last_error: str = ""
    quarantined: bool = False
    tunnel_verified: bool = False
    clean_egress: bool = False
    active_main: bool = False
    active_ai: bool = False
    is_main_selected: bool = False
    is_ai_selected: bool = False
    subscription_id: str = "default"
    priority: int = 100
    is_placeholder: bool = False
    ru_tainted: bool = False


class VpnOverviewResponse(BaseModel):
    subscriptions: list[VpnSubscriptionItem] = Field(default_factory=list)
    nodes: list[VpnNodeItem] = Field(default_factory=list)
    mode: str = "auto"
    priority_node: str = ""
    ai_node: str = ""
    active_main: str = ""
    active_ai: str = ""
    main_is_auto: bool = True
    ai_is_auto: bool = True
    effective_main_node: str = ""
    effective_ai_node: str = ""
    sub_auto_update_enabled: bool = True
    sub_auto_update_hours: float = 6.0


class VpnSubscriptionCreateRequest(BaseModel):
    url: str = Field(..., min_length=1)
    name: str = ""


class VpnSelectRequest(BaseModel):
    target: Literal["main", "ai"]
    node_tag: str | None = None


class VpnAutoPickRequest(BaseModel):
    target: Literal["main", "ai"]


class VpnTestRequest(BaseModel):
    node_tag: str | None = None
    reset_quarantine: bool = False


class VpnQuarantineResetRequest(BaseModel):
    node_tag: str | None = None


class SettingsResponse(BaseModel):
    expert_mode: bool = False
    auto_start_protection: bool = False
    autostart_enabled: bool = False
    local_country: str = "auto"
    direct_country: str | None = None
    vpn_sub_auto_update_enabled: bool = True
    vpn_sub_auto_update_hours: float = 6.0
    auto_heal_enabled: bool = True
    stack_mode: Literal["hybrid", "dpi_only"] = "hybrid"


class SettingsPatchRequest(BaseModel):
    expert_mode: bool | None = None
    auto_start_protection: bool | None = None
    autostart_enabled: bool | None = None
    local_country: str | None = None
    vpn_sub_auto_update_enabled: bool | None = None
    vpn_sub_auto_update_hours: float | None = None
    auto_heal_enabled: bool | None = None


class PolicyItem(BaseModel):
    id: int | None = None
    scope: str
    target: str
    action: str
    source: str = "user"
    priority: int = 100
    enabled: bool = True
    meta: dict[str, Any] = Field(default_factory=dict)
    updated_at: str = ""


class PolicyUpsertRequest(BaseModel):
    scope: str
    target: str
    action: str
    source: str = "user"
    priority: int = 100
    enabled: bool = True
    meta: dict[str, Any] = Field(default_factory=dict)


class PolicyDeleteRequest(BaseModel):
    scope: str
    target: str
    source: str = "user"


class DpiStatItem(BaseModel):
    network_key: str
    strategy_family: str
    strategy_id: str
    ewma_wins: float = 0.0
    ewma_fails: float = 0.0
    win_rate: float = 0.0
    consecutive_fails: int = 0
    ewma_ttfb_ms: float | None = None
    cooldown_until: float = 0.0
    updated_at: str = ""
