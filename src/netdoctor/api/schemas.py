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
    action: Literal["vpn", "dpi", "direct"] = "vpn"
    auto_escalate: bool = True


class TelegramProxyInfo(BaseModel):
    enabled: bool = True
    running: bool = False
    port: int = 10808
    tg_link: str = ""
    https_link: str = ""


class StatusCounts(BaseModel):
    domains: int = 0
    apps: int = 0
    live_sockets: int = 0
    vpn_nodes: int = 0
    subscriptions: int = 0


class TrafficLayers(BaseModel):
    dpi: int = 0
    dns: int = 0
    vpn: int = 0
    ai: int = 0
    direct: int = 0


class TrafficHistoryPoint(BaseModel):
    ts: float = 0.0
    vpn_bps: int = 0
    dpi_bps: int = 0
    direct_bps: int = 0
    dns_bps: int = 0


class TrafficTelemetry(BaseModel):
    up_bps: int = 0
    down_bps: int = 0
    session_up_bytes: int = 0
    session_down_bytes: int = 0
    uptime_sec: int = 0
    started_at: float | None = None
    bypass_vpn_percent: float | None = None
    demoted_count: int = 0
    layers: TrafficLayers = Field(default_factory=TrafficLayers)
    layer_bytes: TrafficLayers = Field(default_factory=TrafficLayers)
    layer_bps: TrafficLayers = Field(default_factory=TrafficLayers)
    traffic_history: list[TrafficHistoryPoint] = Field(default_factory=list)


class PreflightIssue(BaseModel):
    id: str
    severity: str = "warning"
    title: str
    detail: str = ""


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
    traffic: TrafficTelemetry = Field(default_factory=TrafficTelemetry)
    vpn_degraded: bool = False
    vpn_degraded_reason: str = ""
    vpn_refresh_phase: str = "idle"
    dns_alert: str | None = None
    preflight_issues: list[PreflightIssue] = Field(default_factory=list)
    pending_changes_count: int = 0
    restart_required: bool = False
    restart_reason: str | None = None
    active_dpi_strategy: str = ""
    dpi_strategies: DpiStrategiesInfo | None = None
    telegram_proxy: TelegramProxyInfo | None = None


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


class OpenFolderRequest(BaseModel):
    path: str = ""


DomainFixMode = Literal["auto", "dpi", "dns", "vpn", "direct"]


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
    needs_vpn: bool = False
    verdict_reason: str = ""
    requires_admin: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)


class DpiCalibrateTargetResult(BaseModel):
    id: str
    label: str
    host: str
    ok: bool = False
    latency_ms: float | None = None
    status_code: int | None = None
    error: str = ""


class DpiCalibrateResponse(BaseModel):
    ok: bool = False
    network_key: str = ""
    strategy_id: str = ""
    strategy_name: str = ""
    passed: int = 0
    total: int = 0
    elapsed_ms: float = 0.0
    cached: bool = False
    targets: list[DpiCalibrateTargetResult] = Field(default_factory=list)
    message: str = ""


class DpiHealthItem(BaseModel):
    status: Literal["ok", "warn", "fail"] = "fail"
    latency_ms: float | None = None
    detail: str = ""


class DpiHealthCheckResponse(BaseModel):
    ok: bool = False
    elapsed_ms: float = 0.0
    youtube: DpiHealthItem = Field(default_factory=DpiHealthItem)
    discord: DpiHealthItem = Field(default_factory=DpiHealthItem)
    telegram: DpiHealthItem = Field(default_factory=DpiHealthItem)
    smartdns: DpiHealthItem = Field(default_factory=DpiHealthItem)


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
    https_verified: bool = False
    verified_country: str = ""
    http_ttfb_ms: int | None = None
    ru_egress: bool = False
    active_main: bool = False
    active_ai: bool = False
    is_main_selected: bool = False
    is_ai_selected: bool = False
    subscription_id: str = "default"
    priority: int = 100
    is_placeholder: bool = False
    ru_tainted: bool = False
    top5_rank: int | None = None


class VpnOverviewResponse(BaseModel):
    subscriptions: list[VpnSubscriptionItem] = Field(default_factory=list)
    nodes: list[VpnNodeItem] = Field(default_factory=list)
    top5_pool: list[str] = Field(default_factory=list)
    mode: str = "auto"
    priority_node: str = ""
    ai_node: str = ""
    active_main: str = ""
    active_ai: str = ""
    main_is_auto: bool = True
    ai_is_auto: bool = True
    effective_main_node: str = ""
    effective_ai_node: str = ""
    sticky_ip: bool = True
    sub_auto_update_enabled: bool = True
    sub_auto_update_hours: float = 6.0


class VpnStickyIpRequest(BaseModel):
    sticky_ip: bool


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
    windows_autostart: bool = False
    start_minimized: bool = False
    minimize_to_tray: bool = True
    local_country: str = "auto"
    direct_country: str | None = None
    vpn_sub_auto_update_enabled: bool = True
    vpn_sub_auto_update_hours: float = 6.0
    auto_heal_enabled: bool = True
    adblock_dns_enabled: bool = False
    stack_mode: Literal["hybrid", "dpi_only"] = "hybrid"
    tun_stack: Literal["mixed", "gvisor", "system"] = "mixed"
    game_filter: bool = False
    winws2_debug_log: bool = False
    unlocker_guard: bool = True
    unlocker_exclusions: str = ""
    tg_ws_port: int = 10808
    configs_dir: str = ""
    logs_dir: str = ""


class SettingsPatchRequest(BaseModel):
    expert_mode: bool | None = None
    auto_start_protection: bool | None = None
    autostart_enabled: bool | None = None
    windows_autostart: bool | None = None
    start_minimized: bool | None = None
    minimize_to_tray: bool | None = None
    local_country: str | None = None
    vpn_sub_auto_update_enabled: bool | None = None
    vpn_sub_auto_update_hours: float | None = None
    auto_heal_enabled: bool | None = None
    adblock_dns_enabled: bool | None = None
    tun_stack: Literal["mixed", "gvisor", "system"] | None = None
    game_filter: bool | None = None
    winws2_debug_log: bool | None = None
    unlocker_guard: bool | None = None
    unlocker_exclusions: str | None = None
    tg_ws_port: int | None = None


class UpdateApplyRequest(BaseModel):
    download_url: str | None = None
    expected_sha256: str | None = None
    target_version: str | None = None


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
    in_cooldown: bool = False
    cooldown_remaining_sec: int = 0
    updated_at: str = ""


class DpiStrategyOption(BaseModel):
    id: str
    name: str


class DpiStrategiesInfo(BaseModel):
    network_key: str = ""
    default_strategy: str = ""
    by_family: dict[str, str] = Field(default_factory=dict)
    available: list[DpiStrategyOption] = Field(default_factory=list)


class DpiFamilyStrategyPatchRequest(BaseModel):
    family: Literal["video", "discord", "cloudflare", "general"]
    strategy_id: str


class DpiStatsResponse(BaseModel):
    network_key: str = ""
    total_pool_size: int = 0
    tcp_pool_size: int = 0
    tested_count: int = 0
    processes: dict[str, ProcessState] = Field(default_factory=dict)
    items: list[DpiStatItem] = Field(default_factory=list)


DefaultRoute = Literal["vpn", "dpi", "direct"]
AutoEscalateMode = Literal["full", "dpi_only", "off"]
AiRouteMode = Literal["vpn_ai", "vpn_main", "smartdns", "direct"]
GeoServicesMode = Literal["auto_region", "always_vpn", "direct"]
TelegramRouteMode = Literal["ws_proxy", "vpn", "direct"]
QuicPolicyMode = Literal["reject", "allow"]


class RoutingConfigResponse(BaseModel):
    default_route: DefaultRoute = "vpn"
    stack_mode: Literal["hybrid", "dpi_only"] = "hybrid"
    auto_escalate: AutoEscalateMode = "full"
    offload_enabled: bool = True
    ai_route: AiRouteMode = "vpn_ai"
    local_country: str = "auto"
    detected_country: str | None = None
    cdn_games_direct: bool = True
    geo_services_mode: GeoServicesMode = "auto_region"
    telegram_route: TelegramRouteMode = "ws_proxy"
    quic_policy: QuicPolicyMode = "reject"
    dpi_strategies: DpiStrategiesInfo | None = None


class RoutingConfigPatchRequest(BaseModel):
    default_route: DefaultRoute | None = None
    auto_escalate: AutoEscalateMode | None = None
    offload_enabled: bool | None = None
    ai_route: AiRouteMode | None = None
    local_country: str | None = None
    cdn_games_direct: bool | None = None
    geo_services_mode: GeoServicesMode | None = None
    telegram_route: TelegramRouteMode | None = None
    quic_policy: QuicPolicyMode | None = None


SiteDiagnosis = Literal["ok", "stalled", "ip_block", "dpi_rst", "timeout", "geo_403", "dns_poison", "offloaded", "unknown"]


class MonitorSiteItem(BaseModel):
    domain: str
    effective_layer: str = "direct"
    strategy_id: str | None = None
    status: str = "active"
    pinned: bool = False
    ttfb_ms: float | None = None
    consecutive_fails: int = 0
    updated_at: str = ""
    diagnosis: SiteDiagnosis = "ok"
    diagnosis_label: str = "OK"
    block_picture: str = ""
    has_problem: bool = False
    source: str | None = None
    source_label: str | None = None
    vpn_bytes_total: int | None = None
    traffic_bytes: int | None = None
    group_key: str = ""
    group_label: str = ""
    last_seen_at: float | None = None


class MonitorSitesResponse(BaseModel):
    items: list[MonitorSiteItem] = Field(default_factory=list)
    total: int = 0
    available_strategies: list[str] = Field(default_factory=list)


class MonitorSiteUpdateRequest(BaseModel):
    mode: Literal["auto", "direct", "dpi", "dns", "vpn", "ai"]
    strategy_id: str | None = None


class MonitorSiteProbeResponse(BaseModel):
    ok: bool = False
    domain: str
    status_code: int | None = None
    latency_ms: float | None = None
    effective_layer: str = "direct"
    strategy_id: str | None = None
    diagnosis: SiteDiagnosis = "unknown"
    diagnosis_label: str = "Неизвестно"
    error: str = ""


class MonitorSiteAutopickResponse(BaseModel):
    ok: bool = False
    domain: str
    effective_layer: str = "direct"
    strategy_id: str | None = None
    diagnosis: SiteDiagnosis = "unknown"
    diagnosis_label: str = "Неизвестно"
    latency_ms: float | None = None
    message: str = ""
    site: MonitorSiteItem | None = None


class MonitorSitesMaintenanceRequest(BaseModel):
    action: Literal["reset_problematic", "clear_unpinned"]


class MonitorConnectionItem(BaseModel):
    id: str = ""
    process: str = ""
    host: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    network: str = "tcp"
    effective_layer: str = "direct"
    strategy_id: str = ""
    rule: str = ""
    upload_bytes: int = 0
    download_bytes: int = 0
    health: str = ""


class MonitorConnectionsResponse(BaseModel):
    items: list[MonitorConnectionItem] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)


RuleSource = Literal["manual", "autopick", "offload", "auto_demotion", "catalog", "default", "default_dpi"]


class DomainLastCheck(BaseModel):
    ok: bool | None = None
    status_code: int | None = None
    latency_ms: float | None = None
    stage: str = ""
    error: str = ""
    tested_at: str = ""
    diagnosis_label: str = ""


class MonitorSiteDetailsResponse(BaseModel):
    site: MonitorSiteItem
    rule_source: RuleSource = "default"
    rule_source_label: str = "По умолчанию"
    updated_at: str = ""
    strategy_stats: DpiStatItem | None = None
    active_sockets: list[MonitorConnectionItem] = Field(default_factory=list)
    active_sockets_count: int = 0
    active_up_bytes: int = 0
    active_down_bytes: int = 0
    vpn_bytes_total: int | None = None
    last_check: DomainLastCheck | None = None


class MonitorLogLine(BaseModel):
    text: str
    level: Literal["info", "warn", "error"] = "info"


class MonitorLogsResponse(BaseModel):
    source: str
    filename: str
    exists: bool = False
    lines: list[MonitorLogLine] = Field(default_factory=list)


class MonitorLogsDirResponse(BaseModel):
    path: str


DnsSelectionMode = Literal["auto_fast", "auto_adblock", "manual"]


class DnsProviderItem(BaseModel):
    id: str
    name: str
    ip: str = ""
    doh_url: str = ""
    description: str = ""
    category: str = ""
    filtered: bool = False
    is_adblock: bool = False
    tags: list[str] = Field(default_factory=list)
    ping_ms: int | None = None
    alive: bool | None = None
    pool_enabled: bool = True
    builtin: bool = True


class DnsOverviewResponse(BaseModel):
    active_dns_id: str = ""
    active_dns_name: str = ""
    active_dns_ping_ms: int | None = None
    mode: DnsSelectionMode = "auto_fast"
    adblock_enabled: bool = False
    dns_vpn_status: Literal["ok", "inactive"] = "inactive"
    dns_local_status: Literal["ok", "inactive"] = "inactive"
    top_providers: list[DnsProviderItem] = Field(default_factory=list)
    other_providers: list[DnsProviderItem] = Field(default_factory=list)
    custom_doh_url: str = ""
    smartdns_enabled: bool = True
    smartdns_active_in_routing: bool = False
    active_smartdns_id: str = ""
    smartdns_providers: list[DnsProviderItem] = Field(default_factory=list)
    stack_mode: Literal["hybrid", "dpi_only"] = "hybrid"


class DnsConfigPatchRequest(BaseModel):
    mode: Literal["auto_fast", "auto_adblock", "manual", "auto"] | None = None
    dns_id: str | None = None
    adblock: bool | None = None
    custom_doh_url: str | None = None
    smartdns_id: str | None = None
    smartdns_enabled: bool | None = None


class DnsBenchmarkRequest(BaseModel):
    ids: list[str] | None = None


class DnsAutoPickRequest(BaseModel):
    profile: Literal["fast", "adblock"] = "fast"


class DnsAutoPickResponse(BaseModel):
    ok: bool = True
    profile: Literal["fast", "adblock"]
    selected_dns_id: str = ""
    selected_dns_name: str = ""
    selected_ping_ms: int | None = None
    overview: DnsOverviewResponse
