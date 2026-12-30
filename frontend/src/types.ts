export type StackMode = "hybrid" | "dpi_only";
export type AppRouteMode = "auto" | "direct" | "dpi" | "tcp_vpn" | "vpn";
export type DomainFixMode = "auto" | "dpi" | "dns" | "vpn" | "direct";

export interface ProcessState {
  running: boolean;
  pid: number | null;
  memory_mb: number | null;
  uptime_sec: number | null;
  detail: string;
}

export interface VpnNodeBrief {
  tag: string;
  display_name: string;
  region: string;
  ping_ms: number | null;
  clean_egress: boolean;
  alive: boolean;
}

export interface TrafficLayers {
  dpi: number;
  dns?: number;
  vpn: number;
  ai: number;
  direct: number;
}

export interface TrafficHistoryPoint {
  ts: number;
  vpn_bps: number;
  dpi_bps: number;
  direct_bps: number;
  dns_bps: number;
}

export interface TrafficTelemetry {
  up_bps: number;
  down_bps: number;
  session_up_bytes: number;
  session_down_bytes: number;
  uptime_sec: number;
  started_at?: number | null;
  bypass_vpn_percent?: number | null;
  demoted_count?: number;
  layers: TrafficLayers;
  layer_bytes?: TrafficLayers;
  layer_bps?: TrafficLayers;
  traffic_history?: TrafficHistoryPoint[];
}

export interface TelegramProxyInfo {
  enabled: boolean;
  running: boolean;
  port: number;
  tg_link: string;
  https_link: string;
}

export interface PreflightIssue {
  id: string;
  severity: string;
  title: string;
  detail: string;
}

export interface StatusResponse {
  version: string;
  admin: boolean;
  running: boolean;
  stack_mode: StackMode;
  default_policy: {
    action: "vpn" | "dpi" | "direct";
    auto_escalate: boolean;
  };
  expert_mode: boolean;
  direct_country: string | null;
  local_country_setting: string;
  network_key: string;
  network_isp: string;
  network_asn: number;
  processes: Record<string, ProcessState>;
  active_main_node: VpnNodeBrief | null;
  active_ai_node: VpnNodeBrief | null;
  counts: {
    domains: number;
    apps: number;
    live_sockets: number;
    vpn_nodes: number;
    subscriptions: number;
  };
  traffic?: TrafficTelemetry;
  vpn_degraded: boolean;
  vpn_degraded_reason: string;
  vpn_refresh_phase: string;
  dns_alert: string | null;
  preflight_issues?: PreflightIssue[];
  pending_changes_count: number;
  restart_required: boolean;
  restart_reason: string | null;
  active_dpi_strategy?: string;
  dpi_strategies?: DpiStrategiesInfo | null;
  telegram_proxy?: TelegramProxyInfo | null;
}

export type DpiStrategyFamily = "video" | "discord" | "cloudflare" | "general";

export interface DpiStrategyOption {
  id: string;
  name: string;
}

export interface DpiStrategiesInfo {
  network_key: string;
  default_strategy: string;
  by_family: Partial<Record<DpiStrategyFamily, string>>;
  available: DpiStrategyOption[];
}

export interface ActionResult {
  ok: boolean;
  message: string;
  data: Record<string, unknown>;
}

export interface DiagnosticCheckItem {
  domain: string;
  label: string;
  service_group?: string;
  ok: boolean;
  layer: string;
  strategy_id: string;
  latency_ms: number | null;
  error: string;
  status_code: number | null;
}

export interface DiagnosticCheckResponse {
  ok: boolean;
  passed: number;
  total: number;
  success_rate: number;
  checked_at?: string | null;
  results: DiagnosticCheckItem[];
}

export interface UserDomainRuleItem {
  domain: string;
  action: string;
  updated_at: string;
  meta: Record<string, unknown>;
}

export interface DiagnosticBundleResponse {
  ok: boolean;
  path: string;
  filename: string;
  folder: string;
}

export interface DomainFixResponse {
  ok: boolean;
  domain: string;
  layer: string | null;
  strategy_id: string | null;
  latency_ms: number | null;
  detail: string;
  needs_vpn?: boolean;
  verdict_reason?: string;
  requires_admin: boolean;
}

export interface DpiCalibrateTargetResult {
  id: string;
  label: string;
  host: string;
  ok: boolean;
  latency_ms: number | null;
  status_code: number | null;
  error: string;
}

export interface DpiCalibrateResponse {
  ok: boolean;
  network_key: string;
  strategy_id: string;
  strategy_name: string;
  passed: number;
  total: number;
  elapsed_ms: number;
  cached: boolean;
  targets: DpiCalibrateTargetResult[];
  message: string;
}

export interface DpiHealthItem {
  status: "ok" | "warn" | "fail";
  latency_ms: number | null;
  detail: string;
}

export interface DpiHealthCheckResponse {
  ok: boolean;
  elapsed_ms: number;
  youtube: DpiHealthItem;
  discord: DpiHealthItem;
  telegram: DpiHealthItem;
  smartdns: DpiHealthItem;
}

export interface AppGroupItem {
  app_key: string;
  name: string;
  display_name?: string;
  root_name: string;
  root_exe: string;
  running: boolean;
  route_mode: AppRouteMode;
  publisher: string;
  has_raw_sockets: boolean;
  has_icon?: boolean;
  is_system?: boolean;
  domains: string[];
  processes: string[];
}

export interface VpnSubscriptionItem {
  id: string;
  name: string;
  url_or_uri: string;
  updated_at: string;
  last_status: string;
  nodes_count: number;
}

export interface VpnNodeItem {
  tag: string;
  display_name: string;
  protocol: string;
  region: string;
  ping_ms: number | null;
  ewma_rtt_ms?: number | null;
  tcp_ping_ms?: number | null;
  alive: boolean;
  status: "alive" | "unknown" | "quarantined" | "dead";
  cb_state?: string;
  protocol_ok?: boolean;
  consecutive_fails?: number;
  last_error?: string;
  quarantined: boolean;
  tunnel_verified?: boolean;
  clean_egress: boolean;
  https_verified?: boolean;
  verified_country?: string;
  http_ttfb_ms?: number | null;
  ru_egress?: boolean;
  active_main: boolean;
  active_ai: boolean;
  is_main_selected: boolean;
  is_ai_selected: boolean;
  subscription_id: string;
  priority: number;
  is_placeholder: boolean;
  ru_tainted: boolean;
  top5_rank?: number | null;
}

export interface VpnOverviewResponse {
  subscriptions: VpnSubscriptionItem[];
  nodes: VpnNodeItem[];
  top5_pool?: string[];
  mode: string;
  priority_node: string;
  ai_node: string;
  active_main: string;
  active_ai: string;
  main_is_auto: boolean;
  ai_is_auto: boolean;
  effective_main_node: string;
  effective_ai_node: string;
  sticky_ip?: boolean;
  sub_auto_update_enabled: boolean;
  sub_auto_update_hours: number;
}

export interface SettingsResponse {
  expert_mode: boolean;
  auto_start_protection: boolean;
  autostart_enabled: boolean;
  windows_autostart: boolean;
  start_minimized: boolean;
  minimize_to_tray: boolean;
  local_country: string;
  direct_country: string | null;
  vpn_sub_auto_update_enabled: boolean;
  vpn_sub_auto_update_hours: number;
  auto_heal_enabled: boolean;
  adblock_dns_enabled: boolean;
  stack_mode: StackMode;
  tun_stack: "mixed" | "gvisor" | "system";
  game_filter: boolean;
  winws2_debug_log: boolean;
  unlocker_guard: boolean;
  unlocker_exclusions: string;
  tg_ws_port: number;
  configs_dir: string;
  logs_dir: string;
}

export interface UpdatesInfo {
  ok?: boolean;
  update_available?: boolean;
  current_version?: string;
  latest_version?: string;
  download_url?: string;
  expected_sha256?: string;
  sha256?: string;
  error?: string;
  [key: string]: unknown;
}

export interface ToastMessage {
  id: number;
  level: "info" | "warn" | "error";
  message: string;
}

export type DefaultRoute = "vpn" | "dpi" | "direct";
export type AutoEscalateMode = "full" | "dpi_only" | "off";
export type AiRouteMode = "vpn_ai" | "vpn_main" | "smartdns" | "direct";
export type GeoServicesMode = "auto_region" | "always_vpn" | "direct";
export type TelegramRouteMode = "ws_proxy" | "vpn" | "direct";
export type QuicPolicyMode = "reject" | "allow";

export interface RoutingConfigResponse {
  default_route: DefaultRoute;
  stack_mode: StackMode;
  auto_escalate: AutoEscalateMode;
  offload_enabled: boolean;
  ai_route: AiRouteMode;
  local_country: string;
  detected_country: string | null;
  cdn_games_direct: boolean;
  geo_services_mode: GeoServicesMode;
  telegram_route: TelegramRouteMode;
  quic_policy: QuicPolicyMode;
  dpi_strategies?: DpiStrategiesInfo | null;
}

export type RoutingConfigPatch = Partial<Omit<RoutingConfigResponse, "stack_mode" | "detected_country" | "dpi_strategies">>;

export interface PolicyItem {
  id?: number | null;
  scope: string;
  target: string;
  action: string;
  source: string;
  priority: number;
  enabled: boolean;
  meta: Record<string, unknown>;
  updated_at: string;
}

export interface PolicyUpsertRequest {
  scope: string;
  target: string;
  action: string;
  source?: string;
  priority?: number;
  enabled?: boolean;
  meta?: Record<string, unknown>;
}

export type SiteDiagnosis =
  | "ok"
  | "stalled"
  | "ip_block"
  | "dpi_rst"
  | "timeout"
  | "geo_403"
  | "needs_vpn"
  | "dns_poison"
  | "offloaded"
  | "unknown";

export interface MonitorSiteItem {
  domain: string;
  effective_layer: string;
  strategy_id: string | null;
  status: string;
  pinned: boolean;
  ttfb_ms: number | null;
  consecutive_fails: number;
  updated_at: string;
  diagnosis: SiteDiagnosis;
  diagnosis_label: string;
  block_picture?: string;
  has_problem: boolean;
  source?: string | null;
  source_label?: string | null;
  vpn_bytes_total?: number | null;
  traffic_bytes?: number | null;
  group_key?: string;
  group_label?: string;
  last_seen_at?: number | null;
}

export type MonitorSitesSort = "recent" | "traffic" | "name";
export type MonitorSitesView = "grouped" | "flat";

export interface MonitorSiteProbeResponse {
  ok: boolean;
  domain: string;
  status_code: number | null;
  latency_ms: number | null;
  effective_layer: string;
  strategy_id: string | null;
  diagnosis: SiteDiagnosis;
  diagnosis_label: string;
  error: string;
}

export interface MonitorSiteAutopickResponse {
  ok: boolean;
  domain: string;
  effective_layer: string;
  strategy_id: string | null;
  diagnosis: SiteDiagnosis;
  diagnosis_label: string;
  latency_ms: number | null;
  message: string;
  site: MonitorSiteItem | null;
}

export interface MonitorSitesResponse {
  items: MonitorSiteItem[];
  total: number;
  available_strategies: string[];
}

export interface MonitorConnectionItem {
  id: string;
  process: string;
  host: string;
  dst_ip: string;
  dst_port: number;
  network: string;
  effective_layer: string;
  strategy_id: string;
  rule: string;
  upload_bytes: number;
  download_bytes: number;
  health: string;
}

export interface MonitorConnectionsResponse {
  items: MonitorConnectionItem[];
  processes: string[];
}

export type RuleSource = "manual" | "autopick" | "offload" | "auto_demotion" | "catalog" | "default" | "default_dpi";

export interface DomainLastCheck {
  ok: boolean | null;
  status_code: number | null;
  latency_ms: number | null;
  stage: string;
  error: string;
  tested_at: string;
  diagnosis_label: string;
}

export interface MonitorSiteDetailsResponse {
  site: MonitorSiteItem;
  rule_source: RuleSource;
  rule_source_label: string;
  updated_at: string;
  strategy_stats: DpiStatItem | null;
  active_sockets: MonitorConnectionItem[];
  active_sockets_count: number;
  active_up_bytes: number;
  active_down_bytes: number;
  vpn_bytes_total?: number | null;
  last_check: DomainLastCheck | null;
}

export interface MonitorLogLine {
  text: string;
  level: "info" | "warn" | "error";
}

export interface MonitorLogsResponse {
  source: string;
  filename: string;
  exists: boolean;
  lines: MonitorLogLine[];
}

export interface MonitorLogsDirResponse {
  path: string;
}

export type DnsSelectionMode = "auto_fast" | "auto_adblock" | "manual";

export interface DnsProviderItem {
  id: string;
  name: string;
  ip: string;
  doh_url: string;
  description: string;
  category: string;
  filtered: boolean;
  is_adblock: boolean;
  tags: string[];
  ping_ms: number | null;
  alive: boolean | null;
  pool_enabled: boolean;
  builtin: boolean;
}

export interface DnsOverviewResponse {
  active_dns_id: string;
  active_dns_name: string;
  active_dns_ping_ms: number | null;
  mode: DnsSelectionMode;
  adblock_enabled: boolean;
  dns_vpn_status: "ok" | "inactive";
  dns_local_status: "ok" | "inactive";
  top_providers: DnsProviderItem[];
  other_providers: DnsProviderItem[];
  custom_doh_url: string;
  smartdns_enabled: boolean;
  smartdns_active_in_routing: boolean;
  active_smartdns_id: string;
  smartdns_providers: DnsProviderItem[];
  stack_mode: StackMode;
}

export interface DnsConfigPatch {
  mode?: DnsSelectionMode | "auto";
  dns_id?: string;
  adblock?: boolean;
  custom_doh_url?: string;
  smartdns_id?: string;
  smartdns_enabled?: boolean;
}

export interface DnsAutoPickResponse {
  ok: boolean;
  profile: "fast" | "adblock";
  selected_dns_id: string;
  selected_dns_name: string;
  selected_ping_ms: number | null;
  overview: DnsOverviewResponse;
}

export interface DpiStatItem {
  network_key: string;
  strategy_family: string;
  strategy_id: string;
  ewma_wins: number;
  ewma_fails: number;
  win_rate: number;
  consecutive_fails: number;
  ewma_ttfb_ms: number | null;
  cooldown_until: number;
  in_cooldown: boolean;
  cooldown_remaining_sec: number;
  updated_at: string;
}

export interface DpiStatsResponse {
  network_key: string;
  total_pool_size?: number;
  tcp_pool_size?: number;
  tested_count?: number;
  processes: Record<string, ProcessState>;
  items: DpiStatItem[];
}

export type NavTab =
  | "home"
  | "apps"
  | "vpn"
  | "settings"
  | "routing"
  | "monitor"
  | "dns_dpi";

declare global {
  interface Window {
    pywebview?: {
      api?: {
        pick_executable?: () => Promise<string | null>;
        reveal_path?: (path: string) => Promise<boolean>;
      };
    };
  }
}
