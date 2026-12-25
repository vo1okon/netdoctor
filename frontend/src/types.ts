export type StackMode = "hybrid" | "dpi_only";
export type AppRouteMode = "auto" | "direct" | "dpi" | "tcp_vpn" | "vpn";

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

export interface StatusResponse {
  version: string;
  admin: boolean;
  running: boolean;
  stack_mode: StackMode;
  default_policy: {
    action: "vpn" | "direct";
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
  vpn_degraded: boolean;
  vpn_degraded_reason: string;
  vpn_refresh_phase: string;
  dns_alert: string | null;
  pending_changes_count: number;
}

export interface ActionResult {
  ok: boolean;
  message: string;
  data: Record<string, unknown>;
}

export interface DiagnosticCheckItem {
  domain: string;
  label: string;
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
  results: DiagnosticCheckItem[];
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
  requires_admin: boolean;
}

export interface AppGroupItem {
  app_key: string;
  name: string;
  root_name: string;
  root_exe: string;
  running: boolean;
  route_mode: AppRouteMode;
  publisher: string;
  has_raw_sockets: boolean;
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
  alive: boolean;
  clean_egress: boolean;
  active_main: boolean;
  active_ai: boolean;
  subscription_id: string;
  priority: number;
  is_placeholder: boolean;
  ru_tainted: boolean;
}

export interface VpnOverviewResponse {
  subscriptions: VpnSubscriptionItem[];
  nodes: VpnNodeItem[];
  mode: string;
  priority_node: string;
  active_main: string;
  active_ai: string;
  sub_auto_update_enabled: boolean;
  sub_auto_update_hours: number;
}

export interface SettingsResponse {
  expert_mode: boolean;
  auto_start_protection: boolean;
  autostart_enabled: boolean;
  local_country: string;
  direct_country: string | null;
  vpn_sub_auto_update_enabled: boolean;
  vpn_sub_auto_update_hours: number;
  auto_heal_enabled: boolean;
  stack_mode: StackMode;
}

export interface UpdatesInfo {
  ok?: boolean;
  update_available?: boolean;
  current_version?: string;
  latest_version?: string;
  error?: string;
  [key: string]: unknown;
}

export interface ToastMessage {
  id: number;
  level: "info" | "warn" | "error";
  message: string;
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
