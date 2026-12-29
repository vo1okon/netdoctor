import type {
  ActionResult,
  AppGroupItem,
  AppRouteMode,
  DiagnosticBundleResponse,
  DiagnosticCheckResponse,
  DnsAutoPickResponse,
  DnsConfigPatch,
  DnsOverviewResponse,
  DomainFixMode,
  DomainFixResponse,
  DpiCalibrateResponse,
  DpiHealthCheckResponse,
  DpiStrategiesInfo,
  DpiStrategyFamily,
  DpiStatsResponse,
  MonitorConnectionsResponse,
  MonitorLogsDirResponse,
  MonitorLogsResponse,
  MonitorSiteAutopickResponse,
  MonitorSiteDetailsResponse,
  MonitorSiteProbeResponse,
  MonitorSitesResponse,
  PolicyItem,
  PolicyUpsertRequest,
  RoutingConfigPatch,
  RoutingConfigResponse,
  SettingsResponse,
  StackMode,
  StatusResponse,
  TelegramProxyInfo,
  UpdatesInfo,
  UserDomainRuleItem,
  VpnOverviewResponse,
} from "../types";

const params = new URLSearchParams(window.location.search);

function readMetaToken(): string {
  const el = document.querySelector<HTMLMetaElement>('meta[name="nd-token"]');
  return el?.content?.trim() || "";
}

export function getApiToken(): string {
  return params.get("token")?.trim() || readMetaToken();
}

export function getApiBaseUrl(): string {
  const fromQuery = params.get("api")?.trim();
  if (fromQuery) return fromQuery.replace(/\/+$/, "");
  return window.location.origin;
}

export function getWsUrl(): string {
  const base = getApiBaseUrl().replace(/^http/, "ws");
  const token = encodeURIComponent(getApiToken());
  return `${base}/ws/events?token=${token}`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getApiToken();
  if (token) {
    headers.set("X-Netdoctor-Token", token);
  }
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers,
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const text = await resp.text();
      if (text) {
        try {
          const data = JSON.parse(text) as { detail?: unknown; message?: string };
          if (typeof data?.detail === "string" && data.detail.trim()) {
            detail = data.detail.trim();
          } else if (Array.isArray(data?.detail)) {
            const msgs = data.detail
              .map((item) =>
                item && typeof item === "object" && "msg" in item
                  ? String((item as { msg?: unknown }).msg || "").trim()
                  : ""
              )
              .filter(Boolean);
            if (msgs.length > 0) detail = msgs.join("; ");
          } else if (typeof data?.message === "string" && data.message.trim()) {
            detail = data.message.trim();
          } else if (!text.trim().startsWith("{")) {
            detail = text.trim().slice(0, 240);
          }
        } catch {
          const trimmed = text.trim();
          if (trimmed && !trimmed.startsWith("<")) {
            detail = trimmed.slice(0, 240);
          }
        }
      }
    } catch {
      // ignore read error
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export function getAppIconUrl(appKey: string): string {
  const token = encodeURIComponent(getApiToken());
  return `${getApiBaseUrl()}/api/v1/apps/icon?app_key=${encodeURIComponent(appKey)}&token=${token}`;
}

export const api = {
  getStatus: () => request<StatusResponse>("/api/v1/status"),
  startStack: () => request<ActionResult>("/api/v1/stack/start", { method: "POST" }),
  stopStack: () => request<ActionResult>("/api/v1/stack/stop", { method: "POST" }),
  restartStack: () => request<ActionResult>("/api/v1/stack/restart", { method: "POST" }),
  setStackMode: (mode: StackMode) =>
    request<ActionResult>("/api/v1/stack/mode", {
      method: "POST",
      body: JSON.stringify({ mode }),
    }),
  getLastDiagnosticsCheck: () =>
    request<DiagnosticCheckResponse | null>("/api/v1/diagnostics/last"),
  runDiagnosticsCheck: () =>
    request<DiagnosticCheckResponse>("/api/v1/diagnostics/check", { method: "POST" }),
  createDiagnosticsBundle: (comment: string) =>
    request<DiagnosticBundleResponse>("/api/v1/diagnostics/bundle", {
      method: "POST",
      body: JSON.stringify({ comment }),
    }),
  openDiagnosticsFolder: (path: string) =>
    request<ActionResult>("/api/v1/diagnostics/open-folder", {
      method: "POST",
      body: JSON.stringify({ path }),
    }),
  fixDomain: (domain: string, mode: DomainFixMode = "auto") =>
    request<DomainFixResponse>("/api/v1/domains/fix", {
      method: "POST",
      body: JSON.stringify({ domain, mode }),
    }),
  getUserDomainRules: () => request<UserDomainRuleItem[]>("/api/v1/domains/user-rules"),
  deleteUserDomainRule: (domain: string) =>
    request<ActionResult>(`/api/v1/domains/user-rules/${encodeURIComponent(domain)}`, {
      method: "DELETE",
    }),
  getApps: () => request<AppGroupItem[]>("/api/v1/apps"),
  setAppRoute: (appKey: string, mode: AppRouteMode) =>
    request<ActionResult>(`/api/v1/apps/${encodeURIComponent(appKey)}/route`, {
      method: "PUT",
      body: JSON.stringify({ mode }),
    }),
  addCustomApp: (exePath: string, mode: AppRouteMode = "vpn") =>
    request<ActionResult>("/api/v1/apps/custom", {
      method: "POST",
      body: JSON.stringify({ exe_path: exePath, mode }),
    }),
  getVpnOverview: () => request<VpnOverviewResponse>("/api/v1/vpn/overview"),
  addVpnSubscription: (url: string, name = "") =>
    request<ActionResult>("/api/v1/vpn/subscriptions", {
      method: "POST",
      body: JSON.stringify({ url, name }),
    }),
  refreshVpnSubscription: (subId: string) =>
    request<ActionResult>(`/api/v1/vpn/subscriptions/${encodeURIComponent(subId)}/refresh`, {
      method: "POST",
    }),
  deleteVpnSubscription: (subId: string) =>
    request<ActionResult>(`/api/v1/vpn/subscriptions/${encodeURIComponent(subId)}`, {
      method: "DELETE",
    }),
  selectVpnNode: (target: "main" | "ai", nodeTag: string | null) =>
    request<ActionResult>("/api/v1/vpn/select", {
      method: "POST",
      body: JSON.stringify({ target, node_tag: nodeTag }),
    }),
  autoPickVpnNode: (target: "main" | "ai") =>
    request<ActionResult>("/api/v1/vpn/auto-pick", {
      method: "POST",
      body: JSON.stringify({ target }),
    }),
  setVpnStickyIp: (sticky_ip: boolean) =>
    request<ActionResult>("/api/v1/vpn/sticky-ip", {
      method: "POST",
      body: JSON.stringify({ sticky_ip }),
    }),
  testVpnNodes: (opts?: { node_tag?: string; reset_quarantine?: boolean }) =>
    request<ActionResult>("/api/v1/vpn/test", {
      method: "POST",
      body: opts ? JSON.stringify(opts) : undefined,
    }),
  getSettings: () => request<SettingsResponse>("/api/v1/settings"),
  patchSettings: (patch: Partial<SettingsResponse>) =>
    request<SettingsResponse>("/api/v1/settings", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  checkUpdates: (force = true) =>
    request<UpdatesInfo>(`/api/v1/updates/check?force=${force ? "true" : "false"}`),
  applyUpdate: (opts?: { download_url?: string; expected_sha256?: string; target_version?: string }) =>
    request<ActionResult>("/api/v1/updates/apply", {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    }),
  getTelegramProxy: () => request<TelegramProxyInfo>("/api/v1/telegram/proxy"),
  openTelegramProxy: () => request<ActionResult>("/api/v1/telegram/open-proxy", { method: "POST" }),
  flushDns: () => request<ActionResult>("/api/v1/dns/flush", { method: "POST" }),

  // Expert mode: Routing & Policies
  getRoutingConfig: () => request<RoutingConfigResponse>("/api/v1/routing/config"),
  patchRoutingConfig: (patch: RoutingConfigPatch) =>
    request<RoutingConfigResponse>("/api/v1/routing/config", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  getPolicies: (params?: { scope?: string; source?: string; enabled_only?: boolean }) => {
    const qs = new URLSearchParams();
    if (params?.scope && params.scope !== "all") qs.set("scope", params.scope);
    if (params?.source) qs.set("source", params.source);
    if (params?.enabled_only !== undefined) qs.set("enabled_only", String(params.enabled_only));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<PolicyItem[]>(`/api/v1/policies${suffix}`);
  },
  upsertPolicy: (policy: PolicyUpsertRequest) =>
    request<PolicyItem>("/api/v1/policies", {
      method: "PUT",
      body: JSON.stringify(policy),
    }),
  deletePolicy: (scope: string, target: string, source = "user") =>
    request<ActionResult>("/api/v1/policies", {
      method: "DELETE",
      body: JSON.stringify({ scope, target, source }),
    }),

  // Expert mode: Monitor
  getMonitorSites: (params?: {
    q?: string;
    layer?: string;
    limit?: number;
    problems_only?: boolean;
    sort?: "recent" | "traffic" | "name";
    include_catalog?: boolean;
  }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.layer) qs.set("layer", params.layer);
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.problems_only) qs.set("problems_only", "true");
    if (params?.sort) qs.set("sort", params.sort);
    if (params?.include_catalog) qs.set("include_catalog", "true");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<MonitorSitesResponse>(`/api/v1/monitor/sites${suffix}`);
  },
  getMonitorSiteDetails: (domain: string) =>
    request<MonitorSiteDetailsResponse>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}/details`),
  updateMonitorSite: (
    domain: string,
    payload: { mode: "auto" | "direct" | "dpi" | "dns" | "vpn"; strategy_id?: string | null }
  ) =>
    request<ActionResult>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  probeMonitorSite: (domain: string) =>
    request<MonitorSiteProbeResponse>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}/probe`, {
      method: "POST",
    }),
  autopickMonitorSite: (domain: string) =>
    request<MonitorSiteAutopickResponse>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}/autopick`, {
      method: "POST",
    }),
  deleteMonitorSite: (domain: string) =>
    request<ActionResult>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}`, {
      method: "DELETE",
    }),
  maintainMonitorSites: (action: "reset_problematic" | "clear_unpinned") =>
    request<ActionResult>("/api/v1/monitor/sites/maintenance", {
      method: "POST",
      body: JSON.stringify({ action }),
    }),
  getMonitorConnections: (params?: { q?: string; layer?: string; process?: string }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.layer) qs.set("layer", params.layer);
    if (params?.process) qs.set("process", params.process);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<MonitorConnectionsResponse>(`/api/v1/monitor/connections${suffix}`);
  },
  getMonitorLogs: (params: { source: string; tail?: number; level?: string }) => {
    const qs = new URLSearchParams();
    qs.set("source", params.source);
    if (params.tail) qs.set("tail", String(params.tail));
    if (params.level) qs.set("level", params.level);
    return request<MonitorLogsResponse>(`/api/v1/monitor/logs?${qs.toString()}`);
  },
  getMonitorLogsDir: () => request<MonitorLogsDirResponse>("/api/v1/monitor/logs/dir"),

  // Expert mode: DNS & DPI
  getDnsOverview: () => request<DnsOverviewResponse>("/api/v1/dns/overview"),
  benchmarkDns: (ids?: string[]) =>
    request<DnsOverviewResponse>("/api/v1/dns/benchmark", {
      method: "POST",
      body: JSON.stringify({ ids: ids ?? null }),
    }),
  autoPickDns: (profile: "fast" | "adblock") =>
    request<DnsAutoPickResponse>("/api/v1/dns/auto-pick", {
      method: "POST",
      body: JSON.stringify({ profile }),
    }),
  patchDnsConfig: (patch: DnsConfigPatch) =>
    request<DnsOverviewResponse>("/api/v1/dns/config", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  getDpiStats: (networkKey?: string) => {
    const suffix = networkKey ? `?network_key=${encodeURIComponent(networkKey)}` : "";
    return request<DpiStatsResponse>(`/api/v1/dpi/stats${suffix}`);
  },
  resetDpiStats: (networkKey?: string) => {
    const suffix = networkKey ? `?network_key=${encodeURIComponent(networkKey)}` : "";
    return request<ActionResult>(`/api/v1/dpi/stats/reset${suffix}`, { method: "POST" });
  },
  patchDpiStrategy: (family: DpiStrategyFamily, strategy_id: string) =>
    request<DpiStrategiesInfo>("/api/v1/dpi/strategies", {
      method: "PATCH",
      body: JSON.stringify({ family, strategy_id }),
    }),
  calibrateDpi: () =>
    request<DpiCalibrateResponse>("/api/v1/dpi/calibrate", { method: "POST" }),
  checkDpiHealth: () =>
    request<DpiHealthCheckResponse>("/api/v1/dpi/health-check", { method: "POST" }),
};
