import type {
  ActionResult,
  AppGroupItem,
  AppRouteMode,
  DiagnosticBundleResponse,
  DiagnosticCheckResponse,
  DnsConfigPatch,
  DnsOverviewResponse,
  DomainFixMode,
  DomainFixResponse,
  DpiStatsResponse,
  MonitorConnectionItem,
  MonitorLogsResponse,
  MonitorSitesResponse,
  PolicyItem,
  PolicyUpsertRequest,
  RoutingConfigPatch,
  RoutingConfigResponse,
  SettingsResponse,
  StackMode,
  StatusResponse,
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
      const data = (await resp.json()) as { detail?: string };
      if (data?.detail) detail = data.detail;
    } catch {
      // ignore json parse error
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
  testVpnNodes: (opts?: { node_tag?: string; reset_quarantine?: boolean }) =>
    request<ActionResult>("/api/v1/vpn/test", {
      method: "POST",
      body: opts ? JSON.stringify(opts) : undefined,
    }),
  resetVpnQuarantine: (nodeTag?: string) =>
    request<ActionResult>("/api/v1/vpn/quarantine/reset", {
      method: "POST",
      body: JSON.stringify({ node_tag: nodeTag ?? null }),
    }),
  getSettings: () => request<SettingsResponse>("/api/v1/settings"),
  patchSettings: (patch: Partial<SettingsResponse>) =>
    request<SettingsResponse>("/api/v1/settings", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  checkUpdates: (force = true) =>
    request<UpdatesInfo>(`/api/v1/updates/check?force=${force ? "true" : "false"}`),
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
  getMonitorSites: (params?: { q?: string; layer?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.layer) qs.set("layer", params.layer);
    if (params?.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<MonitorSitesResponse>(`/api/v1/monitor/sites${suffix}`);
  },
  updateMonitorSite: (
    domain: string,
    payload: { mode: "auto" | "direct" | "dpi" | "vpn" | "ai"; strategy_id?: string | null }
  ) =>
    request<ActionResult>(`/api/v1/monitor/sites/${encodeURIComponent(domain)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  getMonitorConnections: (params?: { q?: string; layer?: string }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.layer) qs.set("layer", params.layer);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<MonitorConnectionItem[]>(`/api/v1/monitor/connections${suffix}`);
  },
  getMonitorLogs: (params: { source: string; tail?: number; level?: string }) => {
    const qs = new URLSearchParams();
    qs.set("source", params.source);
    if (params.tail) qs.set("tail", String(params.tail));
    if (params.level) qs.set("level", params.level);
    return request<MonitorLogsResponse>(`/api/v1/monitor/logs?${qs.toString()}`);
  },

  // Expert mode: DNS & DPI
  getDnsOverview: () => request<DnsOverviewResponse>("/api/v1/dns/overview"),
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
};
