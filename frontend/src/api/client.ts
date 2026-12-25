import type {
  ActionResult,
  AppGroupItem,
  AppRouteMode,
  DiagnosticBundleResponse,
  DiagnosticCheckResponse,
  DomainFixMode,
  DomainFixResponse,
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
};
