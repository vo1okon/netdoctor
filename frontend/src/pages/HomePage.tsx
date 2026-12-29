import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Lock,
  Power,
  Search,
  Sparkles,
  Wrench,
  X,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import { DpiStrategiesList } from "../components/DpiStrategiesDropdown";
import { EmptyState } from "../components/ui/EmptyState";
import { InfoTip } from "../components/ui/InfoTip";
import { ProgressBar } from "../components/ui/ProgressBar";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { useAppState } from "../context/AppStateContext";
import { cleanNodeName } from "../utils/vpnFormat";
import type {
  DiagnosticCheckItem,
  DomainFixMode,
  DpiHealthCheckResponse,
  NavTab,
  StackMode,
} from "../types";

interface HomePageProps {
  onNavigate: (tab: NavTab) => void;
}

const LAYER_META: Record<string, { label: string; color: string; badgeClass: string }> = {
  dpi: { label: "DPI", color: "#34D399", badgeClass: "text-emerald-300 bg-emerald-500/15" },
  vpn: { label: "VPN", color: "#60A5FA", badgeClass: "text-blue-300 bg-blue-500/15" },
  ai: { label: "VPN", color: "#60A5FA", badgeClass: "text-blue-300 bg-blue-500/15" },
  dns: { label: "DNS", color: "#22D3EE", badgeClass: "text-cyan-300 bg-cyan-500/15" },
  direct: { label: "Direct", color: "#94A3B8", badgeClass: "text-secondary bg-elevated" },
};

const GROUP_LABELS: Record<string, string> = {
  youtube: "YouTube",
  discord: "Discord",
  telegram: "Telegram",
  spotify: "Spotify",
  ai: "ChatGPT / AI",
  twitch: "Twitch",
  instagram: "Instagram",
  x: "X (Twitter)",
  steam: "Steam",
  google: "Google",
};

const STACK_MODE_OPTIONS: Array<{ value: StackMode; label: string; activeClass: string }> = [
  { value: "hybrid", label: "С VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "dpi_only", label: "Без VPN", activeClass: "bg-emerald-500/15 text-emerald-300" },
];

const DOMAIN_FIX_MODES: Array<{ value: DomainFixMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Автоподбор", activeClass: "bg-elevated text-primary" },
  { value: "dpi", label: "DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "dns", label: "DNS", activeClass: "bg-cyan-500/15 text-cyan-300" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
];

interface ServiceCardGroup {
  key: string;
  label: string;
  status: "ok" | "partial" | "fail";
  passed: number;
  total: number;
  layer: string;
  latencyMs: number | null;
  items: DiagnosticCheckItem[];
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function groupDiagnosticResults(items: DiagnosticCheckItem[]): ServiceCardGroup[] {
  const map = new Map<string, DiagnosticCheckItem[]>();
  for (const item of items) {
    const rawKey = (item.service_group || "").trim().toLowerCase() || item.domain.toLowerCase();
    const bucket = map.get(rawKey) ?? [];
    bucket.push(item);
    map.set(rawKey, bucket);
  }
  const groups: ServiceCardGroup[] = [];
  for (const [key, list] of map.entries()) {
    const passed = list.filter((x) => x.ok).length;
    const total = list.length;
    const status: ServiceCardGroup["status"] =
      passed === total ? "ok" : passed > 0 ? "partial" : "fail";
    const layer =
      list.find((x) => x.layer === "vpn" || x.layer === "ai")
        ? "vpn"
        : list.find((x) => x.layer === "dpi")?.layer ||
          list.find((x) => x.layer)?.layer ||
          "direct";
    const lats = list
      .map((x) => x.latency_ms)
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
    const label = GROUP_LABELS[key] ?? (list[0]?.label || list[0]?.domain || key);
    groups.push({
      key,
      label,
      status,
      passed,
      total,
      layer,
      latencyMs: median(lats),
      items: list,
    });
  }
  return groups;
}

function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val >= 10 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

function formatSpeed(bps: number): string {
  return `${formatBytesCompact(bps)}/s`;
}

function formatUptime(sec: number): string {
  const total = Math.max(0, Math.floor(sec));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}

function buildSmoothAreaPath(
  points: Array<{ x: number; y: number }>,
  baselineY: number,
  minY: number
): { linePath: string; areaPath: string } {
  if (points.length === 0) return { linePath: "", areaPath: "" };
  const clampY = (y: number) => Math.max(minY, Math.min(baselineY, y));
  let linePath = `M ${points[0].x.toFixed(1)},${clampY(points[0].y).toFixed(1)}`;
  if (points.length === 1) {
    const x = points[0].x.toFixed(1);
    return {
      linePath,
      areaPath: `${linePath} L ${x},${baselineY.toFixed(1)} Z`,
    };
  }
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampY(p1.y + (p2.y - p0.y) / 6);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampY(p2.y - (p3.y - p1.y) / 6);
    linePath += ` C ${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${p2.x.toFixed(1)},${clampY(p2.y).toFixed(1)}`;
  }
  const lastX = points[points.length - 1].x.toFixed(1);
  const firstX = points[0].x.toFixed(1);
  const areaPath = `${linePath} L ${lastX},${baselineY.toFixed(1)} L ${firstX},${baselineY.toFixed(1)} Z`;
  return { linePath, areaPath };
}

export function HomePage({ onNavigate }: HomePageProps) {
  const {
    status,
    trafficHistory,
    setStatus,
    refreshStatus,
    pushToast,
    lockField,
    releaseLock,
    clearLock,
    checkResult,
    isChecking,
    lastCheckedAt,
    runConnectivityCheck,
    fixResult,
    setFixResult,
    userDomainRules,
    refreshUserDomainRules,
    deleteUserDomainRule,
    vpnOverview,
  } = useAppState();

  const [toggleBusy, setToggleBusy] = useState(false);
  const [modeBusy, setModeBusy] = useState(false);
  const [domainInput, setDomainInput] = useState("");
  const [fixMode, setFixMode] = useState<DomainFixMode>("auto");
  const [fixBusy, setFixBusy] = useState(false);
  const [detailsExpanded, setDetailsExpanded] = useState<boolean | null>(null);
  const [liveNowSec, setLiveNowSec] = useState(() => Date.now() / 1000);
  const [dpiCalibBusy, setDpiCalibBusy] = useState(false);
  const [dpiHealthBusy, setDpiHealthBusy] = useState(false);
  const [dpiHealth, setDpiHealth] = useState<DpiHealthCheckResponse | null>(null);
  const [dpiPopoverOpen, setDpiPopoverOpen] = useState(false);
  const dpiPopoverRef = useRef<HTMLDivElement | null>(null);

  const expertMode = Boolean(status?.expert_mode);
  const isRunning = Boolean(status?.running);
  const stackMode: StackMode = status?.stack_mode ?? "hybrid";
  const isDpiOnly = stackMode === "dpi_only";
  const hasSubs = (status?.counts.subscriptions ?? 0) > 0 || (status?.counts.vpn_nodes ?? 0) > 0;
  const activeNode = status?.active_main_node;
  const showDetails = detailsExpanded ?? expertMode;

  useEffect(() => {
    if (!dpiPopoverOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (dpiPopoverRef.current && !dpiPopoverRef.current.contains(e.target as Node)) {
        setDpiPopoverOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setDpiPopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [dpiPopoverOpen]);
  const aliveVpnNodesCount = useMemo(() => {
    if (!vpnOverview) return null;
    return vpnOverview.nodes.filter(
      (n) => !n.is_placeholder && n.alive && !n.quarantined && n.status === "alive" && n.ping_ms !== null
    ).length;
  }, [vpnOverview]);
  const showFailClosedBanner = Boolean(
    isRunning &&
      !isDpiOnly &&
      (status?.vpn_degraded ||
        (status?.counts.vpn_nodes ?? 0) === 0 ||
        aliveVpnNodesCount === 0)
  );
  const preflightNotices = useMemo(() => {
    const seen = new Set<string>();
    const items: Array<{ id: string; severity: string; title: string; detail: string }> = [];
    for (const issue of status?.preflight_issues ?? []) {
      const id = (issue.id || "").trim();
      if (!id || seen.has(id) || id === "not_admin" || id === "vpn_zero_alive_degraded") continue;
      seen.add(id);
      items.push(issue);
    }
    if (status?.dns_alert && !seen.has("dns_alert")) {
      items.push({
        id: "dns_alert",
        severity: "error",
        title: "Ошибка DNS",
        detail: status.dns_alert,
      });
    }
    return items;
  }, [status?.preflight_issues, status?.dns_alert]);
  const hasPreflightError = preflightNotices.some((item) => item.severity === "error");

  const availableFixModes = useMemo(
    () =>
      isDpiOnly
        ? DOMAIN_FIX_MODES.filter((opt) => opt.value !== "vpn")
        : DOMAIN_FIX_MODES.filter((opt) => opt.value !== "dns"),
    [isDpiOnly]
  );

  useEffect(() => {
    if (isDpiOnly && fixMode === "vpn") {
      setFixMode("auto");
    } else if (!isDpiOnly && fixMode === "dns") {
      setFixMode("auto");
    }
  }, [isDpiOnly, fixMode]);

  const handleDpiCalibrate = async () => {
    if (dpiCalibBusy) return;
    setDpiCalibBusy(true);
    try {
      const res = await api.calibrateDpi();
      pushToast(res.ok ? "info" : "warn", res.message || "Подбор обхода завершён");
      await refreshStatus();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось подобрать обход");
    } finally {
      setDpiCalibBusy(false);
    }
  };

  const handleDpiHealthCheck = async () => {
    if (dpiHealthBusy) return;
    setDpiHealthBusy(true);
    try {
      const res = await api.checkDpiHealth();
      setDpiHealth(res);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось проверить сервисы");
    } finally {
      setDpiHealthBusy(false);
    }
  };

  const handleSwitchToVpnMode = async () => {
    if (!isRunning && hasSubs) {
      await handleModeChange("hybrid");
      return;
    }
    onNavigate("vpn");
  };

  useEffect(() => {
    if (!isRunning) return;
    setLiveNowSec(Date.now() / 1000);
    const id = window.setInterval(() => {
      setLiveNowSec(Date.now() / 1000);
    }, 1000);
    return () => window.clearInterval(id);
  }, [isRunning, status?.traffic?.started_at]);

  const serviceGroups = useMemo(
    () => (checkResult ? groupDiagnosticResults(checkResult.results) : []),
    [checkResult]
  );

  const handleToggleStack = async () => {
    setToggleBusy(true);
    try {
      if (isRunning) {
        await api.stopStack();
      } else {
        await api.startStack();
      }
      await refreshStatus();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось переключить защиту");
    } finally {
      setToggleBusy(false);
    }
  };

  const handleSwitchToDpiOnly = async () => {
    if (modeBusy || toggleBusy) return;
    setModeBusy(true);
    setToggleBusy(true);
    lockField("stack_mode", "dpi_only");
    if (status) {
      setStatus({ ...status, stack_mode: "dpi_only" });
    }
    try {
      if (isRunning) {
        await api.stopStack();
      }
      await api.setStackMode("dpi_only");
      releaseLock("stack_mode", 1200);
      if (isRunning) {
        await api.startStack();
      }
      await refreshStatus();
    } catch (err) {
      clearLock("stack_mode");
      pushToast("error", err instanceof Error ? err.message : "Не удалось перейти в режим «Без VPN»");
      await refreshStatus();
    } finally {
      setModeBusy(false);
      setToggleBusy(false);
    }
  };

  const handleModeChange = async (mode: StackMode) => {
    if (isRunning || mode === stackMode || modeBusy) return;
    const prevMode = stackMode;
    setModeBusy(true);
    lockField("stack_mode", mode);
    if (status) {
      setStatus({ ...status, stack_mode: mode });
    }
    try {
      await api.setStackMode(mode);
      releaseLock("stack_mode", 1200);
      await refreshStatus();
    } catch (err) {
      clearLock("stack_mode");
      if (status) {
        setStatus({ ...status, stack_mode: prevMode });
      }
      pushToast("error", err instanceof Error ? err.message : "Не удалось сменить режим");
    } finally {
      setModeBusy(false);
    }
  };

  const handleFixDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = domainInput.trim();
    if (!clean) return;
    setFixBusy(true);
    setFixResult(null);
    try {
      const res = await api.fixDomain(clean, fixMode);
      setFixResult(res);
      await Promise.all([refreshStatus(), refreshUserDomainRules()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось проверить домен");
    } finally {
      setFixBusy(false);
    }
  };

  const formattedCheckedAt = useMemo(() => {
    if (!lastCheckedAt) return null;
    try {
      return new Date(lastCheckedAt).toLocaleTimeString("ru-RU", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return null;
    }
  }, [lastCheckedAt]);

  return (
    <div className="h-full overflow-y-auto px-6 py-4">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-primary">Главная</h1>
          {status && !status.admin && (
            <span className="inline-flex h-8 items-center gap-1.5 rounded-md border border-amber-500/25 bg-amber-500/10 px-2.5 text-xs text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5" />
              Без прав Администратора
            </span>
          )}
        </div>

        {showFailClosedBanner && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.08] px-4 py-3 text-xs text-amber-100">
            <div className="flex min-w-0 items-center gap-2.5">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
              <span className="leading-snug">
                В гибриде нет рабочих VPN-серверов. ИИ-сервисы заблокированы (Fail-Closed), чтобы не раскрывать ваш IP.
              </span>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate("vpn")}
                className="inline-flex h-8 items-center rounded-lg bg-amber-500 px-3 text-xs font-medium text-zinc-950 transition-colors duration-150 hover:bg-amber-400"
              >
                Добавить подписку
              </button>
              <button
                type="button"
                disabled={modeBusy || toggleBusy}
                onClick={() => void handleSwitchToDpiOnly()}
                className="inline-flex h-8 items-center rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 text-xs font-medium text-amber-200 transition-colors duration-150 hover:bg-amber-500/20 disabled:opacity-50"
              >
                Перейти в «Без VPN»
              </button>
            </div>
          </div>
        )}

        {preflightNotices.length > 0 && (
          <div
            className={`space-y-2 rounded-xl border px-3.5 py-2.5 text-xs ${
              hasPreflightError
                ? "border-rose-500/25 bg-rose-500/[0.08] text-rose-100"
                : "border-amber-500/25 bg-amber-500/[0.07] text-amber-100"
            }`}
          >
            {preflightNotices.map((issue) => (
              <div key={issue.id} className="flex items-start gap-2.5 leading-snug">
                <AlertTriangle
                  className={`mt-0.5 h-4 w-4 shrink-0 ${
                    issue.severity === "error" ? "text-rose-400" : "text-amber-400"
                  }`}
                />
                <div className="min-w-0">
                  <span className="font-medium">{issue.title}</span>
                  {issue.detail && (
                    <span className="text-secondary"> {issue.detail}</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Main controller card */}
        <section className="rounded-xl border border-subtle bg-surface">
          <div className="overflow-hidden rounded-t-xl">
            <ProgressBar active={toggleBusy} color={isRunning ? "blue" : "emerald"} />
          </div>
          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={handleToggleStack}
                disabled={toggleBusy}
                className={`inline-flex h-11 min-w-[144px] items-center justify-center gap-2 rounded-lg border px-5 text-sm font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 active:scale-[0.99] disabled:opacity-60 ${
                  isRunning
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/20"
                    : "border-strong bg-elevated text-primary hover:bg-hover"
                }`}
              >
                {toggleBusy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Power className="h-4 w-4" />
                )}
                <span>{isRunning ? "Выключить" : "Включить"}</span>
              </button>

              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full transition-colors duration-150 ${
                      isRunning ? "bg-emerald-400" : "bg-zinc-500"
                    }`}
                  />
                  <span className="text-base font-medium text-primary">
                    {isRunning ? "Защита активна" : "Защита остановлена"}
                  </span>
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-secondary">
                  {status?.direct_country && (
                    <span className="font-mono">
                      Регион: <strong className="font-medium text-primary">{status.direct_country}</strong>
                    </span>
                  )}
                  {status?.network_isp && (
                    <span className="max-w-[240px] truncate text-muted">{status.network_isp}</span>
                  )}
                  <span className="font-mono text-muted tabular-nums">
                    {status?.counts.domains ?? 0} сайтов · {status?.counts.apps ?? 0} программ
                  </span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-0.5">
              <SegmentedControl
                value={stackMode}
                options={STACK_MODE_OPTIONS}
                onChange={(m) => void handleModeChange(m)}
                disabled={modeBusy || isRunning}
                disabledReason="Остановите защиту, чтобы сменить режим"
                size="md"
              />
              {isRunning && (
                <span className="inline-flex items-center gap-1.5 text-xs text-amber-300/90">
                  <Lock className="h-3.5 w-3.5 shrink-0" />
                  Остановите защиту, чтобы сменить режим
                </span>
              )}
            </div>

            {isDpiOnly ? (
              <div className="space-y-3 border-t border-subtle pt-3.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <div ref={dpiPopoverRef} className="relative">
                    <button
                      type="button"
                      onClick={() => setDpiPopoverOpen((v) => !v)}
                      aria-expanded={dpiPopoverOpen}
                      aria-haspopup="dialog"
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2.5 font-mono text-[11px] text-emerald-300 transition-colors duration-150 hover:bg-emerald-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40"
                    >
                      <span className="text-emerald-300/80">DPI:</span>
                      <strong className="font-semibold">
                        {status?.active_dpi_strategy || "Авто"}
                      </strong>
                      <ChevronDown
                        className={`h-3.5 w-3.5 text-emerald-300/80 transition-transform duration-150 ${
                          dpiPopoverOpen ? "rotate-180" : ""
                        }`}
                      />
                    </button>

                    {dpiPopoverOpen && (
                      <div
                        role="dialog"
                        aria-label="Профили DPI"
                        className="absolute left-0 top-full z-30 mt-2 w-[440px] min-w-[440px] max-w-[calc(100vw-3rem)] rounded-xl border border-strong bg-surface shadow-2xl animate-fade-slide-in"
                      >
                        <div className="flex items-center justify-between gap-2 border-b border-subtle px-3.5 py-2.5">
                          <span className="text-xs font-medium text-primary">Профили DPI</span>
                          <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary">
                            {expertMode ? "Эксперт" : "Только чтение"}
                          </span>
                        </div>
                        {status?.dpi_strategies && status.dpi_strategies.available.length > 0 ? (
                          <DpiStrategiesList
                            info={status.dpi_strategies}
                            readOnly={!expertMode}
                            compact
                          />
                        ) : (
                          <div className="px-3.5 py-3 text-xs text-muted">
                            Профили DPI появятся после запуска защиты
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDpiCalibrate()}
                    disabled={dpiCalibBusy}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    {dpiCalibBusy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
                    )}
                    <span>Подобрать обход</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDpiHealthCheck()}
                    disabled={dpiHealthBusy}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    {dpiHealthBusy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Activity className="h-3.5 w-3.5 text-blue-400" />
                    )}
                    <span>Проверить сервисы</span>
                  </button>
                  <span className="ml-auto font-mono text-[11px] text-muted tabular-nums">
                    Сокеты: <strong className="font-medium text-secondary">{status?.counts.live_sockets ?? 0}</strong>
                  </span>
                </div>

                {dpiHealth && (
                  <div className="flex flex-wrap items-center gap-2">
                    {(
                      [
                        { key: "youtube", label: "YouTube", item: dpiHealth.youtube },
                        { key: "discord", label: "Discord", item: dpiHealth.discord },
                        { key: "telegram", label: "Telegram", item: dpiHealth.telegram },
                        { key: "smartdns", label: "SmartDNS", item: dpiHealth.smartdns },
                      ] as const
                    ).map(({ key, label, item }) => {
                      const dotColor =
                        item.status === "ok"
                          ? "bg-emerald-400"
                          : item.status === "warn"
                            ? "bg-amber-400"
                            : "bg-rose-400";
                      const borderColor =
                        item.status === "ok"
                          ? "border-emerald-500/25 bg-emerald-500/10 text-primary"
                          : item.status === "warn"
                            ? "border-amber-500/25 bg-amber-500/10 text-amber-200"
                            : "border-rose-500/25 bg-rose-500/10 text-rose-200";
                      const metricTip =
                        key === "telegram"
                          ? "Отклик локального WS-прокси (127.0.0.1), не игровой пинг"
                          : key === "smartdns"
                            ? "TCP-отклик сервера SmartDNS, не игровой пинг"
                            : "HTTPS-отклик (TLS + TTFB), не игровой ICMP-пинг";
                      const fullTitle = item.detail ? `${metricTip} · ${item.detail}` : metricTip;
                      return (
                        <span
                          key={key}
                          title={fullTitle}
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] ${borderColor}`}
                        >
                          <span className={`h-2 w-2 rounded-full ${dotColor}`} />
                          <span>{label}</span>
                          {item.latency_ms !== null && (
                            <span className="text-secondary tabular-nums">
                              {Math.round(item.latency_ms)} ms
                            </span>
                          )}
                        </span>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : stackMode === "hybrid" && !hasSubs ? (
              <div className="flex items-center justify-between gap-3 rounded-lg border border-blue-500/25 bg-blue-500/10 px-3.5 py-2.5 text-xs text-primary">
                <span className="text-secondary">Нет VPN-подписки. Добавьте ссылку во вкладке VPN, чтобы работал гибридный режим.</span>
                <button
                  type="button"
                  onClick={() => onNavigate("vpn")}
                  className="inline-flex shrink-0 items-center gap-1 font-medium text-blue-300 transition-colors duration-150 hover:text-blue-200"
                >
                  Перейти в VPN
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-3 border-t border-subtle pt-3.5 text-xs sm:grid-cols-3">
                <div>
                  <div className="text-muted">Активная нода</div>
                  <div className="mt-1 flex items-center gap-2 font-mono text-primary">
                    {activeNode ? (
                      <>
                        <span className="truncate text-blue-300">
                          {cleanNodeName(activeNode.display_name, activeNode.tag)}
                        </span>
                        {activeNode.region && activeNode.region !== "other" && (
                          <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 text-[10px] uppercase text-secondary">
                            {activeNode.region}
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="text-muted">Автовыбор</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-muted">Задержка</div>
                  <div className="mt-1 font-mono text-primary tabular-nums">
                    {activeNode?.ping_ms != null ? `${Math.round(activeNode.ping_ms)} ms` : "—"}
                  </div>
                </div>
                <div>
                  <div className="text-muted">Сокеты</div>
                  <div className="mt-1 font-mono text-primary tabular-nums">
                    {status?.counts.live_sockets ?? 0}
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Live independent layer-activity chart */}
        {(() => {
          const traffic = status?.traffic;
          const sessDown = isRunning ? (traffic?.session_down_bytes ?? 0) : 0;
          const sessUp = isRunning ? (traffic?.session_up_bytes ?? 0) : 0;
          const startedAt = traffic?.started_at;
          const uptimeSec = isRunning
            ? typeof startedAt === "number" && startedAt > 0
              ? Math.max(0, Math.floor(liveNowSec - startedAt))
              : (traffic?.uptime_sec ?? 0)
            : 0;
          const layers = isRunning
            ? (traffic?.layers ?? { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 })
            : { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 };
          const layerBytes = isRunning
            ? (traffic?.layer_bytes ?? { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 })
            : { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 };
          const layerBps = isRunning
            ? (traffic?.layer_bps ?? { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 })
            : { dpi: 0, dns: 0, vpn: 0, ai: 0, direct: 0 };
          const bypassPct = isRunning ? (traffic?.bypass_vpn_percent ?? null) : null;

          // Draw order: background direct first, active bypass/VPN layers on top (all plotted from y = 0)
          const chartSeries = isDpiOnly
            ? [
                {
                  key: "direct" as const,
                  label: "Напрямую",
                  bytes: layerBytes.direct,
                  bps: layerBps.direct,
                  sockets: layers.direct,
                  tip: "Локальные сайты, банки, игры и CDN идут напрямую без прокси.",
                  dot: "bg-slate-400",
                  stroke: "#94A3B8",
                  fill: "rgba(148, 163, 184, 0.18)",
                },
                {
                  key: "dns" as const,
                  label: "SmartDNS",
                  bytes: layerBytes.dns ?? 0,
                  bps: layerBps.dns ?? 0,
                  sockets: layers.dns ?? 0,
                  tip: "Сайты, которые открываются через SmartDNS, если DPI не помог.",
                  dot: "bg-cyan-400",
                  stroke: "#06B6D4",
                  fill: "rgba(6, 182, 212, 0.18)",
                },
                {
                  key: "dpi" as const,
                  label: "DPI",
                  bytes: layerBytes.dpi,
                  bps: layerBps.dpi,
                  sockets: layers.dpi,
                  tip: "YouTube, Discord и другие сайты с обходом блокировок через winws2.",
                  dot: "bg-emerald-400",
                  stroke: "#10B981",
                  fill: "rgba(16, 185, 129, 0.18)",
                },
              ]
            : [
                {
                  key: "direct" as const,
                  label: "Напрямую",
                  bytes: layerBytes.direct,
                  bps: layerBps.direct,
                  sockets: layers.direct,
                  tip: "Локальные сайты, банки, игры и CDN идут напрямую без VPN.",
                  dot: "bg-slate-400",
                  stroke: "#94A3B8",
                  fill: "rgba(148, 163, 184, 0.18)",
                },
                {
                  key: "dpi" as const,
                  label: "DPI",
                  bytes: layerBytes.dpi,
                  bps: layerBps.dpi,
                  sockets: layers.dpi,
                  tip: "YouTube, Discord и другие сайты с обходом через winws2 без VPN.",
                  dot: "bg-emerald-400",
                  stroke: "#10B981",
                  fill: "rgba(16, 185, 129, 0.18)",
                },
                {
                  key: "vpn" as const,
                  label: "VPN",
                  bytes: layerBytes.vpn + (layerBytes.ai ?? 0),
                  bps: layerBps.vpn + (layerBps.ai ?? 0),
                  sockets: layers.vpn + (layers.ai ?? 0),
                  tip: "Сайты с блокировкой по IP, геоограничениями и нейросети.",
                  dot: "bg-blue-400",
                  stroke: "#3B82F6",
                  fill: "rgba(59, 130, 246, 0.18)",
                },
              ];

          // Legend order: primary routing layers first
          const legendSegments = [...chartSeries].reverse();
          const totalLayerBytes = chartSeries.reduce((acc, seg) => acc + seg.bytes, 0);

          const W = 480;
          const H = 92;
          const PAD = 6;
          const baseline = H - PAD;
          const usableH = H - PAD * 2;
          const emptySample = { vpn: 0, dpi: 0, direct: 0, dns: 0 };
          const rawSamples =
            isRunning && trafficHistory.length > 0
              ? trafficHistory
              : [emptySample, emptySample];
          const padded = rawSamples.length === 1 ? [rawSamples[0], rawSamples[0]] : rawSamples;
          const peak = Math.max(
            16 * 1024,
            ...padded.flatMap((s) => chartSeries.map((seg) => s[seg.key] ?? 0))
          );

          const xAt = (idx: number) => (idx / Math.max(1, padded.length - 1)) * W;
          const yAt = (val: number) => baseline - (Math.min(peak, Math.max(0, val)) / peak) * usableH;

          const activePaths = chartSeries
            .filter((seg) => padded.some((s) => (s[seg.key] ?? 0) > 0))
            .map((seg) => {
              const pts = padded.map((s, idx) => ({
                x: xAt(idx),
                y: yAt(s[seg.key] ?? 0),
              }));
              const { linePath, areaPath } = buildSmoothAreaPath(pts, baseline, PAD);
              return { ...seg, linePath, areaPath };
            });

          return (
            <section className="space-y-3 rounded-xl border border-subtle bg-surface px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-sm font-medium text-primary">Активность по слоям</h2>
                  <span className="font-mono text-[11px] text-muted tabular-nums">
                    {formatUptime(uptimeSec)}
                  </span>
                  {stackMode === "hybrid" &&
                    isRunning &&
                    totalLayerBytes > 0 &&
                    bypassPct !== null && (
                      <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-300 tabular-nums">
                        В обход VPN: {Math.round(bypassPct)}%
                      </span>
                    )}
                </div>
                <div className="flex items-center gap-3 font-mono text-[11px] text-muted tabular-nums">
                  <span>
                    За сессию: ↓ {formatBytesCompact(sessDown)} · ↑ {formatBytesCompact(sessUp)}
                  </span>
                  <span>Пик: {formatSpeed(peak)}</span>
                </div>
              </div>

              <div className="relative h-[92px] w-full overflow-hidden rounded-lg bg-canvas/80">
                <svg
                  viewBox={`0 0 ${W} ${H}`}
                  preserveAspectRatio="none"
                  className="h-full w-full"
                  role="img"
                  aria-label="График живой активности по слоям маршрутизации"
                >
                  <line
                    x1="0"
                    y1={PAD}
                    x2={W}
                    y2={PAD}
                    stroke="rgba(255,255,255,0.06)"
                    strokeWidth="1"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={PAD + usableH * 0.5}
                    x2={W}
                    y2={PAD + usableH * 0.5}
                    stroke="rgba(255,255,255,0.06)"
                    strokeWidth="1"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={baseline}
                    x2={W}
                    y2={baseline}
                    stroke="rgba(255,255,255,0.06)"
                    strokeWidth="1"
                    vectorEffect="non-scaling-stroke"
                  />
                  {isRunning && activePaths.length > 0 ? (
                    activePaths.map((series) => (
                      <g key={series.key}>
                        <path d={series.areaPath} fill={series.fill} />
                        <path
                          d={series.linePath}
                          fill="none"
                          stroke={series.stroke}
                          strokeWidth="1.75"
                          strokeLinejoin="round"
                          strokeLinecap="round"
                          vectorEffect="non-scaling-stroke"
                        />
                      </g>
                    ))
                  ) : (
                    <line
                      x1="0"
                      y1={baseline}
                      x2={W}
                      y2={baseline}
                      stroke="rgba(148,163,184,0.25)"
                      strokeWidth="1.5"
                      vectorEffect="non-scaling-stroke"
                    />
                  )}
                </svg>
                {isRunning && (
                  <span className="pointer-events-none absolute right-2 top-1 font-mono text-[10px] text-muted tabular-nums">
                    {formatSpeed(peak)}
                  </span>
                )}
                {!isRunning && (
                  <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                    <span className="text-xs text-muted">
                      Запустите защиту для отображения активности по слоям
                    </span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 font-mono text-[11px] tabular-nums">
                {legendSegments.map((seg) => {
                  const pct =
                    totalLayerBytes > 0 ? Math.round((seg.bytes / totalLayerBytes) * 100) : 0;
                  return (
                    <span
                      key={seg.key}
                      title={`Активных сокетов: ${seg.sockets}`}
                      className="inline-flex items-center gap-1.5 text-secondary"
                    >
                      <span
                        className={`h-2 w-2 rounded-sm ${isRunning ? seg.dot : "bg-zinc-600"}`}
                      />
                      <span>{seg.label}</span>
                      <InfoTip text={seg.tip} />
                      <span className={isRunning ? "text-primary" : "text-muted"}>
                        {formatSpeed(seg.bps)}
                      </span>
                      <span className="text-muted">
                        · {formatBytesCompact(seg.bytes)} ({pct}%)
                      </span>
                    </span>
                  );
                })}
              </div>
            </section>
          );
        })()}

        {/* Bottom grid: Connectivity check (7) + Domain fixer (5) on xl+ */}
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
          {/* Domain fixer */}
          <section className="overflow-hidden rounded-xl border border-subtle bg-surface xl:order-2 xl:col-span-5">
            <ProgressBar active={fixBusy} color="emerald" />
            <div className="space-y-3.5 p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Wrench className="h-4 w-4 text-muted" />
                  <h2 className="text-sm font-medium text-primary">Не открывается сайт?</h2>
                </div>
                <SegmentedControl
                  value={fixMode}
                  options={availableFixModes}
                  onChange={setFixMode}
                  disabled={fixBusy}
                />
              </div>
              <form onSubmit={handleFixDomain} className="flex gap-2">
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
                  <input
                    type="text"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="example.com или youtube.com"
                    className="h-9 w-full rounded-lg border border-subtle bg-canvas pl-9 pr-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                  />
                </div>
                <button
                  type="submit"
                  disabled={fixBusy || !domainInput.trim()}
                  className="inline-flex h-9 shrink-0 items-center gap-2 rounded-lg border border-strong bg-elevated px-4 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                >
                  {fixBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  <span>{fixMode === "auto" ? "Починить" : "Применить"}</span>
                </button>
              </form>

              {fixResult && (
                fixResult.needs_vpn ? (
                  <div className="space-y-2.5 rounded-lg border border-blue-500/25 bg-blue-500/10 px-3.5 py-3 text-sm">
                    <div className="flex items-start gap-2.5">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" />
                      <div className="space-y-0.5">
                        <div className="font-mono text-xs text-secondary">{fixResult.domain}</div>
                        <div className="text-xs leading-relaxed text-primary">
                          {fixResult.verdict_reason ||
                            fixResult.detail ||
                            "DPI и SmartDNS не открыли сайт. Скорее всего, он заблокирован по IP или региону, поэтому нужен VPN."}
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleSwitchToVpnMode()}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-blue-500/35 bg-blue-500/15 px-3 text-xs font-medium text-blue-300 transition-colors duration-150 hover:bg-blue-500/25"
                    >
                      <span>Перейти в режим с VPN</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ) : (
                  <div
                    className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm transition-colors duration-150 ${
                      fixResult.ok
                        ? "border-emerald-500/25 bg-emerald-500/10 text-primary"
                        : "border-rose-500/25 bg-rose-500/10 text-rose-200"
                    }`}
                  >
                    {fixResult.ok ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    )}
                    <div className="space-y-0.5">
                      <div className="font-mono text-xs text-secondary">{fixResult.domain}</div>
                      <div className="text-xs leading-relaxed">{fixResult.detail}</div>
                      {fixResult.latency_ms !== null && (
                        <div className="font-mono text-[11px] text-muted tabular-nums">
                          Время ответа: {Math.round(fixResult.latency_ms)} ms
                        </div>
                      )}
                    </div>
                  </div>
                )
              )}

              {userDomainRules.length > 0 && (
                <div className="space-y-2 border-t border-subtle pt-3">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted tabular-nums">
                    Ваши правила ({userDomainRules.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {userDomainRules.map((rule) => {
                      const meta = LAYER_META[rule.action] ?? {
                        label: rule.action,
                        color: "#A1A7B5",
                        badgeClass: "text-secondary bg-elevated border-subtle",
                      };
                      return (
                        <span
                          key={rule.domain}
                          className="inline-flex items-center gap-1.5 rounded-md bg-canvas/80 py-1 pl-2.5 pr-1.5 text-xs text-primary"
                        >
                          <span className="font-mono text-[11px]">{rule.domain}</span>
                          <span
                            className={`rounded-md px-1.5 py-0.5 font-mono text-[10px] leading-none ${meta.badgeClass}`}
                          >
                            {meta.label}
                          </span>
                          <button
                            type="button"
                            onClick={() => void deleteUserDomainRule(rule.domain)}
                            className="rounded-md p-0.5 text-muted transition-colors duration-150 hover:bg-hover hover:text-primary"
                            title={`Удалить правило для ${rule.domain}`}
                            aria-label={`Удалить ${rule.domain}`}
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Quick connectivity check */}
          <section className="overflow-hidden rounded-xl border border-subtle bg-surface xl:order-1 xl:col-span-7">
            <ProgressBar active={isChecking} color="blue" />
            <div className="space-y-3.5 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <Activity className="h-4 w-4 text-muted" />
                  <h2 className="text-sm font-medium text-primary">Проверка доступности</h2>
                  {checkResult && (
                    <span className="text-xs text-secondary tabular-nums">
                      Доступно <strong className="font-medium text-primary">{checkResult.passed}</strong> из{" "}
                      <strong className="font-medium text-primary">{checkResult.total}</strong>
                    </span>
                  )}
                  {formattedCheckedAt && (
                    <span className="font-mono text-[11px] text-muted tabular-nums">
                      {formattedCheckedAt}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {checkResult && checkResult.results.length > serviceGroups.length && (
                    <button
                      type="button"
                      onClick={() => setDetailsExpanded(!showDetails)}
                      className="inline-flex h-8 items-center gap-1 rounded-lg border border-subtle bg-canvas px-2.5 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                    >
                      <span className="tabular-nums">
                        {showDetails ? "Скрыть" : `Подробнее (${checkResult.results.length})`}
                      </span>
                      {showDetails ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void runConnectivityCheck()}
                    disabled={isChecking}
                    className="inline-flex h-8 items-center gap-2 rounded-lg border border-strong bg-elevated px-3.5 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    {isChecking && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>Проверить связь</span>
                  </button>
                </div>
              </div>

              {checkResult ? (
                <div className="space-y-3">
                  {/* Full-width responsive service cards */}
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4 2xl:grid-cols-5">
                    {serviceGroups.map((group) => {
                      const layer = LAYER_META[group.layer] ?? {
                        label: group.layer || "—",
                        color: "#A1A7B5",
                        badgeClass: "text-secondary bg-elevated border-subtle",
                      };
                      const dotClass =
                        group.status === "ok"
                          ? "bg-emerald-400"
                          : group.status === "partial"
                            ? "bg-amber-400"
                            : "bg-rose-400";
                      return (
                        <div
                          key={group.key}
                          className={`flex h-[68px] flex-col justify-between rounded-lg border px-3 py-2.5 transition-colors duration-150 ${
                            group.status === "fail"
                              ? "border-rose-500/30 bg-rose-500/[0.08]"
                              : group.status === "partial"
                                ? "border-amber-500/25 bg-amber-500/[0.06]"
                                : "border-transparent bg-canvas/65 hover:border-subtle hover:bg-hover/60"
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span className={`h-2 w-2 shrink-0 rounded-full ${dotClass}`} />
                            <span className="truncate text-xs font-medium text-primary">
                              {group.label}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className={`rounded-md px-1.5 py-0.5 font-mono text-[9px] uppercase leading-none ${layer.badgeClass}`}
                            >
                              {layer.label}
                            </span>
                            <span className="font-mono text-[11px] text-secondary tabular-nums">
                              {group.latencyMs !== null ? `${Math.round(group.latencyMs)} ms` : "—"}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {/* Expanded individual probes */}
                  {showDetails && (
                    <div className="flex flex-wrap gap-1.5 border-t border-subtle pt-3 animate-fade-slide-in">
                      {checkResult.results.map((item) => {
                        const layer = LAYER_META[item.layer] ?? {
                          label: item.layer || "—",
                          color: "#A1A7B5",
                          badgeClass: "",
                        };
                        return (
                          <div
                            key={item.domain}
                            title={item.error || item.domain}
                            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs ${
                              item.ok
                                ? "border-subtle bg-canvas text-primary"
                                : "border-rose-500/30 bg-rose-500/10 text-rose-200"
                            }`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${item.ok ? "bg-emerald-400" : "bg-rose-400"}`}
                            />
                            <span>{item.label || item.domain}</span>
                            {item.layer && (
                              <span
                                className="font-mono text-[10px] uppercase"
                                style={{ color: layer.color }}
                              >
                                {layer.label}
                              </span>
                            )}
                            {item.latency_ms !== null && (
                              <span className="font-mono text-[10px] text-muted tabular-nums">
                                {Math.round(item.latency_ms)}ms
                              </span>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              ) : (
                <EmptyState
                  icon={Activity}
                  title="Проверка ещё не запускалась"
                  description="Нажмите «Проверить связь», чтобы проверить доступ к YouTube, Discord, Telegram, нейросетям и соцсетям."
                  className="py-7"
                />
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
