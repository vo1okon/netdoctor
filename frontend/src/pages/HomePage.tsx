import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Loader2,
  Lock,
  Power,
  Search,
  Send,
  Sparkles,
  Wrench,
  X,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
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
  dpi: { label: "DPI", color: "#10B981", badgeClass: "text-[#34D399] bg-[#10B981]/15 border-[#10B981]/30" },
  vpn: { label: "VPN", color: "#3B82F6", badgeClass: "text-[#60A5FA] bg-[#3B82F6]/15 border-[#3B82F6]/30" },
  ai: { label: "AI", color: "#A855F7", badgeClass: "text-[#C084FC] bg-[#A855F7]/15 border-[#A855F7]/30" },
  dns: { label: "DNS", color: "#10B981", badgeClass: "text-[#34D399] bg-[#10B981]/15 border-[#10B981]/30" },
  direct: { label: "Direct", color: "#A1A1AA", badgeClass: "text-zinc-300 bg-zinc-700/40 border-zinc-600/40" },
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
  google: "Google",
};

const STACK_MODE_OPTIONS: Array<{ value: StackMode; label: string; activeClass: string }> = [
  { value: "hybrid", label: "С VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "dpi_only", label: "Без VPN", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
];

const DOMAIN_FIX_MODES: Array<{ value: DomainFixMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Автоподбор", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "dns", label: "DNS", activeClass: "bg-[#06B6D4]/20 text-[#22D3EE]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "direct", label: "Напрямую", activeClass: "bg-zinc-700/60 text-zinc-200" },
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
      list.find((x) => x.layer === "ai")?.layer ||
      list.find((x) => x.layer === "vpn")?.layer ||
      list.find((x) => x.layer === "dpi")?.layer ||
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

  const expertMode = Boolean(status?.expert_mode);
  const isRunning = Boolean(status?.running);
  const stackMode: StackMode = status?.stack_mode ?? "hybrid";
  const isDpiOnly = stackMode === "dpi_only";
  const hasSubs = (status?.counts.subscriptions ?? 0) > 0 || (status?.counts.vpn_nodes ?? 0) > 0;
  const activeNode = status?.active_main_node;
  const showDetails = detailsExpanded ?? expertMode;
  const tgProxy = status?.telegram_proxy;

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
      pushToast("error", err instanceof Error ? err.message : "Ошибка подбора обхода");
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
      pushToast("error", err instanceof Error ? err.message : "Ошибка проверки сервисов");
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

  const handleOpenTelegramProxy = async () => {
    try {
      await api.openTelegramProxy();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось открыть Telegram");
    }
  };

  const handleCopyTelegramProxy = async () => {
    const link = tgProxy?.tg_link;
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link);
      pushToast("info", "Ссылка Telegram-прокси скопирована");
    } catch {
      pushToast("error", "Не удалось скопировать ссылку");
    }
  };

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
      pushToast("error", err instanceof Error ? err.message : "Ошибка переключения защиты");
    } finally {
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
      pushToast("error", err instanceof Error ? err.message : "Ошибка смены режима");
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
      pushToast("error", err instanceof Error ? err.message : "Ошибка диагностики домена");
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
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Главная</h1>
        </div>
        {status && !status.admin && (
          <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" />
            Без прав Администратора
          </span>
        )}
      </div>

      {/* Main controller card */}
      <section className="overflow-hidden rounded-lg border border-[#27272A] bg-[#111114]">
        <ProgressBar active={toggleBusy} color={isRunning ? "blue" : "emerald"} />
        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={handleToggleStack}
              disabled={toggleBusy}
              className={`inline-flex h-12 min-w-[136px] items-center justify-center gap-2 rounded-lg border px-5 text-sm font-medium transition-all duration-150 ease-out active:scale-[0.98] disabled:opacity-60 ${
                isRunning
                  ? "border-[#10B981]/50 bg-[#10B981]/15 text-[#10B981] hover:bg-[#10B981]/20"
                  : "border-[#27272A] bg-[#18181B] text-zinc-100 hover:bg-zinc-800"
              }`}
            >
              {toggleBusy ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Power className="h-4 w-4" />
              )}
              <span>{isRunning ? "Выключить" : "Включить"}</span>
            </button>

            <div>
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full transition-colors duration-200 ${
                    isRunning ? "bg-[#10B981]" : "bg-[#71717A]"
                  }`}
                />
                <span className="text-base font-medium text-zinc-100">
                  {isRunning ? "Защита активна" : "Защита остановлена"}
                </span>
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-zinc-400">
                {status?.direct_country && (
                  <span className="font-mono">
                    Регион: <strong className="text-zinc-200">{status.direct_country}</strong>
                  </span>
                )}
                {status?.network_isp && (
                  <span className="truncate max-w-[200px]">{status.network_isp}</span>
                )}
                <span className="font-mono tabular-nums">
                  {status?.counts.domains ?? 0} сайтов · {status?.counts.apps ?? 0} программ
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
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
            {isRunning && tgProxy?.running && tgProxy.tg_link && (
              <div className="ml-auto inline-flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => void handleOpenTelegramProxy()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/35 bg-[#3B82F6]/15 px-3 py-1.5 text-xs font-medium text-[#60A5FA] transition-colors hover:bg-[#3B82F6]/25"
                >
                  <Send className="h-3.5 w-3.5" />
                  <span>Подключить Telegram</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopyTelegramProxy()}
                  title="Скопировать ссылку"
                  aria-label="Скопировать ссылку Telegram-прокси"
                  className="rounded-md border border-[#27272A] bg-[#18181B] p-1.5 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
            )}
          </div>

          {isDpiOnly ? (
            <div className="space-y-3 border-t border-[#27272A] pt-3.5 text-xs">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="inline-flex items-center gap-1.5 rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-2.5 py-1.5 font-mono text-[11px] text-[#34D399]">
                  <span>DPI:</span>
                  <strong className="font-semibold">
                    {status?.active_dpi_strategy || "Авто"}
                  </strong>
                </span>
                <button
                  type="button"
                  onClick={() => void handleDpiCalibrate()}
                  disabled={dpiCalibBusy}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                >
                  {dpiCalibBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5 text-[#10B981]" />
                  )}
                  <span>Подобрать обход</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleDpiHealthCheck()}
                  disabled={dpiHealthBusy}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                >
                  {dpiHealthBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Activity className="h-3.5 w-3.5 text-[#60A5FA]" />
                  )}
                  <span>Проверить сервисы</span>
                </button>
                <span className="ml-auto font-mono text-[11px] text-zinc-500 tabular-nums">
                  Сокеты: <strong className="text-zinc-300">{status?.counts.live_sockets ?? 0}</strong>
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
                        ? "bg-[#10B981]"
                        : item.status === "warn"
                          ? "bg-amber-400"
                          : "bg-[#EF4444]";
                    const borderColor =
                      item.status === "ok"
                        ? "border-[#10B981]/30 bg-[#10B981]/10 text-zinc-100"
                        : item.status === "warn"
                          ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                          : "border-[#EF4444]/35 bg-[#EF4444]/10 text-red-200";
                    return (
                      <span
                        key={key}
                        title={item.detail}
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11px] ${borderColor}`}
                      >
                        <span className={`h-2 w-2 rounded-full ${dotColor}`} />
                        <span>{label}</span>
                        {item.latency_ms !== null && (
                          <span className="text-zinc-400 tabular-nums">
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
            <div className="flex items-center justify-between gap-3 rounded-md border border-[#3B82F6]/25 bg-[#3B82F6]/10 px-3.5 py-2.5 text-xs text-zinc-200">
              <span>Нет VPN-подписки — добавьте ссылку для гибридного режима.</span>
              <button
                type="button"
                onClick={() => onNavigate("vpn")}
                className="inline-flex shrink-0 items-center gap-1 font-medium text-[#60A5FA] hover:text-blue-300"
              >
                Перейти в VPN
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 border-t border-[#27272A] pt-3.5 sm:grid-cols-3 text-xs">
              <div>
                <div className="text-zinc-500">Активная нода</div>
                <div className="mt-1 flex items-center gap-2 font-mono text-zinc-200">
                  {activeNode ? (
                    <>
                      <span className="truncate text-[#3B82F6]">
                        {cleanNodeName(activeNode.display_name, activeNode.tag)}
                      </span>
                      {activeNode.region && activeNode.region !== "other" && (
                        <span className="rounded bg-[#18181B] px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                          {activeNode.region}
                        </span>
                      )}
                    </>
                  ) : (
                    <span className="text-zinc-500">Автовыбор</span>
                  )}
                </div>
              </div>
              <div>
                <div className="text-zinc-500">Задержка</div>
                <div className="mt-1 font-mono text-zinc-200 tabular-nums">
                  {activeNode?.ping_ms != null ? `${Math.round(activeNode.ping_ms)} ms` : "—"}
                </div>
              </div>
              <div>
                <div className="text-zinc-500">Сокеты</div>
                <div className="mt-1 font-mono text-zinc-200 tabular-nums">
                  {status?.counts.live_sockets ?? 0}
                </div>
              </div>
            </div>
          )}

          {status?.dns_alert && (
            <div className="flex items-start gap-2 rounded-md border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-2 text-xs text-red-300">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-[#EF4444]" />
              <span>{status.dns_alert}</span>
            </div>
          )}
        </div>
      </section>

      {/* Live Traffic & Channels card */}
      {(() => {
        const traffic = status?.traffic;
        const downBps = isRunning ? (traffic?.down_bps ?? 0) : 0;
        const upBps = isRunning ? (traffic?.up_bps ?? 0) : 0;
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
        const bypassPct = isRunning ? (traffic?.bypass_vpn_percent ?? null) : null;
        const demotedCount = Number(traffic?.demoted_count ?? 0);

        const W = 420;
        const H = 56;
        const PAD = 3;
        const samples =
          isRunning && trafficHistory.length > 0
            ? trafficHistory
            : [{ up: 0, down: 0 }, { up: 0, down: 0 }];
        const padded = samples.length === 1 ? [samples[0], samples[0]] : samples;
        const peak = Math.max(
          16 * 1024,
          ...padded.map((s) => Math.max(s.down, s.up))
        );
        const toPts = (key: "down" | "up") =>
          padded
            .map((s, idx) => {
              const x = (idx / Math.max(1, padded.length - 1)) * W;
              const y = H - PAD - (Math.min(peak, s[key]) / peak) * (H - PAD * 2);
              return `${x.toFixed(1)},${y.toFixed(1)}`;
            })
            .join(" ");
        const downPts = toPts("down");
        const upPts = toPts("up");
        const downArea = `0,${H} ${downPts} ${W},${H}`;

        const layerSegments = isDpiOnly
          ? [
              {
                key: "direct",
                label: "Напрямую",
                bytes: layerBytes.direct,
                sockets: layers.direct,
                tip: "Локальные сайты, банки, игры и CDN — родная скорость",
                dot: "bg-zinc-400",
                bar: "bg-zinc-400",
              },
              {
                key: "dpi",
                label: "DPI",
                bytes: layerBytes.dpi,
                sockets: layers.dpi,
                tip: "YouTube, Discord и др. — обход блокировок через winws2",
                dot: "bg-[#10B981]",
                bar: "bg-[#10B981]",
              },
              {
                key: "dns",
                label: "DNS (SmartDNS)",
                bytes: layerBytes.dns ?? 0,
                sockets: layers.dns ?? 0,
                tip: "Сервисы, открывающиеся через SmartDNS как запасной 3-й шаг",
                dot: "bg-[#06B6D4]",
                bar: "bg-[#06B6D4]",
              },
            ]
          : [
              {
                key: "direct",
                label: "Напрямую",
                bytes: layerBytes.direct,
                sockets: layers.direct,
                tip: "Локальные сайты, банки, игры и CDN — родная скорость без VPN",
                dot: "bg-zinc-400",
                bar: "bg-zinc-400",
              },
              {
                key: "dpi",
                label: "DPI",
                bytes: layerBytes.dpi,
                sockets: layers.dpi,
                tip: "YouTube, Discord и др. — обход без VPN на полной скорости",
                dot: "bg-[#10B981]",
                bar: "bg-[#10B981]",
              },
              {
                key: "vpn",
                label: "VPN",
                bytes: layerBytes.vpn,
                sockets: layers.vpn,
                tip: "Сайты с блокировкой по IP и гео-ограничениями",
                dot: "bg-[#3B82F6]",
                bar: "bg-[#3B82F6]",
              },
              {
                key: "ai",
                label: "AI",
                bytes: layerBytes.ai,
                sockets: layers.ai,
                tip: "ChatGPT, Claude, Gemini — выделенный чистый маршрут для нейросетей",
                dot: "bg-[#A855F7]",
                bar: "bg-[#A855F7]",
              },
            ];
        const totalLayerBytes = layerSegments.reduce((acc, seg) => acc + seg.bytes, 0);

        return (
          <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 sm:p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <h2 className="text-sm font-medium text-zinc-100">Трафик и каналы</h2>
                {stackMode === "hybrid" && isRunning && totalLayerBytes > 0 && bypassPct !== null && (
                  <span className="rounded-full border border-[#10B981]/35 bg-[#10B981]/15 px-2 py-0.5 font-mono text-[10px] font-medium text-[#34D399] tabular-nums">
                    Мимо VPN: {Math.round(bypassPct)}%
                  </span>
                )}
                {stackMode === "hybrid" && demotedCount > 0 && (
                  <span className="rounded-full border border-[#3B82F6]/35 bg-[#3B82F6]/15 px-2 py-0.5 font-mono text-[10px] font-medium text-[#60A5FA] tabular-nums">
                    Разгружено: {demotedCount}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums">
                <span className={isRunning ? "text-[#34D399]" : "text-zinc-500"}>
                  ↓ {formatSpeed(downBps)}
                </span>
                <span className={isRunning ? "text-[#60A5FA]" : "text-zinc-500"}>
                  ↑ {formatSpeed(upBps)}
                </span>
                <span className="text-zinc-500">{formatUptime(uptimeSec)}</span>
              </div>
            </div>

            <div className="mt-3 h-14 w-full overflow-hidden rounded-md border border-[#27272A]/70 bg-[#09090B]">
              <svg
                viewBox={`0 0 ${W} ${H}`}
                preserveAspectRatio="none"
                className="h-full w-full"
                aria-hidden="true"
              >
                {isRunning ? (
                  <>
                    <polygon points={downArea} fill="rgba(16, 185, 129, 0.14)" />
                    <polyline
                      points={upPts}
                      fill="none"
                      stroke="#3B82F6"
                      strokeWidth="1.5"
                      strokeLinejoin="round"
                      strokeLinecap="round"
                      vectorEffect="non-scaling-stroke"
                    />
                    <polyline
                      points={downPts}
                      fill="none"
                      stroke="#10B981"
                      strokeWidth="1.75"
                      strokeLinejoin="round"
                      strokeLinecap="round"
                      vectorEffect="non-scaling-stroke"
                    />
                  </>
                ) : (
                  <line
                    x1="0"
                    y1={H - PAD}
                    x2={W}
                    y2={H - PAD}
                    stroke="#27272A"
                    strokeWidth="1.5"
                    vectorEffect="non-scaling-stroke"
                  />
                )}
              </svg>
            </div>

            <div className="mt-3 space-y-2">
              <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                {totalLayerBytes > 0 &&
                  layerSegments.map((seg) =>
                    seg.bytes > 0 ? (
                      <div
                        key={seg.key}
                        className={`h-full ${seg.bar} transition-all duration-300`}
                        style={{ width: `${(seg.bytes / totalLayerBytes) * 100}%` }}
                      />
                    ) : null
                  )}
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 text-[11px] font-mono tabular-nums">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                  {layerSegments.map((seg) => {
                    const pct =
                      totalLayerBytes > 0 ? Math.round((seg.bytes / totalLayerBytes) * 100) : 0;
                    return (
                      <span
                        key={seg.key}
                        title={`Активных сокетов: ${seg.sockets}`}
                        className="inline-flex items-center gap-1.5 text-zinc-400"
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${isRunning ? seg.dot : "bg-zinc-600"}`}
                        />
                        <span>{seg.label}</span>
                        <InfoTip text={seg.tip} />
                        <span className={isRunning ? "text-zinc-200" : "text-zinc-500"}>
                          {formatBytesCompact(seg.bytes)}
                        </span>
                        <span className="text-zinc-500">({pct}%)</span>
                      </span>
                    );
                  })}
                </div>
                <span className="text-zinc-500">
                  За сессию: ↓ {formatBytesCompact(sessDown)} · ↑ {formatBytesCompact(sessUp)}
                </span>
              </div>
            </div>
          </section>
        );
      })()}

      {/* Bottom grid: Connectivity check (7) + Domain fixer (5) on xl+ */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 items-start">
      {/* Domain fixer */}
      <section className="overflow-hidden rounded-lg border border-[#27272A] bg-[#111114] xl:col-span-5 xl:order-2">
        <ProgressBar active={fixBusy} color="emerald" />
        <div className="p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Wrench className="h-4 w-4 text-zinc-400" />
              <h2 className="text-sm font-medium text-zinc-100">Не открывается сайт?</h2>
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
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="example.com или youtube.com"
                className="w-full rounded-md border border-[#27272A] bg-[#09090B] py-2 pl-9 pr-3 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={fixBusy || !domainInput.trim()}
              className="inline-flex items-center gap-2 rounded-md border border-[#27272A] bg-[#18181B] px-4 py-2 text-sm font-medium text-zinc-100 transition-all duration-150 ease-out hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
            >
              {fixBusy && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>{fixMode === "auto" ? "Починить" : "Применить"}</span>
            </button>
          </form>

          {fixResult && (
            fixResult.needs_vpn ? (
              <div className="rounded-md border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-3.5 py-3 text-sm space-y-2.5">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-[#60A5FA]" />
                  <div className="space-y-0.5">
                    <div className="font-mono text-xs text-zinc-300">{fixResult.domain}</div>
                    <div className="text-sm text-zinc-100">
                      {fixResult.verdict_reason ||
                        fixResult.detail ||
                        "DPI и текущий SmartDNS не пробили блокировку — вероятно, сайт заблокирован по IP или региону. Для надёжного доступа нужен VPN"}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleSwitchToVpnMode()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/20 px-3 py-1.5 text-xs font-medium text-[#60A5FA] transition-colors hover:bg-[#3B82F6]/30"
                >
                  <span>Перейти в режим с VPN</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <div
                className={`flex items-start gap-2.5 rounded-md border px-3.5 py-2.5 text-sm transition-colors ${
                  fixResult.ok
                    ? "border-[#10B981]/30 bg-[#10B981]/10 text-zinc-100"
                    : "border-[#EF4444]/30 bg-[#EF4444]/10 text-red-200"
                }`}
              >
                {fixResult.ok ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-[#10B981]" />
                ) : (
                  <XCircle className="h-4 w-4 shrink-0 mt-0.5 text-[#EF4444]" />
                )}
                <div className="space-y-0.5">
                  <div className="font-mono text-xs text-zinc-300">{fixResult.domain}</div>
                  <div className="text-sm">{fixResult.detail}</div>
                  {fixResult.latency_ms !== null && (
                    <div className="font-mono text-xs text-zinc-400 tabular-nums">
                      Время ответа: {Math.round(fixResult.latency_ms)} ms
                    </div>
                  )}
                </div>
              </div>
            )
          )}

          {userDomainRules.length > 0 && (
            <div className="space-y-1.5 border-t border-[#27272A] pt-3">
              <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                Ваши правила ({userDomainRules.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {userDomainRules.map((rule) => {
                  const meta = LAYER_META[rule.action] ?? {
                    label: rule.action,
                    color: "#71717A",
                    badgeClass: "text-zinc-300 bg-zinc-700/40 border-zinc-600/40",
                  };
                  return (
                    <span
                      key={rule.domain}
                      className="inline-flex items-center gap-1.5 rounded-full border border-[#27272A] bg-[#09090B] py-1 pl-2.5 pr-1.5 text-xs text-zinc-200"
                    >
                      <span className="font-mono text-[11px]">{rule.domain}</span>
                      <span
                        className={`rounded-full border px-1.5 py-0 font-mono text-[10px] ${meta.badgeClass}`}
                      >
                        {meta.label}
                      </span>
                      <button
                        type="button"
                        onClick={() => void deleteUserDomainRule(rule.domain)}
                        className="rounded-full p-0.5 text-zinc-500 transition-colors hover:bg-[#18181B] hover:text-zinc-100"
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
      <section className="overflow-hidden rounded-lg border border-[#27272A] bg-[#111114] xl:col-span-7 xl:order-1">
        <ProgressBar active={isChecking} color="blue" />
        <div className="p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <Activity className="h-4 w-4 text-zinc-400" />
              <h2 className="text-sm font-medium text-zinc-100">Проверка доступности</h2>
              {checkResult && (
                <span className="text-xs text-zinc-400 tabular-nums">
                  Доступно <strong className="text-zinc-200">{checkResult.passed}</strong> из{" "}
                  <strong className="text-zinc-200">{checkResult.total}</strong>
                </span>
              )}
              {formattedCheckedAt && (
                <span className="font-mono text-[11px] text-zinc-500 tabular-nums">
                  {formattedCheckedAt}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {checkResult && checkResult.results.length > serviceGroups.length && (
                <button
                  type="button"
                  onClick={() => setDetailsExpanded(!showDetails)}
                  className="inline-flex items-center gap-1 rounded-md border border-[#27272A] bg-[#09090B] px-2.5 py-1.5 text-xs text-zinc-400 transition-colors hover:text-zinc-100"
                >
                  <span>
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
                className="inline-flex items-center gap-2 rounded-md border border-[#27272A] bg-[#18181B] px-3.5 py-1.5 text-xs font-medium text-zinc-100 transition-all duration-150 ease-out hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
              >
                {isChecking && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>Проверить связь</span>
              </button>
            </div>
          </div>

          {checkResult ? (
            <div className="space-y-3">
              {/* Full-width responsive service cards */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 2xl:grid-cols-5 gap-2.5">
                {serviceGroups.map((group) => {
                  const layer = LAYER_META[group.layer] ?? {
                    label: group.layer || "—",
                    color: "#71717A",
                    badgeClass: "text-zinc-400 bg-zinc-800/50 border-zinc-700/50",
                  };
                  const dotColor =
                    group.status === "ok"
                      ? "#10B981"
                      : group.status === "partial"
                        ? "#F59E0B"
                        : "#EF4444";
                  return (
                    <div
                      key={group.key}
                      className={`flex h-[68px] flex-col justify-between rounded-md border px-3 py-2.5 transition-colors ${
                        group.status === "fail"
                          ? "border-[#EF4444]/40 bg-[#EF4444]/10"
                          : group.status === "partial"
                            ? "border-amber-500/35 bg-amber-500/5"
                            : "border-[#27272A] bg-[#09090B]"
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ backgroundColor: dotColor }}
                        />
                        <span className="truncate text-xs font-medium text-zinc-100">
                          {group.label}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[9px] leading-none uppercase ${layer.badgeClass}`}
                        >
                          {layer.label}
                        </span>
                        <span className="font-mono text-[11px] text-zinc-400 tabular-nums">
                          {group.latencyMs !== null ? `${Math.round(group.latencyMs)} ms` : "—"}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Expanded individual probes */}
              {showDetails && (
                <div className="flex flex-wrap gap-2 border-t border-[#27272A] pt-3 animate-fade-slide-in">
                  {checkResult.results.map((item) => {
                    const layer = LAYER_META[item.layer] ?? {
                      label: item.layer || "—",
                      color: "#71717A",
                      badgeClass: "",
                    };
                    return (
                      <div
                        key={item.domain}
                        title={item.error || item.domain}
                        className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs ${
                          item.ok
                            ? "border-[#27272A] bg-[#18181B] text-zinc-100"
                            : "border-[#EF4444]/40 bg-[#EF4444]/10 text-red-200"
                        }`}
                      >
                        <span
                          className="h-1.5 w-1.5 rounded-full"
                          style={{ backgroundColor: item.ok ? "#10B981" : "#EF4444" }}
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
                          <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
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
            <p className="text-xs text-zinc-500">
              Нажмите «Проверить связь», чтобы проверить YouTube, Discord, Telegram, AI и соцсети.
            </p>
          )}
        </div>
      </section>
      </div>
      </div>
    </div>
  );
}
