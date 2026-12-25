import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bug,
  Copy,
  FolderOpen,
  Loader2,
  MoreHorizontal,
  Pause,
  Pin,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type {
  MonitorConnectionItem,
  MonitorLogsResponse,
  MonitorSiteItem,
  MonitorSiteProbeResponse,
  SiteDiagnosis,
} from "../types";

type MonitorTab = "sites" | "connections" | "logs";
type LayerFilter = "all" | "dpi" | "vpn" | "ai" | "direct";
type LogSource = "netdoctor" | "sing-box" | "xray" | "winws2-tcp" | "winws2-udp";
type LogLevelFilter = "all" | "warn";
type SiteRouteMode = "auto" | "dpi" | "vpn" | "ai" | "direct";

const TAB_OPTS: Array<{ value: MonitorTab; label: string; activeClass: string }> = [
  { value: "sites", label: "Сайты", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "connections", label: "Активные подключения", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "logs", label: "Логи", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
];

const LAYER_OPTS: Array<{ value: LayerFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "ai", label: "AI", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "direct", label: "Direct", activeClass: "bg-zinc-700/60 text-zinc-200" },
];

const LOG_SOURCE_OPTS: Array<{ value: LogSource; label: string; activeClass: string }> = [
  { value: "netdoctor", label: "netdoctor", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "sing-box", label: "sing-box", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "xray", label: "xray", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "winws2-tcp", label: "winws2-tcp", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "winws2-udp", label: "winws2-udp", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
];

const LOG_LEVEL_OPTS: Array<{ value: LogLevelFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "warn", label: "WARN/ERROR", activeClass: "bg-amber-500/20 text-amber-300" },
];

const INSPECTOR_MODE_OPTS: Array<{ value: SiteRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "ai", label: "AI", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "direct", label: "Напрямую", activeClass: "bg-zinc-700/60 text-zinc-200" },
];

const LAYER_BADGE: Record<string, { label: string; cls: string }> = {
  dpi: { label: "DPI", cls: "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]" },
  vpn: { label: "VPN", cls: "border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#60A5FA]" },
  ai: { label: "AI", cls: "border-[#A855F7]/30 bg-[#A855F7]/15 text-[#C084FC]" },
  dns: { label: "DNS", cls: "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]" },
  direct: { label: "Direct", cls: "border-zinc-600/40 bg-zinc-700/40 text-zinc-300" },
  block: { label: "Block", cls: "border-[#EF4444]/30 bg-[#EF4444]/15 text-[#F87171]" },
};

const DIAGNOSIS_BADGE: Record<SiteDiagnosis, string> = {
  ok: "border-[#22C55E]/30 bg-[#22C55E]/15 text-[#4ADE80]",
  offloaded: "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]",
  dpi_rst: "border-[#EF4444]/30 bg-[#EF4444]/15 text-[#F87171]",
  timeout: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  geo_403: "border-[#A855F7]/30 bg-[#A855F7]/15 text-[#C084FC]",
  dns_poison: "border-[#EF4444]/30 bg-[#EF4444]/15 text-[#F87171]",
  unknown: "border-zinc-600/40 bg-zinc-700/30 text-zinc-400",
};

function formatBytes(n: number): string {
  if (!n || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function MonitorPage() {
  const { pushToast } = useAppState();
  const [tab, setTab] = useState<MonitorTab>("sites");

  // Sites state
  const [sites, setSites] = useState<MonitorSiteItem[]>([]);
  const [availableStrategies, setAvailableStrategies] = useState<string[]>([]);
  const [sitesLoading, setSitesLoading] = useState(false);
  const [siteQuery, setSiteQuery] = useState("");
  const [siteLayer, setSiteLayer] = useState<LayerFilter>("all");
  const [problemsOnly, setProblemsOnly] = useState(false);
  const [maintOpen, setMaintOpen] = useState(false);
  const [maintBusy, setMaintBusy] = useState(false);
  const [selectedSite, setSelectedSite] = useState<MonitorSiteItem | null>(null);
  const [inspectorMode, setInspectorMode] = useState<SiteRouteMode>("auto");
  const [inspectorStrategy, setInspectorStrategy] = useState("");
  const [inspectorBusy, setInspectorBusy] = useState(false);
  const [autopickHostBusy, setAutopickHostBusy] = useState<string | null>(null);
  const [probeResult, setProbeResult] = useState<MonitorSiteProbeResponse | null>(null);

  // Connections state
  const [connections, setConnections] = useState<MonitorConnectionItem[]>([]);
  const [processes, setProcesses] = useState<string[]>([]);
  const [connProcess, setConnProcess] = useState("");
  const [connLoading, setConnLoading] = useState(false);
  const [connPaused, setConnPaused] = useState(false);
  const [connQuery, setConnQuery] = useState("");
  const [connLayer, setConnLayer] = useState<LayerFilter>("all");

  // Logs state
  const [logSource, setLogSource] = useState<LogSource>("netdoctor");
  const [logLevel, setLogLevel] = useState<LogLevelFilter>("all");
  const [logQuery, setLogQuery] = useState("");
  const [logData, setLogData] = useState<MonitorLogsResponse | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [bundleBusy, setBundleBusy] = useState(false);
  const logBoxRef = useRef<HTMLDivElement | null>(null);

  const loadSites = useCallback(
    async (silent = false) => {
      if (!silent) setSitesLoading(true);
      try {
        const res = await api.getMonitorSites({
          q: siteQuery.trim(),
          layer: siteLayer,
          limit: 300,
          problems_only: problemsOnly,
        });
        setSites(res.items);
        setAvailableStrategies(res.available_strategies);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить домены");
        }
      } finally {
        setSitesLoading(false);
      }
    },
    [problemsOnly, pushToast, siteLayer, siteQuery]
  );

  const loadConnections = useCallback(
    async (silent = false) => {
      if (!silent) setConnLoading(true);
      try {
        const res = await api.getMonitorConnections({
          q: connQuery.trim(),
          layer: connLayer,
          process: connProcess || undefined,
        });
        setConnections(res.items);
        setProcesses(res.processes);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить подключения");
        }
      } finally {
        setConnLoading(false);
      }
    },
    [connLayer, connProcess, connQuery, pushToast]
  );

  const loadLogs = useCallback(
    async (silent = false) => {
      if (!silent) setLogLoading(true);
      try {
        const res = await api.getMonitorLogs({ source: logSource, tail: 250, level: logLevel });
        setLogData(res);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось прочитать лог");
        }
      } finally {
        setLogLoading(false);
      }
    },
    [logLevel, logSource, pushToast]
  );

  useEffect(() => {
    if (tab === "sites") void loadSites();
  }, [tab, loadSites]);

  useEffect(() => {
    if (tab !== "connections") return;
    void loadConnections();
    if (connPaused) return;
    const id = window.setInterval(() => {
      void loadConnections(true);
    }, 2000);
    return () => window.clearInterval(id);
  }, [tab, connPaused, loadConnections]);

  useEffect(() => {
    if (tab === "logs") void loadLogs();
  }, [tab, loadLogs]);

  const visibleLogs = useMemo(() => {
    const lines = logData?.lines ?? [];
    const q = logQuery.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((l) => l.text.toLowerCase().includes(q));
  }, [logData, logQuery]);

  useEffect(() => {
    if (tab === "logs" && autoScroll && logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight;
    }
  }, [tab, autoScroll, visibleLogs]);

  const openInspector = useCallback(
    (site: MonitorSiteItem) => {
      setSelectedSite(site);
      setProbeResult(null);
      const rawLayer = site.effective_layer.toLowerCase();
      if (!site.pinned) {
        setInspectorMode("auto");
      } else if (rawLayer === "dpi" || rawLayer === "vpn" || rawLayer === "ai" || rawLayer === "direct") {
        setInspectorMode(rawLayer);
      } else {
        setInspectorMode("auto");
      }
      setInspectorStrategy(site.strategy_id ?? availableStrategies[0] ?? "");
    },
    [availableStrategies]
  );

  const openInspectorForHost = useCallback(
    async (host: string, layerHint?: string, strategyHint?: string) => {
      const clean = host.trim().toLowerCase();
      if (!clean || clean === "—") return;
      const existing = sites.find((s) => s.domain === clean);
      let strats = availableStrategies;
      if (strats.length === 0) {
        try {
          const res = await api.getMonitorSites({ q: clean, limit: 20 });
          if (res.available_strategies.length > 0) {
            strats = res.available_strategies;
            setAvailableStrategies(res.available_strategies);
          }
          const matched = res.items.find((it) => it.domain === clean);
          if (matched) {
            setSelectedSite(matched);
            setProbeResult(null);
            const ml = matched.effective_layer.toLowerCase();
            setInspectorMode(
              matched.pinned && (ml === "dpi" || ml === "vpn" || ml === "ai" || ml === "direct")
                ? ml
                : "auto"
            );
            setInspectorStrategy(matched.strategy_id ?? strats[0] ?? "");
            return;
          }
        } catch {
          // fall back to synthetic site item from connection
        }
      }
      if (existing) {
        openInspector(existing);
        return;
      }
      const fallbackLayer = (layerHint || "direct").toLowerCase();
      const synthetic: MonitorSiteItem = {
        domain: clean,
        effective_layer: fallbackLayer,
        strategy_id: strategyHint && strategyHint !== "—" ? strategyHint : null,
        status: "active",
        pinned: false,
        ttfb_ms: null,
        consecutive_fails: 0,
        updated_at: "",
        diagnosis: "unknown",
        diagnosis_label: "Активное подключение",
        has_problem: false,
      };
      setSelectedSite(synthetic);
      setProbeResult(null);
      setInspectorMode(
        fallbackLayer === "dpi" || fallbackLayer === "vpn" || fallbackLayer === "ai" || fallbackLayer === "direct"
          ? fallbackLayer
          : "auto"
      );
      setInspectorStrategy(synthetic.strategy_id ?? strats[0] ?? "");
    },
    [availableStrategies, openInspector, sites]
  );

  const applyInspector = async (modeOverride?: SiteRouteMode) => {
    if (!selectedSite) return;
    const mode = modeOverride ?? inspectorMode;
    setInspectorBusy(true);
    try {
      const res = await api.updateMonitorSite(selectedSite.domain, {
        mode,
        strategy_id: mode === "dpi" && inspectorStrategy ? inspectorStrategy : null,
      });
      pushToast("info", `${selectedSite.domain}: установлен режим ${mode.toUpperCase()}`);
      await loadSites(true);
      if (tab === "connections") {
        void loadConnections(true);
      }
      const updated = (res.data?.site as MonitorSiteItem | undefined) ?? undefined;
      if (mode === "auto") {
        setSelectedSite(null);
      } else if (updated) {
        setSelectedSite(updated);
        if (updated.strategy_id) setInspectorStrategy(updated.strategy_id);
      } else {
        setSelectedSite((prev) =>
          prev
            ? {
                ...prev,
                effective_layer: mode,
                pinned: true,
                strategy_id: mode === "dpi" ? inspectorStrategy || prev.strategy_id : prev.strategy_id,
              }
            : prev
        );
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка сохранения маршрута");
    } finally {
      setInspectorBusy(false);
    }
  };

  const probeInspectorNow = async () => {
    if (!selectedSite) return;
    setInspectorBusy(true);
    try {
      const res = await api.probeMonitorSite(selectedSite.domain);
      setProbeResult(res);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка проверки домена");
    } finally {
      setInspectorBusy(false);
    }
  };

  const autopickDomain = async (domain: string, updateInspector = false) => {
    const clean = domain.trim().toLowerCase();
    if (!clean || clean === "—") return;
    if (updateInspector) {
      setInspectorBusy(true);
    } else {
      setAutopickHostBusy(clean);
    }
    try {
      const res = await api.autopickMonitorSite(clean);
      pushToast(res.ok ? "info" : "warn", `${res.domain}: ${res.message}`);
      await loadSites(true);
      if (tab === "connections") {
        void loadConnections(true);
      }
      if (updateInspector && selectedSite?.domain === clean) {
        if (res.site) {
          setSelectedSite(res.site);
        } else {
          setSelectedSite((prev) =>
            prev
              ? {
                  ...prev,
                  effective_layer: res.effective_layer,
                  strategy_id: res.strategy_id,
                  diagnosis: res.diagnosis,
                  diagnosis_label: res.diagnosis_label,
                  ttfb_ms: res.latency_ms,
                }
              : prev
          );
        }
        const eff = res.effective_layer.toLowerCase();
        if (eff === "dpi" || eff === "vpn" || eff === "ai" || eff === "direct") {
          setInspectorMode(eff);
        }
        if (res.strategy_id) {
          setInspectorStrategy(res.strategy_id);
        }
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка автоподбора");
    } finally {
      if (updateInspector) {
        setInspectorBusy(false);
      } else {
        setAutopickHostBusy(null);
      }
    }
  };

  const autoFixInspectorDomain = async () => {
    if (!selectedSite) return;
    await autopickDomain(selectedSite.domain, true);
  };

  const forgetInspectorDomain = async () => {
    if (!selectedSite) return;
    setInspectorBusy(true);
    try {
      await api.deleteMonitorSite(selectedSite.domain);
      pushToast("info", `Домен ${selectedSite.domain} удалён из кэша`);
      setSelectedSite(null);
      await loadSites(true);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось удалить домен");
    } finally {
      setInspectorBusy(false);
    }
  };

  const runMaintenance = async (action: "reset_problematic" | "clear_unpinned") => {
    setMaintOpen(false);
    setMaintBusy(true);
    try {
      const res = await api.maintainMonitorSites(action);
      pushToast("info", res.message);
      await loadSites(true);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка обслуживания кэша");
    } finally {
      setMaintBusy(false);
    }
  };

  const quickPinHost = async (host: string, mode: "dpi" | "vpn" | "direct") => {
    const clean = host.trim();
    if (!clean || clean === "—") return;
    try {
      await api.updateMonitorSite(clean, { mode });
      pushToast("info", `${clean} закреплён в ${mode.toUpperCase()}`);
      void loadSites(true);
      if (tab === "connections") {
        void loadConnections(true);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось закрепить хост");
    }
  };

  const copyLogs = async () => {
    const text = visibleLogs.map((l) => l.text).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      pushToast("info", "Логи скопированы");
    } catch {
      pushToast("error", "Не удалось скопировать в буфер обмена");
    }
  };

  const openLogsFolder = async () => {
    try {
      const res = await api.getMonitorLogsDir();
      if (window.pywebview?.api?.reveal_path) {
        await window.pywebview.api.reveal_path(res.path);
      } else {
        pushToast("info", `Папка логов: ${res.path}`);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось открыть папку логов");
    }
  };

  const createBugReport = async () => {
    setBundleBusy(true);
    try {
      const res = await api.createDiagnosticsBundle("Из раздела Логи (Монитор сети)");
      pushToast("info", `Баг-репорт создан: ${res.path}`);
      if (window.pywebview?.api?.reveal_path && res.path) {
        await window.pywebview.api.reveal_path(res.path);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось создать баг-репорт");
    } finally {
      setBundleBusy(false);
    }
  };

  return (
    <div className="flex h-full min-h-0 w-full flex-col gap-4 px-6 py-5">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Монитор сети</h1>
          <p className="text-sm text-zinc-500">Решения по доменам, живые подключения и журналы</p>
        </div>
        <SegmentedControl value={tab} options={TAB_OPTS} onChange={setTab} size="md" />
      </div>

      {/* Sub-tab 1: Sites */}
      {tab === "sites" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={siteQuery}
                onChange={(e) => setSiteQuery(e.target.value)}
                placeholder="Поиск по домену или стратегии..."
                className="w-full rounded-md border border-[#27272A] bg-[#111114] py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
            <SegmentedControl value={siteLayer} options={LAYER_OPTS} onChange={setSiteLayer} />
            <button
              type="button"
              onClick={() => setProblemsOnly((v) => !v)}
              className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                problemsOnly
                  ? "border-[#EF4444]/40 bg-[#EF4444]/15 text-[#F87171]"
                  : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              Только проблемные
            </button>
            <div className="relative">
              <button
                type="button"
                disabled={maintBusy}
                onClick={() => setMaintOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
              >
                <MoreHorizontal className="h-3.5 w-3.5" />
                <span>Обслуживание</span>
              </button>
              {maintOpen && (
                <div
                  className="absolute right-0 z-20 mt-1 w-56 rounded-md border border-[#27272A] bg-[#111114] py-1 shadow-xl"
                  onMouseLeave={() => setMaintOpen(false)}
                >
                  <button
                    type="button"
                    onClick={() => void runMaintenance("reset_problematic")}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-zinc-200 hover:bg-[#18181B]"
                  >
                    <RotateCcw className="h-3.5 w-3.5 text-amber-300" />
                    <span>Сбросить проблемные</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void runMaintenance("clear_unpinned")}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-[#F87171] hover:bg-[#18181B]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>Очистить неподтверждённые</span>
                  </button>
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => void loadSites()}
              className="rounded-md border border-[#27272A] bg-[#18181B] p-1.5 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${sitesLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          {sitesLoading && sites.length === 0 ? (
            <SkeletonRows count={8} heightClass="h-10" />
          ) : sites.length === 0 ? (
            <div className="rounded-lg border border-dashed border-[#27272A] bg-[#111114] py-10 text-center text-xs text-zinc-500">
              Домены не найдены
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-[#27272A] bg-[#111114]">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 z-10 border-b border-[#27272A] bg-[#0D0D10] text-[11px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-3.5 py-2 font-medium">Домен</th>
                    <th className="px-3 py-2 font-medium">Слой</th>
                    <th className="px-3 py-2 font-medium">Диагноз</th>
                    <th className="px-3 py-2 font-medium">Стратегия</th>
                    <th className="px-3 py-2 text-right font-medium">TTFB</th>
                    <th className="px-3 py-2 text-right font-medium">Статус</th>
                    <th className="px-3.5 py-2 text-right font-medium">Действия</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#27272A]">
                  {sites.map((site) => {
                    const badge = LAYER_BADGE[site.effective_layer] ?? {
                      label: site.effective_layer,
                      cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                    };
                    const diagCls = DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown;
                    const isAutopicking = autopickHostBusy === site.domain;
                    return (
                      <tr
                        key={site.domain}
                        onClick={() => openInspector(site)}
                        className="group cursor-pointer transition-colors hover:bg-[#18181B]/70"
                      >
                        <td className="px-3.5 py-2 font-mono text-zinc-100">{site.domain}</td>
                        <td className="px-3 py-2">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}
                          >
                            {badge.label}
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${diagCls}`}>
                            {site.diagnosis_label}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-zinc-400">
                          {site.strategy_id || "—"}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-zinc-400 tabular-nums">
                          {site.ttfb_ms !== null ? `${Math.round(site.ttfb_ms)} ms` : "—"}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {site.pinned ? (
                            <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                              <Pin className="h-2.5 w-2.5" />
                              pin
                            </span>
                          ) : site.status === "offloaded" ? (
                            <span className="rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399]">
                              offloaded
                            </span>
                          ) : (
                            <span className="font-mono text-[10px] text-zinc-500">{site.status}</span>
                          )}
                        </td>
                        <td
                          className="px-3.5 py-1.5 text-right whitespace-nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={isAutopicking}
                              onClick={() => void autopickDomain(site.domain)}
                              title="Автоподбор стратегии"
                              className="inline-flex items-center gap-1 rounded border border-[#A855F7]/30 bg-[#A855F7]/10 px-1.5 py-0.5 text-[10px] font-medium text-[#C084FC] transition-colors hover:bg-[#A855F7]/20 disabled:opacity-50"
                            >
                              {isAutopicking ? (
                                <Loader2 className="h-2.5 w-2.5 animate-spin" />
                              ) : (
                                <Sparkles className="h-2.5 w-2.5" />
                              )}
                              <span>Автоподбор</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void quickPinHost(site.domain, "dpi")}
                              className="rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399] hover:bg-[#10B981]/20"
                            >
                              DPI
                            </button>
                            <button
                              type="button"
                              onClick={() => void quickPinHost(site.domain, "vpn")}
                              className="rounded border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#60A5FA] hover:bg-[#3B82F6]/20"
                            >
                              VPN
                            </button>
                            <button
                              type="button"
                              onClick={() => void quickPinHost(site.domain, "direct")}
                              className="rounded border border-zinc-600/40 bg-zinc-700/30 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 hover:bg-zinc-700/50"
                            >
                              Direct
                            </button>
                            <button
                              type="button"
                              onClick={() => openInspector(site)}
                              title="Стратегия / Инспектор"
                              className="inline-flex items-center justify-center rounded border border-[#27272A] bg-[#18181B] p-1 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                            >
                              <SlidersHorizontal className="h-3 w-3" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Sub-tab 2: Active connections */}
      {tab === "connections" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <div className="relative min-w-[180px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={connQuery}
                onChange={(e) => setConnQuery(e.target.value)}
                placeholder="Фильтр по процессу, хосту, IP или правилу..."
                className="w-full rounded-md border border-[#27272A] bg-[#111114] py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
            <select
              value={connProcess}
              onChange={(e) => setConnProcess(e.target.value)}
              className="max-w-[180px] rounded-md border border-[#27272A] bg-[#111114] px-2.5 py-1.5 text-xs text-zinc-200 focus:border-[#3B82F6] focus:outline-none"
            >
              <option value="">Все процессы</option>
              {processes.map((proc) => (
                <option key={proc} value={proc}>
                  {proc}
                </option>
              ))}
            </select>
            <SegmentedControl value={connLayer} options={LAYER_OPTS} onChange={setConnLayer} />
            <button
              type="button"
              onClick={() => setConnPaused((p) => !p)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800"
            >
              {connPaused ? <Play className="h-3.5 w-3.5 text-[#10B981]" /> : <Pause className="h-3.5 w-3.5 text-amber-300" />}
              <span>{connPaused ? "Старт" : "Пауза"}</span>
            </button>
            <button
              type="button"
              onClick={() => void loadConnections()}
              className="rounded-md border border-[#27272A] bg-[#18181B] p-1.5 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${connLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          {connections.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[#27272A] bg-[#111114] px-4 py-8 text-center text-xs text-zinc-500">
              <span>
                {connLoading
                  ? "Загрузка подключений..."
                  : connLayer !== "all" || connProcess || connQuery.trim()
                    ? `Нет активных подключений по текущему фильтру${connLayer !== "all" ? ` (слой: ${connLayer.toUpperCase()})` : ""}. Попробуйте переключить слой на «Все» или сбросить фильтры.`
                    : "Активных подключений не обнаружено. Убедитесь, что защита запущена."}
              </span>
              {(connLayer !== "all" || connProcess || connQuery.trim()) && (
                <button
                  type="button"
                  onClick={() => {
                    setConnLayer("all");
                    setConnProcess("");
                    setConnQuery("");
                  }}
                  className="rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1 text-[11px] text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  Сбросить фильтры
                </button>
              )}
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-[#27272A] bg-[#111114]">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 z-10 border-b border-[#27272A] bg-[#0D0D10] text-[11px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-3 py-2 font-medium">Процесс</th>
                    <th className="px-3 py-2 font-medium">Хост / IP:порт</th>
                    <th className="px-3 py-2 font-medium">Слой</th>
                    <th className="px-3 py-2 font-medium">Правило</th>
                    <th className="px-3 py-2 font-medium">Стратегия / Нода</th>
                    <th className="px-3 py-2 text-right font-medium">Трафик</th>
                    <th className="px-3 py-2 text-right font-medium">Действия</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#27272A]">
                  {connections.map((c) => {
                    const badge = LAYER_BADGE[c.effective_layer] ?? {
                      label: c.effective_layer,
                      cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                    };
                    const endpoint = c.host || (c.dst_ip ? `${c.dst_ip}${c.dst_port ? `:${c.dst_port}` : ""}` : "—");
                    const isAutopicking = Boolean(c.host && autopickHostBusy === c.host.trim().toLowerCase());
                    return (
                      <tr key={c.id} className="group transition-colors hover:bg-[#18181B]/70">
                        <td className="px-3 py-2 font-mono text-[11px] text-zinc-300">
                          {c.process ? (
                            <button
                              type="button"
                              onClick={() => setConnProcess(c.process === connProcess ? "" : c.process)}
                              className="hover:text-[#60A5FA] hover:underline"
                              title="Фильтровать по процессу"
                            >
                              {c.process}
                            </button>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="max-w-[240px] truncate px-3 py-2 font-mono text-zinc-100" title={endpoint}>
                          {endpoint}
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}
                          >
                            {badge.label}
                          </span>
                        </td>
                        <td
                          className="max-w-[180px] truncate px-3 py-2 font-mono text-[11px] text-zinc-400"
                          title={c.rule || undefined}
                        >
                          {c.rule || "—"}
                        </td>
                        <td className="max-w-[160px] truncate px-3 py-2 font-mono text-[11px] text-zinc-400">
                          {c.strategy_id || "—"}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                          ↑ {formatBytes(c.upload_bytes)} / ↓ {formatBytes(c.download_bytes)}
                        </td>
                        <td className="px-3 py-1.5 text-right whitespace-nowrap">
                          {c.host && c.host !== "—" && (
                            <div className="inline-flex items-center gap-1 opacity-0 transition-opacity duration-150 group-hover:opacity-100 focus-within:opacity-100">
                              <button
                                type="button"
                                disabled={isAutopicking}
                                onClick={() => void autopickDomain(c.host)}
                                title="Автоподбор стратегии"
                                className="inline-flex items-center gap-1 rounded border border-[#A855F7]/30 bg-[#A855F7]/10 px-1.5 py-0.5 text-[10px] font-medium text-[#C084FC] hover:bg-[#A855F7]/20 disabled:opacity-50"
                              >
                                {isAutopicking ? (
                                  <Loader2 className="h-2.5 w-2.5 animate-spin" />
                                ) : (
                                  <Sparkles className="h-2.5 w-2.5" />
                                )}
                                <span>Автоподбор</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => void quickPinHost(c.host, "dpi")}
                                className="rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399] hover:bg-[#10B981]/20"
                              >
                                DPI
                              </button>
                              <button
                                type="button"
                                onClick={() => void quickPinHost(c.host, "vpn")}
                                className="rounded border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#60A5FA] hover:bg-[#3B82F6]/20"
                              >
                                VPN
                              </button>
                              <button
                                type="button"
                                onClick={() => void quickPinHost(c.host, "direct")}
                                className="rounded border border-zinc-600/40 bg-zinc-700/30 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 hover:bg-zinc-700/50"
                              >
                                Direct
                              </button>
                              <button
                                type="button"
                                onClick={() => void openInspectorForHost(c.host, c.effective_layer, c.strategy_id)}
                                title="Инспектор и выбор стратегии DPI"
                                className="inline-flex items-center gap-1 rounded border border-[#27272A] bg-[#18181B] px-1.5 py-0.5 text-[10px] text-zinc-300 hover:bg-zinc-800 hover:text-zinc-100"
                              >
                                <SlidersHorizontal className="h-2.5 w-2.5" />
                                <span>Инспектор</span>
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Sub-tab 3: Logs */}
      {tab === "logs" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <SegmentedControl value={logSource} options={LOG_SOURCE_OPTS} onChange={setLogSource} />
            <SegmentedControl value={logLevel} options={LOG_LEVEL_OPTS} onChange={setLogLevel} />
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={logQuery}
                onChange={(e) => setLogQuery(e.target.value)}
                placeholder="Поиск по тексту лога..."
                className="w-full rounded-md border border-[#27272A] bg-[#111114] py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
            <div className="flex items-center gap-3 rounded-md border border-[#27272A] bg-[#111114] px-3 py-1.5">
              <Switch
                checked={autoScroll}
                onChange={setAutoScroll}
                label="Автопрокрутка"
                accent="emerald"
                size="sm"
              />
            </div>
            <button
              type="button"
              onClick={() => void openLogsFolder()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              <span>Открыть папку логов</span>
            </button>
            <button
              type="button"
              disabled={bundleBusy}
              onClick={() => void createBugReport()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
            >
              <Bug className="h-3.5 w-3.5" />
              <span>Баг-репорт</span>
            </button>
            <button
              type="button"
              onClick={() => void copyLogs()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-zinc-800"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Копировать</span>
            </button>
            <button
              type="button"
              onClick={() => void loadLogs()}
              className="rounded-md border border-[#27272A] bg-[#18181B] p-1.5 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${logLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          <div
            ref={logBoxRef}
            className="min-h-0 flex-1 overflow-auto rounded-lg border border-[#27272A] bg-[#09090B] p-3 font-mono text-[11px] leading-relaxed select-text"
          >
            {logData && !logData.exists ? (
              <div className="py-6 text-center text-zinc-500">
                Файл лога `{logData.filename}` ещё не создан
              </div>
            ) : visibleLogs.length === 0 ? (
              <div className="py-6 text-center text-zinc-500">
                {logLoading ? "Загрузка..." : "Записей не найдено"}
              </div>
            ) : (
              visibleLogs.map((line, i) => (
                <div
                  key={i}
                  className={`whitespace-pre-wrap break-all ${
                    line.level === "error"
                      ? "text-[#F87171]"
                      : line.level === "warn"
                        ? "text-amber-300"
                        : "text-zinc-400"
                  }`}
                >
                  {line.text}
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {/* Domain Inspector Drawer */}
      {selectedSite && (
        <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={() => setSelectedSite(null)}>
          <div
            className="flex h-full w-full max-w-sm flex-col border-l border-[#27272A] bg-[#111114] p-5 space-y-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3 border-b border-[#27272A] pb-3">
              <div className="min-w-0">
                <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Инспектор домена
                </div>
                <div className="mt-0.5 truncate font-mono text-sm font-semibold text-zinc-100">
                  {selectedSite.domain}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedSite(null)}
                className="rounded p-1 text-zinc-400 hover:bg-[#18181B] hover:text-zinc-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 flex-1 overflow-y-auto">
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-zinc-300">Маршрут</div>
                <SegmentedControl
                  value={inspectorMode}
                  options={INSPECTOR_MODE_OPTS}
                  onChange={setInspectorMode}
                  className="flex-wrap"
                />
              </div>

              {inspectorMode === "dpi" && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-zinc-300">Стратегия DPI (TLS)</span>
                    <span className="font-mono text-[10px] text-zinc-500">
                      {availableStrategies.length} шт.
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <select
                      value={inspectorStrategy}
                      onChange={(e) => setInspectorStrategy(e.target.value)}
                      className="min-w-0 flex-1 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-xs text-zinc-100 focus:border-[#10B981] focus:outline-none"
                    >
                      <option value="">По умолчанию</option>
                      {availableStrategies.map((sid) => (
                        <option key={sid} value={sid}>
                          {sid}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={inspectorBusy}
                      onClick={() => void applyInspector("dpi")}
                      className="shrink-0 rounded-md border border-[#10B981]/40 bg-[#10B981]/15 px-3 py-2 text-xs font-medium text-[#34D399] transition-colors hover:bg-[#10B981]/25 disabled:opacity-50"
                    >
                      Применить
                    </button>
                  </div>
                </div>
              )}

              <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-1.5 font-mono">
                <div className="flex justify-between text-zinc-400">
                  <span>Диагноз</span>
                  <span className={`rounded border px-1.5 py-0.5 font-sans text-[10px] font-medium ${DIAGNOSIS_BADGE[selectedSite.diagnosis]}`}>
                    {selectedSite.diagnosis_label}
                  </span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Текущий слой</span>
                  <span className="text-zinc-100 uppercase">{selectedSite.effective_layer}</span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Стратегия</span>
                  <span className="text-zinc-200">{selectedSite.strategy_id || "—"}</span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>TTFB</span>
                  <span className="text-zinc-200 tabular-nums">
                    {selectedSite.ttfb_ms !== null ? `${Math.round(selectedSite.ttfb_ms)} ms` : "—"}
                  </span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Подряд сбоев</span>
                  <span className="text-zinc-200 tabular-nums">{selectedSite.consecutive_fails}</span>
                </div>
              </div>

              {probeResult && (
                <div
                  className={`rounded-md border p-3 text-xs space-y-1 ${
                    probeResult.ok
                      ? "border-[#10B981]/30 bg-[#10B981]/10 text-[#34D399]"
                      : "border-[#EF4444]/30 bg-[#EF4444]/10 text-[#F87171]"
                  }`}
                >
                  <div className="flex items-center justify-between font-medium">
                    <span>{probeResult.diagnosis_label}</span>
                    <span className="font-mono tabular-nums">
                      {probeResult.latency_ms !== null ? `${Math.round(probeResult.latency_ms)} ms` : "—"}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] opacity-85">
                    {probeResult.status_code !== null
                      ? `HTTP ${probeResult.status_code}`
                      : probeResult.error || "Нет ответа"}
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-2 border-t border-[#27272A] pt-3">
              <button
                type="button"
                disabled={inspectorBusy}
                onClick={() => void applyInspector()}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-[#3B82F6] px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50"
              >
                {inspectorBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>Сохранить маршрут</span>
              </button>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={inspectorBusy}
                  onClick={() => void probeInspectorNow()}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
                >
                  <Activity className="h-3.5 w-3.5" />
                  <span>Проверить сейчас</span>
                </button>
                <button
                  type="button"
                  disabled={inspectorBusy}
                  onClick={() => void autoFixInspectorDomain()}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-[#A855F7]/30 bg-[#A855F7]/10 px-3 py-1.5 text-xs font-medium text-[#C084FC] hover:bg-[#A855F7]/20 disabled:opacity-50"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>Автоподбор стратегии</span>
                </button>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={inspectorBusy}
                  onClick={() => void applyInspector("auto")}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Сбросить в Авто</span>
                </button>
                <button
                  type="button"
                  disabled={inspectorBusy}
                  onClick={() => void forgetInspectorDomain()}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-1.5 text-xs text-[#F87171] hover:bg-[#EF4444]/20 disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Забыть домен</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
