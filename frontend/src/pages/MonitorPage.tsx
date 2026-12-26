import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowUpDown,
  Bug,
  Check,
  ChevronDown,
  ChevronRight,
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
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type {
  MonitorConnectionItem,
  MonitorLogsResponse,
  MonitorSiteDetailsResponse,
  MonitorSiteItem,
  MonitorSiteProbeResponse,
  MonitorSitesSort,
  MonitorSitesView,
  SiteDiagnosis,
} from "../types";

type MonitorTab = "sites" | "connections" | "logs";
type LayerFilter = "all" | "dpi" | "vpn" | "dns" | "direct";
type LogSource = "netdoctor" | "sing-box" | "xray" | "winws2-tcp" | "winws2-udp";
type LogLevelFilter = "all" | "warn";
type SiteRouteMode = "auto" | "dpi" | "dns" | "vpn" | "direct";

const TAB_OPTS: Array<{ value: MonitorTab; label: string; activeClass: string }> = [
  { value: "sites", label: "Сайты", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "connections", label: "Активные подключения", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "logs", label: "Логи", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
];

const LAYER_OPTS: Array<{ value: LayerFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "dns", label: "DNS", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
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
  { value: "direct", label: "Direct", activeClass: "bg-zinc-700/60 text-zinc-200" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "dns", label: "DNS", activeClass: "bg-[#06B6D4]/20 text-[#22D3EE]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
];

const SORT_OPTS: Array<{ value: MonitorSitesSort; label: string }> = [
  { value: "recent", label: "Недавние" },
  { value: "traffic", label: "По трафику" },
  { value: "name", label: "По имени" },
];

const LAYER_BADGE: Record<string, { label: string; cls: string }> = {
  dpi: { label: "DPI", cls: "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]" },
  vpn: { label: "VPN", cls: "border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#60A5FA]" },
  ai: { label: "VPN", cls: "border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#60A5FA]" },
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

const VIEW_MODE_OPTS: Array<{ value: MonitorSitesView; label: string; activeClass: string }> = [
  { value: "grouped", label: "По группам", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "flat", label: "Списком", activeClass: "bg-zinc-700/70 text-zinc-100" },
];

const SITE_SOURCE_BADGE: Record<string, string> = {
  auto_demotion: "border-[#10B981]/30 bg-[#10B981]/10 text-[#34D399]",
  vpn_verified: "border-[#3B82F6]/30 bg-[#3B82F6]/10 text-[#60A5FA]",
  manual: "border-amber-500/30 bg-amber-500/10 text-amber-300",
};

interface SiteGroup {
  key: string;
  label: string;
  items: MonitorSiteItem[];
  totalBytes: number;
  maxLastSeen: number;
  summaryLayer: string;
  summaryLabel: string;
  summaryCls: string;
  hasProblem: boolean;
}

interface ConnectionProcessGroup {
  process: string;
  items: MonitorConnectionItem[];
  totalUpload: number;
  totalDownload: number;
  summaryLabel: string;
  summaryCls: string;
}

function siteTrafficBytes(site: MonitorSiteItem): number {
  return site.traffic_bytes ?? site.vpn_bytes_total ?? 0;
}

function formatRelativeTime(ts?: number | null): string {
  if (!ts || !Number.isFinite(ts) || ts <= 0) return "—";
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diffSec < 60) return `${diffSec}с`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}м`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}ч`;
  return `${Math.floor(diffSec / 86400)}д`;
}

function formatBytes(n: number): string {
  if (!n || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function pluralizeDomains(n: number): string {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return `${n} домен`;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${n} домена`;
  return `${n} доменов`;
}

export function MonitorPage() {
  const { status, pushToast } = useAppState();
  const isDpiOnly = status?.stack_mode === "dpi_only";
  const layerOpts = useMemo(
    () => (isDpiOnly ? LAYER_OPTS.filter((o) => o.value !== "vpn") : LAYER_OPTS),
    [isDpiOnly]
  );
  const inspectorModeOpts = useMemo(
    () =>
      isDpiOnly
        ? INSPECTOR_MODE_OPTS.filter((o) => o.value !== "vpn")
        : INSPECTOR_MODE_OPTS,
    [isDpiOnly]
  );
  const [tab, setTab] = useState<MonitorTab>("sites");

  // Sites state
  const [sites, setSites] = useState<MonitorSiteItem[]>([]);
  const [availableStrategies, setAvailableStrategies] = useState<string[]>([]);
  const [sitesLoading, setSitesLoading] = useState(false);
  const [siteQuery, setSiteQuery] = useState("");
  const [siteLayer, setSiteLayer] = useState<LayerFilter>("all");
  const [siteView, setSiteView] = useState<MonitorSitesView>("grouped");
  const [siteSort, setSiteSort] = useState<MonitorSitesSort>("recent");
  const [sortMenuOpen, setSortMenuOpen] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [problemsOnly, setProblemsOnly] = useState(false);
  const [includeCatalog, setIncludeCatalog] = useState(false);
  const [maintOpen, setMaintOpen] = useState(false);
  const [maintBusy, setMaintBusy] = useState(false);
  const [selectedSite, setSelectedSite] = useState<MonitorSiteItem | null>(null);
  const [siteDetails, setSiteDetails] = useState<MonitorSiteDetailsResponse | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [inspectorMode, setInspectorMode] = useState<SiteRouteMode>("auto");
  const [inspectorStrategy, setInspectorStrategy] = useState("");
  const [inspectorStratOpen, setInspectorStratOpen] = useState(false);
  const [inspectorBusy, setInspectorBusy] = useState(false);
  const [probeResult, setProbeResult] = useState<MonitorSiteProbeResponse | null>(null);
  const [selectedGroupKey, setSelectedGroupKey] = useState<string | null>(null);
  const [groupInspectorMode, setGroupInspectorMode] = useState<SiteRouteMode>("auto");
  const [groupInspectorStrategy, setGroupInspectorStrategy] = useState("");
  const [groupStratOpen, setGroupStratOpen] = useState(false);
  const [groupInspectorBusy, setGroupInspectorBusy] = useState(false);
  const detailsReqRef = useRef(0);
  const sortMenuRef = useRef<HTMLDivElement | null>(null);
  const inspectorStratRef = useRef<HTMLDivElement | null>(null);
  const groupStratRef = useRef<HTMLDivElement | null>(null);

  // Connections state
  const [connections, setConnections] = useState<MonitorConnectionItem[]>([]);
  const [expandedProcesses, setExpandedProcesses] = useState<Record<string, boolean>>({});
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
          sort: siteSort,
          include_catalog: includeCatalog,
        });
        setSites(Array.isArray(res.items) ? res.items : []);
        setAvailableStrategies(Array.isArray(res.available_strategies) ? res.available_strategies : []);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить домены");
        }
      } finally {
        if (!silent) setSitesLoading(false);
      }
    },
    [includeCatalog, problemsOnly, pushToast, siteLayer, siteQuery, siteSort]
  );

  const loadConnections = useCallback(
    async (silent = false) => {
      if (!silent) setConnLoading(true);
      try {
        const res = await api.getMonitorConnections({
          q: connQuery.trim(),
          layer: connLayer,
        });
        setConnections(res.items);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить подключения");
        }
      } finally {
        if (!silent) setConnLoading(false);
      }
    },
    [connLayer, connQuery, pushToast]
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
    if (isDpiOnly && siteLayer === "vpn") {
      setSiteLayer("all");
    }
    if (isDpiOnly && connLayer === "vpn") {
      setConnLayer("all");
    }
  }, [isDpiOnly, siteLayer, connLayer]);

  useEffect(() => {
    if (tab !== "sites") return;
    void loadSites();
    const id = window.setInterval(() => {
      void loadSites(true);
    }, 3000);
    return () => window.clearInterval(id);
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

  const siteGroups = useMemo<SiteGroup[]>(() => {
    const map = new Map<string, MonitorSiteItem[]>();
    const labels = new Map<string, string>();
    for (const s of sites) {
      const k = s.group_key || `host:${s.domain}`;
      const lbl = s.group_label || s.domain;
      if (!map.has(k)) {
        map.set(k, []);
        labels.set(k, lbl);
      }
      map.get(k)!.push(s);
    }

    const compareItems = (a: MonitorSiteItem, b: MonitorSiteItem): number => {
      if (siteSort === "traffic") {
        const diff = siteTrafficBytes(b) - siteTrafficBytes(a);
        if (diff !== 0) return diff;
        const tDiff = (b.last_seen_at || 0) - (a.last_seen_at || 0);
        if (tDiff !== 0) return tDiff;
        return a.domain.localeCompare(b.domain);
      }
      if (siteSort === "name") {
        return a.domain.localeCompare(b.domain);
      }
      const tDiff = (b.last_seen_at || 0) - (a.last_seen_at || 0);
      if (tDiff !== 0) return tDiff;
      return a.domain.localeCompare(b.domain);
    };

    const groups: SiteGroup[] = [];
    for (const [key, rawItems] of map.entries()) {
      const sortedItems = [...rawItems].sort(compareItems);
      const totalBytes = sortedItems.reduce((acc, it) => acc + siteTrafficBytes(it), 0);
      const maxLastSeen = sortedItems.reduce((acc, it) => Math.max(acc, it.last_seen_at || 0), 0);
      const uniqueLayers = new Set(sortedItems.map((it) => it.effective_layer.toLowerCase()));
      let summaryLayer = "mixed";
      let summaryLabel = "Смешанный";
      let summaryCls = "border-amber-500/30 bg-amber-500/15 text-amber-300";
      if (uniqueLayers.size === 1) {
        const only = sortedItems[0].effective_layer.toLowerCase();
        const badge = LAYER_BADGE[only];
        summaryLayer = only;
        summaryLabel = badge?.label ?? only;
        summaryCls = badge?.cls ?? "border-[#27272A] bg-[#18181B] text-zinc-300";
      }
      groups.push({
        key,
        label: labels.get(key) || sortedItems[0].domain,
        items: sortedItems,
        totalBytes,
        maxLastSeen,
        summaryLayer,
        summaryLabel,
        summaryCls,
        hasProblem: sortedItems.some((it) => it.has_problem),
      });
    }

    groups.sort((a, b) => {
      if (siteSort === "traffic") {
        const diff = b.totalBytes - a.totalBytes;
        if (diff !== 0) return diff;
        const tDiff = b.maxLastSeen - a.maxLastSeen;
        if (tDiff !== 0) return tDiff;
        return a.label.localeCompare(b.label);
      }
      if (siteSort === "name") {
        return a.label.localeCompare(b.label);
      }
      const tDiff = b.maxLastSeen - a.maxLastSeen;
      if (tDiff !== 0) return tDiff;
      return a.label.localeCompare(b.label);
    });
    return groups;
  }, [sites, siteSort]);

  const connectionGroups = useMemo<ConnectionProcessGroup[]>(() => {
    const map = new Map<string, MonitorConnectionItem[]>();
    for (const c of connections) {
      const rawProc = (c.process || "").trim();
      const proc = !rawProc || rawProc === "—" ? "Система / Стек" : rawProc;
      if (!map.has(proc)) map.set(proc, []);
      map.get(proc)!.push(c);
    }

    const groups: ConnectionProcessGroup[] = [];
    for (const [proc, rawItems] of map.entries()) {
      const sortedItems = [...rawItems].sort((a, b) => {
        const ha = (a.host || a.dst_ip || "").toLowerCase();
        const hb = (b.host || b.dst_ip || "").toLowerCase();
        const hCmp = ha.localeCompare(hb);
        if (hCmp !== 0) return hCmp;
        const pCmp = (a.dst_port || 0) - (b.dst_port || 0);
        if (pCmp !== 0) return pCmp;
        const nCmp = (a.network || "").toLowerCase().localeCompare((b.network || "").toLowerCase());
        if (nCmp !== 0) return nCmp;
        return (a.id || "").localeCompare(b.id || "");
      });
      const totalUpload = sortedItems.reduce((acc, it) => acc + (it.upload_bytes || 0), 0);
      const totalDownload = sortedItems.reduce((acc, it) => acc + (it.download_bytes || 0), 0);
      const uniqueLayers = new Set(sortedItems.map((it) => it.effective_layer.toLowerCase()));
      let summaryLabel = "Смешанный";
      let summaryCls = "border-amber-500/30 bg-amber-500/15 text-amber-300";
      if (uniqueLayers.size === 1) {
        const only = sortedItems[0].effective_layer.toLowerCase();
        const badge = LAYER_BADGE[only];
        summaryLabel = badge?.label ?? only;
        summaryCls = badge?.cls ?? "border-[#27272A] bg-[#18181B] text-zinc-300";
      }
      groups.push({
        process: proc,
        items: sortedItems,
        totalUpload,
        totalDownload,
        summaryLabel,
        summaryCls,
      });
    }

    groups.sort((a, b) => a.process.toLowerCase().localeCompare(b.process.toLowerCase()));
    return groups;
  }, [connections]);

  const toggleProcessExpanded = useCallback((proc: string) => {
    setExpandedProcesses((prev) => ({ ...prev, [proc]: !prev[proc] }));
  }, []);

  useEffect(() => {
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (sortMenuOpen && sortMenuRef.current && !sortMenuRef.current.contains(target)) {
        setSortMenuOpen(false);
      }
      if (inspectorStratOpen && inspectorStratRef.current && !inspectorStratRef.current.contains(target)) {
        setInspectorStratOpen(false);
      }
      if (groupStratOpen && groupStratRef.current && !groupStratRef.current.contains(target)) {
        setGroupStratOpen(false);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    return () => document.removeEventListener("mousedown", onMouseDown);
  }, [groupStratOpen, inspectorStratOpen, sortMenuOpen]);

  const selectedGroup = useMemo<SiteGroup | null>(
    () => (selectedGroupKey ? siteGroups.find((g) => g.key === selectedGroupKey) ?? null : null),
    [selectedGroupKey, siteGroups]
  );

  const toggleGroupExpanded = useCallback((groupKey: string) => {
    setExpandedGroups((prev) => ({ ...prev, [groupKey]: !prev[groupKey] }));
  }, []);

  const openGroupInspector = useCallback(
    (group: SiteGroup) => {
      setSelectedSite(null);
      setSiteDetails(null);
      setProbeResult(null);
      setInspectorStratOpen(false);
      setGroupStratOpen(false);
      setSelectedGroupKey(group.key);
      const pinnedModes = new Set<SiteRouteMode>();
      let allPinned = true;
      for (const it of group.items) {
        if (!it.pinned) {
          allPinned = false;
          break;
        }
        const raw = it.effective_layer.toLowerCase();
        const norm = raw === "ai" ? "vpn" : raw;
        if (norm === "direct" || norm === "dpi" || norm === "dns" || norm === "vpn") {
          pinnedModes.add(norm);
        } else {
          allPinned = false;
          break;
        }
      }
      setGroupInspectorMode(allPinned && pinnedModes.size === 1 ? [...pinnedModes][0] : "auto");
      const firstStrat =
        group.items.find((it) => it.strategy_id && availableStrategies.includes(it.strategy_id))?.strategy_id ??
        availableStrategies[0] ??
        "";
      setGroupInspectorStrategy(firstStrat);
    },
    [availableStrategies]
  );

  const applyGroupInspector = useCallback(
    async (modeOverride?: SiteRouteMode) => {
      if (!selectedGroup) return;
      const mode = modeOverride ?? groupInspectorMode;
      const strategyId = mode === "dpi" && groupInspectorStrategy ? groupInspectorStrategy : null;
      setGroupInspectorBusy(true);
      try {
        for (const site of selectedGroup.items) {
          await api.updateMonitorSite(site.domain, {
            mode,
            strategy_id: strategyId,
          });
        }
        pushToast(
          "info",
          mode === "auto"
            ? `${selectedGroup.label} (${selectedGroup.items.length}): сброшено в Авто`
            : `${selectedGroup.label} (${selectedGroup.items.length}): установлен режим ${mode.toUpperCase()}`
        );
        await loadSites(true);
        if (mode === "auto") {
          setSelectedGroupKey(null);
          setGroupStratOpen(false);
        }
      } catch (err) {
        pushToast("error", err instanceof Error ? err.message : "Ошибка обновления группы");
      } finally {
        setGroupInspectorBusy(false);
      }
    },
    [groupInspectorMode, groupInspectorStrategy, loadSites, pushToast, selectedGroup]
  );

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

  const loadSiteDetails = useCallback(async (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean || clean === "—") return;
    const reqId = ++detailsReqRef.current;
    setDetailsLoading(true);
    try {
      const details = await api.getMonitorSiteDetails(clean);
      if (detailsReqRef.current !== reqId) return;
      setSiteDetails(details);
      setSelectedSite((prev) => (prev && prev.domain === clean ? details.site : prev));
    } catch {
      if (detailsReqRef.current === reqId) {
        setSiteDetails(null);
      }
    } finally {
      if (detailsReqRef.current === reqId) {
        setDetailsLoading(false);
      }
    }
  }, []);

  const openInspector = useCallback(
    (site: MonitorSiteItem) => {
      setSelectedGroupKey(null);
      setGroupStratOpen(false);
      setInspectorStratOpen(false);
      setSelectedSite(site);
      setSiteDetails(null);
      setProbeResult(null);
      const rawLayer = site.effective_layer.toLowerCase();
      const normLayer = rawLayer === "ai" ? "vpn" : rawLayer;
      if (!site.pinned) {
        setInspectorMode("auto");
      } else if (normLayer === "dpi" || normLayer === "dns" || normLayer === "vpn" || normLayer === "direct") {
        setInspectorMode(normLayer);
      } else {
        setInspectorMode("auto");
      }
      setInspectorStrategy(site.strategy_id ?? availableStrategies[0] ?? "");
      void loadSiteDetails(site.domain);
    },
    [availableStrategies, loadSiteDetails]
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
            setSelectedGroupKey(null);
            setGroupStratOpen(false);
            setInspectorStratOpen(false);
            setSelectedSite(matched);
            setSiteDetails(null);
            setProbeResult(null);
            const ml = matched.effective_layer.toLowerCase();
            const normMl = ml === "ai" ? "vpn" : ml;
            setInspectorMode(
              matched.pinned && (normMl === "dpi" || normMl === "dns" || normMl === "vpn" || normMl === "direct")
                ? normMl
                : "auto"
            );
            setInspectorStrategy(matched.strategy_id ?? strats[0] ?? "");
            void loadSiteDetails(matched.domain);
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
      setSelectedGroupKey(null);
      setGroupStratOpen(false);
      setInspectorStratOpen(false);
      setSelectedSite(synthetic);
      setSiteDetails(null);
      setProbeResult(null);
      const normFallback = fallbackLayer === "ai" ? "vpn" : fallbackLayer;
      setInspectorMode(
        normFallback === "dpi" || normFallback === "dns" || normFallback === "vpn" || normFallback === "direct"
          ? normFallback
          : "auto"
      );
      setInspectorStrategy(synthetic.strategy_id ?? strats[0] ?? "");
      void loadSiteDetails(clean);
    },
    [availableStrategies, loadSiteDetails, openInspector, sites]
  );

  const applyInspector = async (modeOverride?: SiteRouteMode) => {
    if (!selectedSite) return;
    const mode = modeOverride ?? inspectorMode;
    const dom = selectedSite.domain;
    setInspectorBusy(true);
    try {
      const res = await api.updateMonitorSite(dom, {
        mode,
        strategy_id: mode === "dpi" && inspectorStrategy ? inspectorStrategy : null,
      });
      pushToast("info", `${dom}: установлен режим ${mode.toUpperCase()}`);
      await loadSites(true);
      if (tab === "connections") {
        void loadConnections(true);
      }
      const updated = (res.data?.site as MonitorSiteItem | undefined) ?? undefined;
      if (mode === "auto") {
        setSelectedSite(null);
        setSiteDetails(null);
      } else {
        if (updated) {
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
        void loadSiteDetails(dom);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка сохранения маршрута");
    } finally {
      setInspectorBusy(false);
    }
  };

  const probeInspectorNow = async () => {
    if (!selectedSite) return;
    const dom = selectedSite.domain;
    setInspectorBusy(true);
    try {
      const res = await api.probeMonitorSite(dom);
      setProbeResult(res);
      void loadSiteDetails(dom);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка проверки домена");
    } finally {
      setInspectorBusy(false);
    }
  };

  const autopickDomain = async (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean || clean === "—") return;
    setInspectorBusy(true);
    try {
      const res = await api.autopickMonitorSite(clean);
      pushToast(res.ok ? "info" : "warn", `${res.domain}: ${res.message}`);
      await loadSites(true);
      if (tab === "connections") {
        void loadConnections(true);
      }
      if (selectedSite?.domain === clean) {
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
        const normEff = eff === "ai" ? "vpn" : eff;
        if (normEff === "dpi" || normEff === "dns" || normEff === "vpn" || normEff === "direct") {
          setInspectorMode(normEff);
        }
        if (res.strategy_id) {
          setInspectorStrategy(res.strategy_id);
        }
        void loadSiteDetails(clean);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка автоподбора");
    } finally {
      setInspectorBusy(false);
    }
  };

  const autoFixInspectorDomain = async () => {
    if (!selectedSite) return;
    await autopickDomain(selectedSite.domain);
  };

  const forgetInspectorDomain = async () => {
    if (!selectedSite) return;
    setInspectorBusy(true);
    try {
      await api.deleteMonitorSite(selectedSite.domain);
      pushToast("info", `Домен ${selectedSite.domain} удалён из кэша`);
      setSelectedSite(null);
      setSiteDetails(null);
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
      try {
        const opened = await api.openDiagnosticsFolder(res.path);
        if (opened.ok) return;
      } catch {
        // fall through to pywebview bridge
      }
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
      if (res.path) {
        try {
          const opened = await api.openDiagnosticsFolder(res.path);
          if (opened.ok) return;
        } catch {
          // fall through to pywebview bridge
        }
        if (window.pywebview?.api?.reveal_path) {
          await window.pywebview.api.reveal_path(res.path);
        }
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
          <p className="text-sm text-zinc-500">Сайты, живые подключения и логи</p>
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
            <SegmentedControl value={siteLayer} options={layerOpts} onChange={setSiteLayer} />
            <SegmentedControl value={siteView} options={VIEW_MODE_OPTS} onChange={setSiteView} />
            <div ref={sortMenuRef} className="relative">
              <button
                type="button"
                onClick={() => setSortMenuOpen((v) => !v)}
                aria-label="Сортировка сайтов"
                aria-expanded={sortMenuOpen}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#111114] px-2.5 py-1.5 text-xs text-zinc-200 transition-colors hover:bg-[#18181B] focus:border-[#3B82F6] focus:outline-none"
              >
                <ArrowUpDown className="h-3.5 w-3.5 text-zinc-400" />
                <span>{SORT_OPTS.find((o) => o.value === siteSort)?.label ?? "Недавние"}</span>
                <ChevronDown className={`h-3.5 w-3.5 text-zinc-500 transition-transform ${sortMenuOpen ? "rotate-180" : ""}`} />
              </button>
              {sortMenuOpen && (
                <div className="absolute right-0 z-20 mt-1 w-40 rounded-md border border-[#27272A] bg-[#111114] py-1 shadow-xl">
                  {SORT_OPTS.map((opt) => {
                    const active = opt.value === siteSort;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        onClick={() => {
                          setSiteSort(opt.value);
                          setSortMenuOpen(false);
                        }}
                        className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition-colors hover:bg-[#18181B] ${
                          active ? "font-medium text-zinc-100" : "text-zinc-300"
                        }`}
                      >
                        <span>{opt.label}</span>
                        {active && <Check className="h-3.5 w-3.5 text-[#3B82F6]" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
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
            <button
              type="button"
              onClick={() => setIncludeCatalog((v) => !v)}
              title="Показать непосещённые записи из каталога и калибровки"
              className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                includeCatalog
                  ? "border-[#3B82F6]/40 bg-[#3B82F6]/15 text-[#60A5FA]"
                  : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              Каталог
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
                    <th className="px-3.5 py-2 font-medium">Домен / группа</th>
                    <th className="px-3 py-2 font-medium">Слой</th>
                    <th className="px-3 py-2 font-medium">Источник / статус</th>
                    <th className="px-3 py-2 text-right font-medium">Трафик</th>
                    <th className="px-3 py-2 text-right font-medium">Недавно</th>
                    <th className="w-10 px-2 py-2" aria-hidden="true" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#27272A]">
                  {siteView === "grouped"
                    ? siteGroups.flatMap((group) => {
                        if (group.items.length === 1) {
                          const site = group.items[0];
                          const badge = LAYER_BADGE[site.effective_layer] ?? {
                            label: site.effective_layer,
                            cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                          };
                          const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-[#27272A] bg-[#18181B] text-zinc-400" : "";
                          return [
                            <tr
                              key={site.domain}
                              onClick={() => openInspector(site)}
                              className="group cursor-pointer transition-colors hover:bg-[#18181B]/70"
                            >
                              <td className="px-3.5 py-2">
                                <div className="flex items-center gap-2">
                                  <span className="flex h-4 w-5 shrink-0 items-center justify-center" aria-hidden="true" />
                                  <span className="font-mono text-zinc-100">{site.domain}</span>
                                </div>
                              </td>
                              <td className="px-3 py-2">
                                <span
                                  className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}
                                >
                                  {badge.label}
                                </span>
                              </td>
                              <td className="px-3 py-2">
                                {site.source_label ? (
                                  <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium ${srcCls}`}>
                                    {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                    {site.source_label}
                                  </span>
                                ) : site.has_problem ? (
                                  <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}>
                                    {site.diagnosis_label}
                                  </span>
                                ) : (
                                  <span className="font-mono text-[10px] text-zinc-500">{site.status}</span>
                                )}
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                                {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                                {formatRelativeTime(site.last_seen_at)}
                              </td>
                              <td className="w-10 px-2 py-2 text-right">
                                <ChevronRight className="ml-auto h-4 w-4 text-zinc-500 opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                              </td>
                            </tr>,
                          ];
                        }

                        const isExpanded = Boolean(expandedGroups[group.key]);
                        const groupRows = [
                          <tr
                            key={`grp:${group.key}`}
                            onClick={() => toggleGroupExpanded(group.key)}
                            className="group cursor-pointer bg-[#141418]/80 transition-colors hover:bg-[#18181B]"
                          >
                            <td className="px-3.5 py-2.5">
                              <div className="flex items-center gap-2">
                                <span className="flex h-4 w-5 shrink-0 items-center justify-center">
                                  {isExpanded ? (
                                    <ChevronDown className="h-3.5 w-3.5 text-zinc-400" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5 text-zinc-400" />
                                  )}
                                </span>
                                <span className="font-medium text-zinc-100">{group.label}</span>
                                <span className="rounded-full border border-[#27272A] bg-[#18181B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
                                  {group.items.length}
                                </span>
                              </div>
                            </td>
                            <td className="px-3 py-2.5">
                              <span
                                className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${group.summaryCls}`}
                              >
                                {group.summaryLabel}
                              </span>
                            </td>
                            <td className="px-3 py-2.5 text-[11px] text-zinc-500">
                              {group.hasProblem ? (
                                <span className="rounded border border-[#EF4444]/30 bg-[#EF4444]/15 px-1.5 py-0.5 text-[10px] font-medium text-[#F87171]">
                                  Есть сбои
                                </span>
                              ) : (
                                <span>Группа доменов</span>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono text-[11px] text-zinc-300 tabular-nums whitespace-nowrap">
                              {group.totalBytes > 0 ? formatBytes(group.totalBytes) : "—"}
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono text-[11px] text-zinc-300 tabular-nums whitespace-nowrap">
                              {formatRelativeTime(group.maxLastSeen || null)}
                            </td>
                            <td className="w-10 px-2 py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                              <button
                                type="button"
                                onClick={() => openGroupInspector(group)}
                                title="Настроить группу"
                                aria-label="Настроить группу"
                                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                              >
                                <SlidersHorizontal className="h-3.5 w-3.5" />
                              </button>
                            </td>
                          </tr>,
                        ];

                        if (isExpanded) {
                          for (const site of group.items) {
                            const badge = LAYER_BADGE[site.effective_layer] ?? {
                              label: site.effective_layer,
                              cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                            };
                            const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-[#27272A] bg-[#18181B] text-zinc-400" : "";
                            groupRows.push(
                              <tr
                                key={`sub:${group.key}:${site.domain}`}
                                onClick={() => openInspector(site)}
                                className="group cursor-pointer bg-[#0D0D10]/80 transition-colors hover:bg-[#18181B]/70"
                              >
                                <td className="py-2 pl-8 pr-3.5">
                                  <div className="border-l border-zinc-800 pl-3 font-mono text-[11px] text-zinc-400 transition-colors group-hover:text-zinc-200">
                                    {site.domain}
                                  </div>
                                </td>
                                <td className="px-3 py-2">
                                  <span
                                    className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}
                                  >
                                    {badge.label}
                                  </span>
                                </td>
                                <td className="px-3 py-2">
                                  {site.source_label ? (
                                    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium ${srcCls}`}>
                                      {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                      {site.source_label}
                                    </span>
                                  ) : site.has_problem ? (
                                    <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}>
                                      {site.diagnosis_label}
                                    </span>
                                  ) : (
                                    <span className="font-mono text-[10px] text-zinc-500">{site.status}</span>
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                                  {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                                  {formatRelativeTime(site.last_seen_at)}
                                </td>
                                <td className="w-10 px-2 py-2 text-right">
                                  <ChevronRight className="ml-auto h-4 w-4 text-zinc-500 opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                                </td>
                              </tr>
                            );
                          }
                        }
                        return groupRows;
                      })
                    : sites.map((site) => {
                        const badge = LAYER_BADGE[site.effective_layer] ?? {
                          label: site.effective_layer,
                          cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                        };
                        const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-[#27272A] bg-[#18181B] text-zinc-400" : "";
                        return (
                          <tr
                            key={site.domain}
                            onClick={() => openInspector(site)}
                            className="group cursor-pointer transition-colors hover:bg-[#18181B]/70"
                          >
                            <td className="px-3.5 py-2">
                              <div className="flex items-center gap-2">
                                <span className="flex h-4 w-5 shrink-0 items-center justify-center" aria-hidden="true" />
                                <span className="font-mono text-zinc-100">{site.domain}</span>
                              </div>
                            </td>
                            <td className="px-3 py-2">
                              <span
                                className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}
                              >
                                {badge.label}
                              </span>
                            </td>
                            <td className="px-3 py-2">
                              {site.source_label ? (
                                <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium ${srcCls}`}>
                                  {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                  {site.source_label}
                                </span>
                              ) : site.has_problem ? (
                                <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}>
                                  {site.diagnosis_label}
                                </span>
                              ) : (
                                <span className="font-mono text-[10px] text-zinc-500">{site.status}</span>
                              )}
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                              {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums whitespace-nowrap">
                              {formatRelativeTime(site.last_seen_at)}
                            </td>
                            <td className="w-10 px-2 py-2 text-right">
                              <ChevronRight className="ml-auto h-4 w-4 text-zinc-500 opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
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
            <SegmentedControl value={connLayer} options={layerOpts} onChange={setConnLayer} />
            <button
              type="button"
              onClick={() => setConnPaused((p) => !p)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                connPaused
                  ? "border-amber-500/50 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25"
                  : "border-[#27272A] bg-[#18181B] text-zinc-200 hover:bg-zinc-800"
              }`}
            >
              {connPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5 text-amber-300" />}
              <span>{connPaused ? "Список заморожен · Возобновить" : "Заморозить список"}</span>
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
                  : connLayer !== "all" || connQuery.trim()
                    ? `Нет активных подключений по текущему фильтру${connLayer !== "all" ? ` (слой: ${connLayer.toUpperCase()})` : ""}. Попробуйте переключить слой на «Все» или сбросить фильтры.`
                    : "Активных подключений не обнаружено. Убедитесь, что защита запущена."}
              </span>
              {(connLayer !== "all" || connQuery.trim()) && (
                <button
                  type="button"
                  onClick={() => {
                    setConnLayer("all");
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
                    <th className="px-3.5 py-2 font-medium">Процесс / хост</th>
                    <th className="px-3 py-2 font-medium">Слой</th>
                    <th className="px-3 py-2 font-medium">Правило</th>
                    <th className="px-3 py-2 font-medium">Стратегия / Нода</th>
                    <th className="px-3 py-2 text-right font-medium">Трафик</th>
                    <th className="w-8 px-2 py-2" aria-hidden="true" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#27272A]">
                  {connectionGroups.flatMap((group) => {
                    const isExpanded = Boolean(expandedProcesses[group.process]);
                    const rows = [
                      <tr
                        key={`proc:${group.process}`}
                        onClick={() => toggleProcessExpanded(group.process)}
                        className="group cursor-pointer bg-[#141418]/80 transition-colors hover:bg-[#18181B]"
                      >
                        <td className="px-3.5 py-2.5">
                          <div className="flex items-center gap-2">
                            <span className="flex h-4 w-5 shrink-0 items-center justify-center">
                              {isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5 text-zinc-400" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 text-zinc-400" />
                              )}
                            </span>
                            <span className="font-mono font-medium text-zinc-100">{group.process}</span>
                            <span className="rounded-full border border-[#27272A] bg-[#18181B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
                              {group.items.length}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${group.summaryCls}`}
                          >
                            {group.summaryLabel}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[11px] text-zinc-500">—</td>
                        <td className="px-3 py-2.5 text-[11px] text-zinc-500">—</td>
                        <td className="px-3 py-2.5 text-right font-mono text-[11px] text-zinc-300 tabular-nums whitespace-nowrap">
                          ↓ {formatBytes(group.totalDownload)} / ↑ {formatBytes(group.totalUpload)}
                        </td>
                        <td className="w-8 px-2 py-2.5" aria-hidden="true" />
                      </tr>,
                    ];

                    if (isExpanded) {
                      for (const c of group.items) {
                        const badge = LAYER_BADGE[c.effective_layer] ?? {
                          label: c.effective_layer,
                          cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                        };
                        const cleanHost = c.host && c.host !== "—" ? c.host.trim() : "";
                        const netSuffix = c.network ? ` · ${c.network}` : "";
                        const endpoint =
                          cleanHost ||
                          (c.dst_ip ? `${c.dst_ip}${c.dst_port ? `:${c.dst_port}` : ""}${netSuffix}` : "—");
                        const canInspect = Boolean(cleanHost);
                        rows.push(
                          <tr
                            key={`conn:${group.process}:${c.id}`}
                            onClick={() => {
                              if (canInspect) {
                                void openInspectorForHost(c.host, c.effective_layer, c.strategy_id);
                              }
                            }}
                            className={`group bg-[#0D0D10]/80 transition-colors hover:bg-[#18181B]/70 ${canInspect ? "cursor-pointer" : ""}`}
                          >
                            <td className="max-w-[280px] py-2 pl-8 pr-3.5" title={endpoint}>
                              <div className="truncate border-l border-zinc-800 pl-3 font-mono text-[11px] text-zinc-300 transition-colors group-hover:text-zinc-100">
                                {endpoint}
                              </div>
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
                            <td className="w-8 px-2 py-2 text-right">
                              {canInspect && (
                                <ChevronRight className="ml-auto h-4 w-4 text-zinc-500 opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                              )}
                            </td>
                          </tr>
                        );
                      }
                    }
                    return rows;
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
      {selectedSite && (() => {
        const activeCheck = probeResult
          ? {
              ok: probeResult.ok,
              status_code: probeResult.status_code,
              latency_ms: probeResult.latency_ms,
              error: probeResult.error,
              diagnosis_label: probeResult.diagnosis_label,
              tested_at: "только что",
            }
          : siteDetails?.last_check
            ? {
                ok: siteDetails.last_check.ok,
                status_code: siteDetails.last_check.status_code,
                latency_ms: siteDetails.last_check.latency_ms,
                error: siteDetails.last_check.error,
                diagnosis_label: siteDetails.last_check.diagnosis_label || (siteDetails.last_check.ok ? "OK" : "Ошибка"),
                tested_at: siteDetails.last_check.tested_at,
              }
            : null;
        const stat = siteDetails?.strategy_stats ?? null;
        const updatedLabel = siteDetails?.updated_at || selectedSite.updated_at || "—";
        const sourceLabel = siteDetails?.rule_source_label ?? (selectedSite.pinned ? "Вручную" : "Автоподбор");
        const activeSockets = siteDetails?.active_sockets ?? [];
        const formatUpdated = (raw: string) => {
          if (!raw || raw === "—") return "—";
          const d = new Date(raw);
          if (Number.isNaN(d.getTime())) return raw;
          return d.toLocaleString("ru-RU", {
            day: "2-digit",
            month: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
          });
        };

        return (
          <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={() => setSelectedSite(null)}>
            <div
              className="flex h-full w-full max-w-md flex-col border-l border-[#27272A] bg-[#111114] shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex shrink-0 items-start justify-between gap-3 border-b border-[#27272A] px-5 py-4">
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

              <div className="overflow-y-auto px-5 py-4 space-y-4">
                {/* Settings */}
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <div className="text-xs font-medium text-zinc-300">Маршрут</div>
                    <SegmentedControl
                      value={inspectorMode}
                      options={inspectorModeOpts}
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
                      <div ref={inspectorStratRef} className="relative">
                        <button
                          type="button"
                          onClick={() => setInspectorStratOpen((v) => !v)}
                          aria-expanded={inspectorStratOpen}
                          className="flex w-full items-center justify-between gap-2 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-xs text-zinc-100 transition-colors hover:bg-[#18181B]/60 focus:border-[#10B981] focus:outline-none"
                        >
                          <span className="truncate">{inspectorStrategy || "По умолчанию"}</span>
                          <ChevronDown className={`h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform ${inspectorStratOpen ? "rotate-180" : ""}`} />
                        </button>
                        {inspectorStratOpen && (
                          <div className="absolute left-0 right-0 z-30 mt-1 max-h-56 overflow-y-auto rounded-md border border-[#27272A] bg-[#111114] py-1 shadow-xl">
                            <button
                              type="button"
                              onClick={() => {
                                setInspectorStrategy("");
                                setInspectorStratOpen(false);
                              }}
                              className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors hover:bg-[#18181B] ${
                                !inspectorStrategy ? "font-medium text-zinc-100" : "text-zinc-300"
                              }`}
                            >
                              <span>По умолчанию</span>
                              {!inspectorStrategy && <Check className="h-3.5 w-3.5 shrink-0 text-[#10B981]" />}
                            </button>
                            {availableStrategies.map((sid) => {
                              const active = inspectorStrategy === sid;
                              return (
                                <button
                                  key={sid}
                                  type="button"
                                  onClick={() => {
                                    setInspectorStrategy(sid);
                                    setInspectorStratOpen(false);
                                  }}
                                  className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors hover:bg-[#18181B] ${
                                    active ? "font-medium text-zinc-100" : "text-zinc-300"
                                  }`}
                                >
                                  <span className="truncate">{sid}</span>
                                  {active && <Check className="h-3.5 w-3.5 shrink-0 text-[#10B981]" />}
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Primary actions right under settings */}
                  <div className="space-y-2 pt-1">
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
                        <span>Автоподбор</span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* Rule & status */}
                <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-1.5">
                  <div className="flex items-center justify-between pb-1 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                    <span>Правило и статус</span>
                    {detailsLoading && <Loader2 className="h-3 w-3 animate-spin text-zinc-500" />}
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>Источник</span>
                    <span className="font-medium text-zinc-200">{sourceLabel}</span>
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>Обновлено</span>
                    <span className="font-mono text-zinc-300 tabular-nums">{formatUpdated(updatedLabel)}</span>
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>Диагноз</span>
                    <span className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${DIAGNOSIS_BADGE[selectedSite.diagnosis]}`}>
                      {selectedSite.diagnosis_label}
                    </span>
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>Текущий слой</span>
                    <span className="font-mono uppercase text-zinc-100">{selectedSite.effective_layer}</span>
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>Стратегия</span>
                    <span className="font-mono text-zinc-200">{selectedSite.strategy_id || "—"}</span>
                  </div>
                  <div className="flex justify-between text-zinc-400">
                    <span>TTFB / сбои</span>
                    <span className="font-mono text-zinc-200 tabular-nums">
                      {selectedSite.ttfb_ms !== null ? `${Math.round(selectedSite.ttfb_ms)} ms` : "—"} · {selectedSite.consecutive_fails}
                    </span>
                  </div>
                </div>

                {/* DPI strategy stats */}
                {selectedSite.effective_layer.toLowerCase() === "dpi" && (
                  <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-1.5">
                    <div className="flex items-center gap-1.5 pb-1 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                      <span>Статистика DPI-стратегии</span>
                      <InfoTip text="Скользящая оценка успешности стратегии на твоём провайдере: свежие результаты весят больше старых." />
                    </div>
                    {stat ? (
                      <>
                        <div className="flex justify-between text-zinc-400">
                          <span>EWMA-винрейт</span>
                          <span
                            className={`font-mono font-medium tabular-nums ${
                              stat.win_rate >= 70
                                ? "text-[#34D399]"
                                : stat.win_rate >= 40
                                  ? "text-amber-300"
                                  : "text-[#F87171]"
                            }`}
                          >
                            {stat.win_rate.toFixed(1)}%
                          </span>
                        </div>
                        <div className="flex justify-between text-zinc-400">
                          <span>W / F</span>
                          <span className="font-mono text-zinc-200 tabular-nums">
                            {stat.ewma_wins.toFixed(1)} / {stat.ewma_fails.toFixed(1)}
                          </span>
                        </div>
                        <div className="flex justify-between text-zinc-400">
                          <span>Средний TTFB</span>
                          <span className="font-mono text-zinc-200 tabular-nums">
                            {stat.ewma_ttfb_ms !== null ? `${Math.round(stat.ewma_ttfb_ms)} ms` : "—"}
                          </span>
                        </div>
                        <div className="flex justify-between text-zinc-400">
                          <span>Cooldown</span>
                          <span className={`font-mono ${stat.in_cooldown ? "text-amber-300" : "text-[#34D399]"}`}>
                            {stat.in_cooldown ? `пауза ${stat.cooldown_remaining_sec}с` : "активна"}
                          </span>
                        </div>
                      </>
                    ) : (
                      <div className="text-[11px] text-zinc-500">
                        Статистика для этой стратегии пока не накоплена.
                      </div>
                    )}
                  </div>
                )}

                {/* Active sockets right now */}
                <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                    <span>Активные сокеты ({siteDetails?.active_sockets_count ?? 0})</span>
                    {(siteDetails?.active_sockets_count ?? 0) > 0 && (
                      <span className="font-mono normal-case text-zinc-400 tabular-nums">
                        ↑ {formatBytes(siteDetails?.active_up_bytes ?? 0)} / ↓ {formatBytes(siteDetails?.active_down_bytes ?? 0)}
                      </span>
                    )}
                  </div>
                  {activeSockets.length > 0 ? (
                    <div className="space-y-1.5 max-h-40 overflow-y-auto">
                      {activeSockets.slice(0, 8).map((sock) => (
                        <div
                          key={sock.id}
                          className="flex items-center justify-between gap-2 rounded border border-[#27272A]/70 bg-[#111114] px-2.5 py-1.5 text-[11px]"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-zinc-200">{sock.process || "—"}</div>
                            <div className="truncate font-mono text-[10px] text-zinc-500">
                              {sock.rule || sock.strategy_id || "—"}
                            </div>
                          </div>
                          <span className="shrink-0 font-mono text-[10px] text-zinc-400 tabular-nums">
                            ↑ {formatBytes(sock.upload_bytes)} / ↓ {formatBytes(sock.download_bytes)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-zinc-500">Сейчас нет открытых сокетов.</div>
                  )}
                </div>

                {/* Last check / autopick result */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                    Последняя проверка
                  </div>
                  {activeCheck ? (
                    <div
                      className={`rounded-md border p-3 text-xs space-y-1 ${
                        activeCheck.ok
                          ? "border-[#10B981]/30 bg-[#10B981]/10 text-[#34D399]"
                          : "border-[#EF4444]/30 bg-[#EF4444]/10 text-[#F87171]"
                      }`}
                    >
                      <div className="flex items-center justify-between font-medium">
                        <span>{activeCheck.diagnosis_label}</span>
                        <span className="font-mono tabular-nums">
                          {activeCheck.latency_ms !== null ? `${Math.round(activeCheck.latency_ms)} ms` : "—"}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] opacity-85 break-words">
                        {activeCheck.status_code !== null
                          ? `HTTP ${activeCheck.status_code}`
                          : activeCheck.error || "Нет ответа"}
                      </div>
                      {activeCheck.tested_at && (
                        <div className="font-mono text-[10px] opacity-70">
                          {activeCheck.tested_at === "только что" ? "только что" : formatUpdated(activeCheck.tested_at)}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-[11px] text-zinc-500">
                      Проверка ещё не запускалась.
                    </div>
                  )}
                </div>

                {/* Destructive actions below divider */}
                <div className="grid grid-cols-2 gap-2 border-t border-[#27272A] pt-3">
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
        );
      })()}

      {/* Group Inspector Drawer */}
      {selectedGroup && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-black/50"
          onClick={() => {
            setSelectedGroupKey(null);
            setGroupStratOpen(false);
          }}
        >
          <div
            className="flex h-full w-full max-w-md flex-col border-l border-[#27272A] bg-[#111114] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex shrink-0 items-start justify-between gap-3 border-b border-[#27272A] px-5 py-4">
              <div className="min-w-0">
                <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Инспектор группы
                </div>
                <div className="mt-0.5 truncate text-sm font-semibold text-zinc-100">
                  {selectedGroup.label} · {pluralizeDomains(selectedGroup.items.length)}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSelectedGroupKey(null);
                  setGroupStratOpen(false);
                }}
                className="rounded p-1 text-zinc-400 hover:bg-[#18181B] hover:text-zinc-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="overflow-y-auto px-5 py-4 space-y-4">
              {/* Group route settings */}
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-zinc-300">Слой для всей группы</div>
                  <SegmentedControl
                    value={groupInspectorMode}
                    options={inspectorModeOpts}
                    onChange={setGroupInspectorMode}
                    className="flex-wrap"
                  />
                </div>

                {groupInspectorMode === "dpi" && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-zinc-300">Стратегия DPI (TLS)</span>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {availableStrategies.length} шт.
                      </span>
                    </div>
                    <div ref={groupStratRef} className="relative">
                      <button
                        type="button"
                        onClick={() => setGroupStratOpen((v) => !v)}
                        aria-expanded={groupStratOpen}
                        className="flex w-full items-center justify-between gap-2 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-xs text-zinc-100 transition-colors hover:bg-[#18181B]/60 focus:border-[#10B981] focus:outline-none"
                      >
                        <span className="truncate">{groupInspectorStrategy || "По умолчанию"}</span>
                        <ChevronDown className={`h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform ${groupStratOpen ? "rotate-180" : ""}`} />
                      </button>
                      {groupStratOpen && (
                        <div className="absolute left-0 right-0 z-30 mt-1 max-h-56 overflow-y-auto rounded-md border border-[#27272A] bg-[#111114] py-1 shadow-xl">
                          <button
                            type="button"
                            onClick={() => {
                              setGroupInspectorStrategy("");
                              setGroupStratOpen(false);
                            }}
                            className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors hover:bg-[#18181B] ${
                              !groupInspectorStrategy ? "font-medium text-zinc-100" : "text-zinc-300"
                            }`}
                          >
                            <span>По умолчанию</span>
                            {!groupInspectorStrategy && <Check className="h-3.5 w-3.5 shrink-0 text-[#10B981]" />}
                          </button>
                          {availableStrategies.map((sid) => {
                            const active = groupInspectorStrategy === sid;
                            return (
                              <button
                                key={sid}
                                type="button"
                                onClick={() => {
                                  setGroupInspectorStrategy(sid);
                                  setGroupStratOpen(false);
                                }}
                                className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors hover:bg-[#18181B] ${
                                  active ? "font-medium text-zinc-100" : "text-zinc-300"
                                }`}
                              >
                                <span className="truncate">{sid}</span>
                                {active && <Check className="h-3.5 w-3.5 shrink-0 text-[#10B981]" />}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div className="space-y-2 pt-1">
                  <button
                    type="button"
                    disabled={groupInspectorBusy}
                    onClick={() => void applyGroupInspector()}
                    className="flex w-full items-center justify-center gap-2 rounded-md bg-[#3B82F6] px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50"
                  >
                    {groupInspectorBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>Применить ко всей группе</span>
                  </button>
                  <button
                    type="button"
                    disabled={groupInspectorBusy}
                    onClick={() => void applyGroupInspector("auto")}
                    className="flex w-full items-center justify-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs text-zinc-300 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Сбросить всю группу в Авто</span>
                  </button>
                </div>
              </div>

              {/* Group summary */}
              <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-1.5">
                <div className="pb-1 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Сводка группы
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Текущий слой</span>
                  <span className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${selectedGroup.summaryCls}`}>
                    {selectedGroup.summaryLabel}
                  </span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Суммарный трафик</span>
                  <span className="font-mono text-zinc-200 tabular-nums">
                    {selectedGroup.totalBytes > 0 ? formatBytes(selectedGroup.totalBytes) : "—"}
                  </span>
                </div>
                <div className="flex justify-between text-zinc-400">
                  <span>Последняя активность</span>
                  <span className="font-mono text-zinc-200 tabular-nums">
                    {formatRelativeTime(selectedGroup.maxLastSeen || null)}
                  </span>
                </div>
              </div>

              {/* Domains inside group */}
              <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3 text-xs space-y-2">
                <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Домены в группе ({selectedGroup.items.length})
                </div>
                <div className="max-h-72 space-y-1.5 overflow-y-auto pr-0.5">
                  {selectedGroup.items.map((site) => {
                    const badge = LAYER_BADGE[site.effective_layer] ?? {
                      label: site.effective_layer,
                      cls: "border-[#27272A] bg-[#18181B] text-zinc-300",
                    };
                    return (
                      <button
                        key={site.domain}
                        type="button"
                        onClick={() => openInspector(site)}
                        className="flex w-full items-center justify-between gap-2 rounded border border-[#27272A]/70 bg-[#111114] px-2.5 py-1.5 text-left transition-colors hover:border-zinc-700 hover:bg-[#18181B]"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] text-zinc-200">{site.domain}</div>
                          {siteTrafficBytes(site) > 0 ? (
                            <div className="font-mono text-[10px] text-zinc-500 tabular-nums">
                              {formatBytes(siteTrafficBytes(site))}
                            </div>
                          ) : null}
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <span className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${badge.cls}`}>
                            {badge.label}
                          </span>
                          <ChevronRight className="h-3.5 w-3.5 text-zinc-500" />
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
