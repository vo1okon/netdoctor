import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowUpDown,
  Bug,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  FileText,
  FolderOpen,
  Globe,
  Loader2,
  MoreHorizontal,
  Network,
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
import { BugReportModal } from "../components/BugReportModal";
import { EmptyState } from "../components/ui/EmptyState";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonLines, SkeletonRows } from "../components/ui/Skeleton";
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
  { value: "sites", label: "Сайты", activeClass: "bg-elevated text-primary" },
  { value: "connections", label: "Активные подключения", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "logs", label: "Логи", activeClass: "bg-violet-500/15 text-violet-300" },
];

const LAYER_OPTS: Array<{ value: LayerFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
  { value: "dpi", label: "DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "dns", label: "DNS", activeClass: "bg-cyan-500/15 text-cyan-300" },
  { value: "direct", label: "Direct", activeClass: "bg-elevated text-primary" },
];

const LOG_SOURCE_OPTS: Array<{ value: LogSource; label: string; activeClass: string }> = [
  { value: "netdoctor", label: "tako", activeClass: "bg-elevated text-primary" },
  { value: "sing-box", label: "sing-box", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "xray", label: "xray", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "winws2-tcp", label: "winws2-tcp", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "winws2-udp", label: "winws2-udp", activeClass: "bg-emerald-500/15 text-emerald-300" },
];

const LOG_LEVEL_OPTS: Array<{ value: LogLevelFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
  { value: "warn", label: "WARN/ERROR", activeClass: "bg-amber-500/15 text-amber-300" },
];

const INSPECTOR_MODE_OPTS: Array<{ value: SiteRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-elevated text-primary" },
  { value: "direct", label: "Direct", activeClass: "bg-elevated text-primary" },
  { value: "dpi", label: "DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "dns", label: "DNS", activeClass: "bg-cyan-500/15 text-cyan-300" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
];

const SORT_OPTS: Array<{ value: MonitorSitesSort; label: string }> = [
  { value: "recent", label: "Недавние" },
  { value: "traffic", label: "По трафику" },
  { value: "name", label: "По имени" },
];

const LAYER_BADGE: Record<string, { label: string; cls: string }> = {
  dpi: { label: "DPI", cls: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300" },
  vpn: { label: "VPN", cls: "border-blue-500/25 bg-blue-500/10 text-blue-300" },
  ai: { label: "VPN", cls: "border-blue-500/25 bg-blue-500/10 text-blue-300" },
  dns: { label: "DNS", cls: "border-cyan-500/25 bg-cyan-500/10 text-cyan-300" },
  direct: { label: "Direct", cls: "border-subtle bg-elevated text-secondary" },
  block: { label: "Block", cls: "border-rose-500/25 bg-rose-500/10 text-rose-300" },
};

const DIAGNOSIS_BADGE: Record<SiteDiagnosis, string> = {
  ok: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  stalled: "border-amber-500/30 bg-amber-500/15 text-amber-300",
  ip_block: "border-rose-500/30 bg-rose-500/15 text-rose-300",
  offloaded: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  dpi_rst: "border-rose-500/25 bg-rose-500/10 text-rose-300",
  timeout: "border-amber-500/25 bg-amber-500/10 text-amber-300",
  geo_403: "border-violet-500/25 bg-violet-500/10 text-violet-300",
  needs_vpn: "border-rose-500/30 bg-rose-500/15 text-rose-300",
  dns_poison: "border-rose-500/25 bg-rose-500/10 text-rose-300",
  unknown: "border-subtle bg-elevated text-muted",
};

const NEEDS_VPN_DIAGNOSES: ReadonlySet<SiteDiagnosis> = new Set(["ip_block", "geo_403", "needs_vpn"]);
const NEEDS_VPN_TOOLTIP = "Блокировка по IP/региону — без VPN не открыть";

const VIEW_MODE_OPTS: Array<{ value: MonitorSitesView; label: string; activeClass: string }> = [
  { value: "grouped", label: "По группам", activeClass: "bg-elevated text-primary" },
  { value: "flat", label: "Списком", activeClass: "bg-elevated text-primary" },
];

const SITE_SOURCE_BADGE: Record<string, string> = {
  auto_demotion: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  default_dpi: "border-emerald-500/20 bg-emerald-500/5 text-emerald-300/90",
  vpn_verified: "border-blue-500/25 bg-blue-500/10 text-blue-300",
  manual: "border-amber-500/25 bg-amber-500/10 text-amber-300",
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
  hasNeedsVpn: boolean;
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
  const [debouncedSiteQuery, setDebouncedSiteQuery] = useState("");
  const deferredSiteQuery = useDeferredValue(siteQuery);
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
  const [debouncedConnQuery, setDebouncedConnQuery] = useState("");
  const deferredConnQuery = useDeferredValue(connQuery);
  const [connLayer, setConnLayer] = useState<LayerFilter>("all");

  // Logs state
  const [logSource, setLogSource] = useState<LogSource>("netdoctor");
  const [logLevel, setLogLevel] = useState<LogLevelFilter>("all");
  const [logQuery, setLogQuery] = useState("");
  const deferredLogQuery = useDeferredValue(logQuery);
  const [logData, setLogData] = useState<MonitorLogsResponse | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [bundleModalOpen, setBundleModalOpen] = useState(false);
  const logBoxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedSiteQuery(siteQuery), 150);
    return () => window.clearTimeout(id);
  }, [siteQuery]);

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedConnQuery(connQuery), 150);
    return () => window.clearTimeout(id);
  }, [connQuery]);

  const loadSites = useCallback(
    async (silent = false) => {
      if (!silent) setSitesLoading(true);
      try {
        const res = await api.getMonitorSites({
          q: debouncedSiteQuery.trim(),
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
    [debouncedSiteQuery, includeCatalog, problemsOnly, pushToast, siteLayer, siteSort]
  );

  const loadConnections = useCallback(
    async (silent = false) => {
      if (!silent) setConnLoading(true);
      try {
        const res = await api.getMonitorConnections({
          q: debouncedConnQuery.trim(),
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
    [connLayer, debouncedConnQuery, pushToast]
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
    void loadSites(sites.length > 0);
    const id = window.setInterval(() => {
      void loadSites(true);
    }, 3000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, loadSites]);

  useEffect(() => {
    if (tab !== "connections") return;
    void loadConnections(connections.length > 0);
    if (connPaused) return;
    const id = window.setInterval(() => {
      void loadConnections(true);
    }, 2000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, connPaused, loadConnections]);

  useEffect(() => {
    if (tab === "logs") void loadLogs();
  }, [tab, loadLogs]);

  const filteredSites = useMemo<MonitorSiteItem[]>(() => {
    const q = deferredSiteQuery.trim().toLowerCase();
    if (!q) return sites;
    return sites.filter(
      (s) =>
        s.domain.toLowerCase().includes(q) ||
        (s.group_label || "").toLowerCase().includes(q) ||
        (s.strategy_id || "").toLowerCase().includes(q) ||
        (s.diagnosis_label || "").toLowerCase().includes(q)
    );
  }, [sites, deferredSiteQuery]);

  const siteGroups = useMemo<SiteGroup[]>(() => {
    const map = new Map<string, MonitorSiteItem[]>();
    const labels = new Map<string, string>();
    for (const s of filteredSites) {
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
      let summaryCls = "border-amber-500/25 bg-amber-500/10 text-amber-300";
      if (uniqueLayers.size === 1) {
        const only = sortedItems[0].effective_layer.toLowerCase();
        const badge = LAYER_BADGE[only];
        summaryLayer = only;
        summaryLabel = badge?.label ?? only;
        summaryCls = badge?.cls ?? "border-subtle bg-elevated text-secondary";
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
        hasNeedsVpn: sortedItems.some((it) => NEEDS_VPN_DIAGNOSES.has(it.diagnosis)),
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
  }, [filteredSites, siteSort]);

  const filteredConnections = useMemo<MonitorConnectionItem[]>(() => {
    const q = deferredConnQuery.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter(
      (c) =>
        (c.process || "").toLowerCase().includes(q) ||
        (c.host || "").toLowerCase().includes(q) ||
        (c.dst_ip || "").toLowerCase().includes(q) ||
        (c.rule || "").toLowerCase().includes(q) ||
        (c.strategy_id || "").toLowerCase().includes(q)
    );
  }, [connections, deferredConnQuery]);

  const connectionGroups = useMemo<ConnectionProcessGroup[]>(() => {
    const map = new Map<string, MonitorConnectionItem[]>();
    for (const c of filteredConnections) {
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
      let summaryCls = "border-amber-500/25 bg-amber-500/10 text-amber-300";
      if (uniqueLayers.size === 1) {
        const only = sortedItems[0].effective_layer.toLowerCase();
        const badge = LAYER_BADGE[only];
        summaryLabel = badge?.label ?? only;
        summaryCls = badge?.cls ?? "border-subtle bg-elevated text-secondary";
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
  }, [filteredConnections]);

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

  useEffect(() => {
    if (!selectedSite && !selectedGroupKey) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (inspectorStratOpen) {
        setInspectorStratOpen(false);
        return;
      }
      if (groupStratOpen) {
        setGroupStratOpen(false);
        return;
      }
      if (selectedSite) {
        setSelectedSite(null);
      } else if (selectedGroupKey) {
        setSelectedGroupKey(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [groupStratOpen, inspectorStratOpen, selectedGroupKey, selectedSite]);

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
        pushToast("error", err instanceof Error ? err.message : "Не удалось обновить группу");
      } finally {
        setGroupInspectorBusy(false);
      }
    },
    [groupInspectorMode, groupInspectorStrategy, loadSites, pushToast, selectedGroup]
  );

  const visibleLogs = useMemo(() => {
    const lines = logData?.lines ?? [];
    const q = deferredLogQuery.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((l) => l.text.toLowerCase().includes(q));
  }, [logData, deferredLogQuery]);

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
      pushToast("error", err instanceof Error ? err.message : "Не удалось сохранить маршрут");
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
      pushToast("error", err instanceof Error ? err.message : "Не удалось проверить домен");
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
        if (res.ok) {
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
        }
        void loadSiteDetails(clean);
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось подобрать маршрут");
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
      pushToast("error", err instanceof Error ? err.message : "Не удалось очистить кэш");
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

  const createBugReport = () => {
    setBundleModalOpen(true);
  };

  return (
    <div className="mx-auto flex h-full min-h-0 w-full max-w-[1440px] flex-col gap-4 px-6 py-5">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-primary">Монитор сети</h1>
          <p className="text-sm text-muted">Домены, активные подключения и логи</p>
        </div>
        <SegmentedControl value={tab} options={TAB_OPTS} onChange={setTab} size="md" />
      </div>

      {/* Sub-tab 1: Sites */}
      {tab === "sites" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                type="text"
                value={siteQuery}
                onChange={(e) => setSiteQuery(e.target.value)}
                placeholder="Поиск по домену или стратегии..."
                className="h-8 w-full rounded-lg border border-subtle bg-surface pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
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
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 text-xs text-primary transition-colors duration-150 hover:bg-hover focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
              >
                <ArrowUpDown className="h-3.5 w-3.5 text-muted" />
                <span>{SORT_OPTS.find((o) => o.value === siteSort)?.label ?? "Недавние"}</span>
                <ChevronDown className={`h-3.5 w-3.5 text-muted transition-transform duration-150 ${sortMenuOpen ? "rotate-180" : ""}`} />
              </button>
              {sortMenuOpen && (
                <div className="absolute right-0 z-20 mt-1 w-40 rounded-lg border border-strong bg-elevated py-1 shadow-xl">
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
                        className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition-colors duration-150 hover:bg-hover ${
                          active ? "font-medium text-primary" : "text-secondary"
                        }`}
                      >
                        <span>{opt.label}</span>
                        {active && <Check className="h-3.5 w-3.5 text-blue-400" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => setProblemsOnly((v) => !v)}
              className={`h-8 rounded-lg border px-2.5 text-xs font-medium transition-colors duration-150 ${
                problemsOnly
                  ? "border-rose-500/35 bg-rose-500/15 text-rose-300"
                  : "border-subtle bg-elevated text-secondary hover:bg-hover hover:text-primary"
              }`}
            >
              Только проблемные
            </button>
            <button
              type="button"
              onClick={() => setIncludeCatalog((v) => !v)}
              title="Показать все домены из встроенного каталога и калибровки, даже если вы их не открывали"
              className={`h-8 rounded-lg border px-2.5 text-xs font-medium transition-colors duration-150 ${
                includeCatalog
                  ? "border-blue-500/35 bg-blue-500/15 text-blue-300"
                  : "border-subtle bg-elevated text-secondary hover:bg-hover hover:text-primary"
              }`}
            >
              Каталог
            </button>
            <div className="relative">
              <button
                type="button"
                disabled={maintBusy}
                onClick={() => setMaintOpen((v) => !v)}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-2.5 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
              >
                <MoreHorizontal className="h-3.5 w-3.5" />
                <span>Обслуживание</span>
              </button>
              {maintOpen && (
                <div
                  className="absolute right-0 z-20 mt-1 w-56 rounded-lg border border-strong bg-elevated py-1 shadow-xl"
                  onMouseLeave={() => setMaintOpen(false)}
                >
                  <button
                    type="button"
                    onClick={() => void runMaintenance("reset_problematic")}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    <RotateCcw className="h-3.5 w-3.5 text-amber-400" />
                    <span>Сбросить проблемные</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void runMaintenance("clear_unpinned")}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-rose-300 transition-colors duration-150 hover:bg-hover"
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
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${sitesLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          {sitesLoading && sites.length === 0 ? (
            <SkeletonRows count={8} heightClass="h-10" roundedClass="rounded-lg" />
          ) : filteredSites.length === 0 ? (
            <EmptyState
              icon={Globe}
              title="Домены не найдены"
              description={
                siteQuery.trim() || siteLayer !== "all" || problemsOnly
                  ? "С такими фильтрами доменов нет. Сбросьте поиск или выберите «Все»."
                  : "Открытые сайты появятся здесь, когда защита начнёт работу."
              }
              action={
                (siteQuery.trim() || siteLayer !== "all" || problemsOnly) && (
                  <button
                    type="button"
                    onClick={() => {
                      setSiteQuery("");
                      setSiteLayer("all");
                      setProblemsOnly(false);
                    }}
                    className="h-8 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    Сбросить фильтры
                  </button>
                )
              }
            />
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-subtle bg-surface">
              <div className="min-h-0 flex-1 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 z-10 border-b border-subtle bg-table-head text-[11px] uppercase tracking-wider text-muted">
                    <tr>
                      <th className="px-3.5 py-2.5 font-medium">Домен / группа</th>
                      <th className="px-3 py-2.5 font-medium">Слой</th>
                      <th className="px-3 py-2.5 font-medium">Источник / статус</th>
                      <th className="px-3 py-2.5 text-right font-medium">Трафик</th>
                      <th className="px-3 py-2.5 text-right font-medium">Активность</th>
                      <th className="w-10 py-2.5 pl-2 pr-3" aria-hidden="true" />
                    </tr>
                  </thead>
                <tbody className="divide-y divide-subtle">
                  {siteView === "grouped"
                    ? siteGroups.flatMap((group) => {
                        if (group.items.length === 1) {
                          const site = group.items[0];
                          const badge = LAYER_BADGE[site.effective_layer] ?? {
                            label: site.effective_layer,
                            cls: "border-subtle bg-elevated text-secondary",
                          };
                          const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-subtle bg-elevated text-secondary" : "";
                          return [
                            <tr
                              key={site.domain}
                              onClick={() => openInspector(site)}
                              className="group cursor-pointer transition-colors duration-150 hover:bg-hover/65"
                            >
                              <td className="px-3.5 py-2">
                                <div className="flex items-center gap-2">
                                  <span className="flex h-4 w-5 shrink-0 items-center justify-center" aria-hidden="true" />
                                  <span className="font-mono text-primary">{site.domain}</span>
                                </div>
                              </td>
                              <td className="px-3 py-2">
                                <span
                                  className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${badge.cls}`}
                                >
                                  {badge.label}
                                </span>
                              </td>
                              <td className="px-3 py-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis) && (
                                    <span
                                      title={NEEDS_VPN_TOOLTIP}
                                      className="inline-block rounded-md border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-rose-300"
                                    >
                                      Нужен VPN
                                    </span>
                                  )}
                                  {site.source_label ? (
                                    <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${srcCls}`}>
                                      {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                      {site.source_label}
                                    </span>
                                  ) : site.has_problem ? (
                                    <span
                                      title={site.block_picture || site.diagnosis_label}
                                      className={`inline-block rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}
                                    >
                                      {site.diagnosis_label}
                                    </span>
                                  ) : !(isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis)) ? (
                                    <span className="font-mono text-[10px] text-muted">{site.status}</span>
                                  ) : null}
                                </div>
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                                {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                                {formatRelativeTime(site.last_seen_at)}
                              </td>
                              <td className="w-10 py-2 pl-2 pr-3 text-right">
                                <ChevronRight className="ml-auto h-4 w-4 text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                              </td>
                            </tr>,
                          ];
                        }

                        const isExpanded = Boolean(expandedGroups[group.key]);
                        const groupRows = [
                          <tr
                            key={`grp:${group.key}`}
                            onClick={() => toggleGroupExpanded(group.key)}
                            className="group cursor-pointer bg-elevated/55 transition-colors duration-150 hover:bg-hover"
                          >
                            <td className="px-3.5 py-2.5">
                              <div className="flex items-center gap-2">
                                <span className="flex h-4 w-5 shrink-0 items-center justify-center">
                                  {isExpanded ? (
                                    <ChevronDown className="h-3.5 w-3.5 text-secondary" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5 text-secondary" />
                                  )}
                                </span>
                                <span className="font-medium text-primary">{group.label}</span>
                                <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary tabular-nums">
                                  {group.items.length}
                                </span>
                              </div>
                            </td>
                            <td className="px-3 py-2.5">
                              <span
                                className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${group.summaryCls}`}
                              >
                                {group.summaryLabel}
                              </span>
                            </td>
                            <td className="px-3 py-2.5 text-[11px] text-muted">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {isDpiOnly && group.hasNeedsVpn && (
                                  <span
                                    title={NEEDS_VPN_TOOLTIP}
                                    className="inline-block rounded-md border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-rose-300"
                                  >
                                    Нужен VPN
                                  </span>
                                )}
                                {group.hasProblem ? (
                                  <span className="rounded-md border border-rose-500/25 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-rose-300">
                                    Есть сбои
                                  </span>
                                ) : !(isDpiOnly && group.hasNeedsVpn) ? (
                                  <span>Группа доменов</span>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono text-[11px] text-primary tabular-nums whitespace-nowrap">
                              {group.totalBytes > 0 ? formatBytes(group.totalBytes) : "—"}
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono text-[11px] text-primary tabular-nums whitespace-nowrap">
                              {formatRelativeTime(group.maxLastSeen || null)}
                            </td>
                            <td className="w-10 py-2.5 pl-2 pr-3 text-right" onClick={(e) => e.stopPropagation()}>
                              <button
                                type="button"
                                onClick={() => openGroupInspector(group)}
                                title="Настроить группу"
                                aria-label="Настроить группу"
                                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-secondary transition-colors duration-150 hover:bg-canvas hover:text-primary"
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
                              cls: "border-subtle bg-elevated text-secondary",
                            };
                            const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-subtle bg-elevated text-secondary" : "";
                            groupRows.push(
                              <tr
                                key={`sub:${group.key}:${site.domain}`}
                                onClick={() => openInspector(site)}
                                className="group cursor-pointer bg-canvas/65 transition-colors duration-150 hover:bg-hover/70"
                              >
                                <td className="py-2 pl-8 pr-3.5">
                                  <div className="border-l border-subtle pl-3 font-mono text-[11px] text-secondary transition-colors duration-150 group-hover:text-primary">
                                    {site.domain}
                                  </div>
                                </td>
                                <td className="px-3 py-2">
                                  <span
                                    className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${badge.cls}`}
                                  >
                                    {badge.label}
                                  </span>
                                </td>
                                <td className="px-3 py-2">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    {isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis) && (
                                      <span
                                        title={NEEDS_VPN_TOOLTIP}
                                        className="inline-block rounded-md border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-rose-300"
                                      >
                                        Нужен VPN
                                      </span>
                                    )}
                                    {site.source_label ? (
                                      <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${srcCls}`}>
                                        {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                        {site.source_label}
                                      </span>
                                    ) : site.has_problem ? (
                                      <span
                                        title={site.block_picture || site.diagnosis_label}
                                        className={`inline-block rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}
                                      >
                                        {site.diagnosis_label}
                                      </span>
                                    ) : !(isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis)) ? (
                                      <span className="font-mono text-[10px] text-muted">{site.status}</span>
                                    ) : null}
                                  </div>
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                                  {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                                </td>
                                <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                                  {formatRelativeTime(site.last_seen_at)}
                                </td>
                                <td className="w-10 py-2 pl-2 pr-3 text-right">
                                  <ChevronRight className="ml-auto h-4 w-4 text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                                </td>
                              </tr>
                            );
                          }
                        }
                        return groupRows;
                      })
                    : filteredSites.map((site) => {
                        const badge = LAYER_BADGE[site.effective_layer] ?? {
                          label: site.effective_layer,
                          cls: "border-subtle bg-elevated text-secondary",
                        };
                        const srcCls = site.source ? SITE_SOURCE_BADGE[site.source] ?? "border-subtle bg-elevated text-secondary" : "";
                        return (
                          <tr
                            key={site.domain}
                            onClick={() => openInspector(site)}
                            className="group cursor-pointer transition-colors duration-150 hover:bg-hover/65"
                          >
                            <td className="px-3.5 py-2">
                              <div className="flex items-center gap-2">
                                <span className="flex h-4 w-5 shrink-0 items-center justify-center" aria-hidden="true" />
                                <span className="font-mono text-primary">{site.domain}</span>
                              </div>
                            </td>
                            <td className="px-3 py-2">
                              <span
                                className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${badge.cls}`}
                              >
                                {badge.label}
                              </span>
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis) && (
                                  <span
                                    title={NEEDS_VPN_TOOLTIP}
                                    className="inline-block rounded-md border border-rose-500/35 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-rose-300"
                                  >
                                    Нужен VPN
                                  </span>
                                )}
                                {site.source_label ? (
                                  <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${srcCls}`}>
                                    {site.pinned && <Pin className="h-2.5 w-2.5" />}
                                    {site.source_label}
                                  </span>
                                ) : site.has_problem ? (
                                  <span
                                    title={site.block_picture || site.diagnosis_label}
                                    className={`inline-block rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${DIAGNOSIS_BADGE[site.diagnosis] ?? DIAGNOSIS_BADGE.unknown}`}
                                  >
                                    {site.diagnosis_label}
                                  </span>
                                ) : !(isDpiOnly && NEEDS_VPN_DIAGNOSES.has(site.diagnosis)) ? (
                                  <span className="font-mono text-[10px] text-muted">{site.status}</span>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                              {siteTrafficBytes(site) > 0 ? formatBytes(siteTrafficBytes(site)) : "—"}
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                              {formatRelativeTime(site.last_seen_at)}
                            </td>
                            <td className="w-10 py-2 pl-2 pr-3 text-right">
                              <ChevronRight className="ml-auto h-4 w-4 text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
                            </td>
                          </tr>
                        );
                      })}
                </tbody>
              </table>
              </div>
            </div>
          )}
        </section>
      )}

      {/* Sub-tab 2: Active connections */}
      {tab === "connections" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <div className="relative min-w-[180px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                type="text"
                value={connQuery}
                onChange={(e) => setConnQuery(e.target.value)}
                placeholder="Фильтр по процессу, хосту, IP или правилу..."
                className="h-8 w-full rounded-lg border border-subtle bg-surface pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
              />
            </div>
            <SegmentedControl value={connLayer} options={layerOpts} onChange={setConnLayer} />
            <button
              type="button"
              onClick={() => setConnPaused((p) => !p)}
              className={`inline-flex h-8 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium transition-colors duration-150 ${
                connPaused
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/20"
                  : "border-subtle bg-elevated text-primary hover:bg-hover"
              }`}
            >
              {connPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5 text-amber-400" />}
              <span>{connPaused ? "Пауза · Возобновить" : "Заморозить список"}</span>
            </button>
            <button
              type="button"
              onClick={() => void loadConnections()}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${connLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          {connLoading && connections.length === 0 ? (
            <SkeletonRows count={7} heightClass="h-10" roundedClass="rounded-lg" />
          ) : filteredConnections.length === 0 ? (
            <EmptyState
              icon={Network}
              title={
                connLayer !== "all" || connQuery.trim()
                  ? "Подключения не найдены"
                  : "Нет активных подключений"
              }
              description={
                connLayer !== "all" || connQuery.trim()
                  ? `По фильтру${connLayer !== "all" ? ` (${connLayer.toUpperCase()})` : ""} подключений нет. Сбросьте фильтры.`
                  : "Включите защиту и откройте любой сайт или приложение."
              }
              action={
                (connLayer !== "all" || connQuery.trim()) && (
                  <button
                    type="button"
                    onClick={() => {
                      setConnLayer("all");
                      setConnQuery("");
                    }}
                    className="h-8 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    Сбросить фильтры
                  </button>
                )
              }
            />
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-subtle bg-surface">
              <div className="min-h-0 flex-1 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 z-10 border-b border-subtle bg-table-head text-[11px] uppercase tracking-wider text-muted">
                    <tr>
                      <th className="px-3.5 py-2.5 font-medium">Процесс / хост</th>
                      <th className="px-3 py-2.5 font-medium">Слой</th>
                      <th className="px-3 py-2.5 font-medium">Правило</th>
                      <th className="px-3 py-2.5 font-medium">Стратегия / Нода</th>
                      <th className="px-3 py-2.5 text-right font-medium">Трафик</th>
                      <th className="w-9 py-2.5 pl-2 pr-3" aria-hidden="true" />
                    </tr>
                  </thead>
                <tbody className="divide-y divide-subtle">
                  {connectionGroups.flatMap((group) => {
                    const isExpanded = Boolean(expandedProcesses[group.process]);
                    const rows = [
                      <tr
                        key={`proc:${group.process}`}
                        onClick={() => toggleProcessExpanded(group.process)}
                        className="group cursor-pointer bg-elevated/55 transition-colors duration-150 hover:bg-hover"
                      >
                        <td className="px-3.5 py-2.5">
                          <div className="flex items-center gap-2">
                            <span className="flex h-4 w-5 shrink-0 items-center justify-center">
                              {isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5 text-secondary" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 text-secondary" />
                              )}
                            </span>
                            <span className="font-mono font-medium text-primary">{group.process}</span>
                            <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary tabular-nums">
                              {group.items.length}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${group.summaryCls}`}
                          >
                            {group.summaryLabel}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[11px] text-muted">—</td>
                        <td className="px-3 py-2.5 text-[11px] text-muted">—</td>
                        <td className="px-3 py-2.5 text-right font-mono text-[11px] text-primary tabular-nums whitespace-nowrap">
                          ↓ {formatBytes(group.totalDownload)} / ↑ {formatBytes(group.totalUpload)}
                        </td>
                        <td className="w-9 py-2.5 pl-2 pr-3" aria-hidden="true" />
                      </tr>,
                    ];

                    if (isExpanded) {
                      for (const c of group.items) {
                        const badge = LAYER_BADGE[c.effective_layer] ?? {
                          label: c.effective_layer,
                          cls: "border-subtle bg-elevated text-secondary",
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
                            className={`group bg-canvas/65 transition-colors duration-150 hover:bg-hover/70 ${canInspect ? "cursor-pointer" : ""}`}
                          >
                            <td className="max-w-[280px] py-2 pl-8 pr-3.5" title={endpoint}>
                              <div className="truncate border-l border-subtle pl-3 font-mono text-[11px] text-secondary transition-colors duration-150 group-hover:text-primary">
                                {endpoint}
                              </div>
                            </td>
                            <td className="px-3 py-2">
                              <span
                                className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${badge.cls}`}
                              >
                                {badge.label}
                              </span>
                            </td>
                            <td
                              className="max-w-[180px] truncate px-3 py-2 font-mono text-[11px] text-secondary"
                              title={c.rule || undefined}
                            >
                              {c.rule || "—"}
                            </td>
                            <td className="max-w-[160px] truncate px-3 py-2 font-mono text-[11px] text-secondary">
                              {c.strategy_id || "—"}
                            </td>
                            <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums whitespace-nowrap">
                              ↑ {formatBytes(c.upload_bytes)} / ↓ {formatBytes(c.download_bytes)}
                            </td>
                            <td className="w-9 py-2 pl-2 pr-3 text-right">
                              {canInspect && (
                                <ChevronRight className="ml-auto h-4 w-4 text-muted opacity-0 transition-opacity duration-150 group-hover:opacity-100" />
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
            </div>
          )}
        </section>
      )}

      {/* Sub-tab 3: Logs */}
      {tab === "logs" && (
        <section className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <SegmentedControl value={logSource} options={LOG_SOURCE_OPTS} onChange={setLogSource} />
            <SegmentedControl value={logLevel} options={LOG_LEVEL_OPTS} onChange={setLogLevel} />
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                type="text"
                value={logQuery}
                onChange={(e) => setLogQuery(e.target.value)}
                placeholder="Поиск по тексту лога..."
                className="h-8 w-full rounded-lg border border-subtle bg-surface pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
              />
            </div>
            <div className="flex h-8 items-center gap-3 rounded-lg border border-subtle bg-surface px-3">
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
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-2.5 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              <span>Открыть папку логов</span>
            </button>
            <button
              type="button"
              onClick={createBugReport}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-2.5 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
            >
              <Bug className="h-3.5 w-3.5" />
              <span>Баг-репорт</span>
            </button>
            <button
              type="button"
              onClick={() => void copyLogs()}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-2.5 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>Копировать</span>
            </button>
            <button
              type="button"
              onClick={() => void loadLogs()}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              title="Обновить"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${logLoading ? "animate-spin" : ""}`} />
            </button>
          </div>

          <div
            ref={logBoxRef}
            className="min-h-0 flex-1 overflow-auto rounded-xl border border-subtle bg-canvas p-3.5 font-mono text-[11px] leading-relaxed select-text"
          >
            {logLoading && visibleLogs.length === 0 ? (
              <SkeletonLines count={10} />
            ) : logData && !logData.exists ? (
              <EmptyState
                icon={FileText}
                title="Файл лога ещё не создан"
                description={`Файл ${logData.filename} появится после запуска этого компонента.`}
                className="border-none bg-transparent py-10"
              />
            ) : visibleLogs.length === 0 ? (
              <EmptyState
                icon={FileText}
                title="Записей не найдено"
                description="Измените фильтр уровня или строку поиска."
                className="border-none bg-transparent py-10"
              />
            ) : (
              visibleLogs.map((line, i) => (
                <div
                  key={i}
                  className={`whitespace-pre-wrap break-all ${
                    line.level === "error"
                      ? "text-rose-300"
                      : line.level === "warn"
                        ? "text-amber-300"
                        : "text-secondary"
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
          <div
            className="fixed inset-0 z-40 flex justify-end bg-black/60"
            role="dialog"
            aria-modal="true"
            aria-labelledby="domain-inspector-title"
            onClick={() => setSelectedSite(null)}
          >
            <div
              className="flex h-full w-full max-w-md flex-col border-l border-strong bg-surface shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex shrink-0 items-start justify-between gap-3 border-b border-subtle px-5 py-4">
                <div className="min-w-0">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                    Инспектор домена
                  </div>
                  <div id="domain-inspector-title" className="mt-0.5 truncate font-mono text-sm font-semibold text-primary">
                    {selectedSite.domain}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedSite(null)}
                  aria-label="Закрыть инспектор домена"
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="space-y-4 overflow-y-auto px-5 py-4">
                {/* Settings */}
                <div className="space-y-3">
                  <div className="space-y-1.5">
                    <div className="text-xs font-medium text-secondary">Маршрут</div>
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
                        <span className="text-xs font-medium text-secondary">Стратегия DPI (TLS)</span>
                        <span className="font-mono text-[10px] text-muted tabular-nums">
                          {availableStrategies.length} шт.
                        </span>
                      </div>
                      <div ref={inspectorStratRef} className="relative">
                        <button
                          type="button"
                          onClick={() => setInspectorStratOpen((v) => !v)}
                          aria-expanded={inspectorStratOpen}
                          className="flex h-9 w-full items-center justify-between gap-2 rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary transition-colors duration-150 hover:bg-hover/60 focus-visible:border-emerald-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
                        >
                          <span className="truncate">{inspectorStrategy || "По умолчанию"}</span>
                          <ChevronDown className={`h-3.5 w-3.5 shrink-0 text-muted transition-transform duration-150 ${inspectorStratOpen ? "rotate-180" : ""}`} />
                        </button>
                        {inspectorStratOpen && (
                          <div className="absolute left-0 right-0 z-30 mt-1 max-h-56 overflow-y-auto rounded-lg border border-strong bg-elevated py-1 shadow-xl">
                            <button
                              type="button"
                              onClick={() => {
                                setInspectorStrategy("");
                                setInspectorStratOpen(false);
                              }}
                              className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors duration-150 hover:bg-hover ${
                                !inspectorStrategy ? "font-medium text-primary" : "text-secondary"
                              }`}
                            >
                              <span>По умолчанию</span>
                              {!inspectorStrategy && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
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
                                  className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors duration-150 hover:bg-hover ${
                                    active ? "font-medium text-primary" : "text-secondary"
                                  }`}
                                >
                                  <span className="truncate">{sid}</span>
                                  {active && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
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
                      className="flex h-9 w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                    >
                      {inspectorBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                      <span>Сохранить маршрут</span>
                    </button>
                    <div className="grid grid-cols-2 gap-2">
                      <button
                        type="button"
                        disabled={inspectorBusy}
                        onClick={() => void probeInspectorNow()}
                        className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                      >
                        <Activity className="h-3.5 w-3.5 text-secondary" />
                        <span>Проверить сейчас</span>
                      </button>
                      <button
                        type="button"
                        disabled={inspectorBusy}
                        onClick={() => void autoFixInspectorDomain()}
                        className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-violet-500/25 bg-violet-500/10 px-3 text-xs font-medium text-violet-300 transition-colors duration-150 hover:bg-violet-500/20 disabled:opacity-50"
                      >
                        <Sparkles className="h-3.5 w-3.5" />
                        <span>Автоподбор</span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* Rule & status */}
                <div className="space-y-1.5 rounded-xl border border-subtle bg-canvas p-3.5 text-xs">
                  <div className="flex items-center justify-between pb-1 text-[11px] font-medium uppercase tracking-wider text-muted">
                    <span>Правило и статус</span>
                    {detailsLoading && <Loader2 className="h-3 w-3 animate-spin text-muted" />}
                  </div>
                  <div className="flex justify-between text-secondary">
                    <span>Источник</span>
                    <span className="font-medium text-primary">{sourceLabel}</span>
                  </div>
                  <div className="flex justify-between text-secondary">
                    <span>Обновлено</span>
                    <span className="font-mono text-primary tabular-nums">{formatUpdated(updatedLabel)}</span>
                  </div>
                  <div className="flex justify-between text-secondary">
                    <span>Диагноз</span>
                    <span className={`rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${DIAGNOSIS_BADGE[selectedSite.diagnosis]}`}>
                      {selectedSite.diagnosis_label}
                    </span>
                  </div>
                  {selectedSite.block_picture && (
                    <div className="flex items-start justify-between gap-3 text-secondary">
                      <span className="shrink-0">Картина</span>
                      <span className="text-right text-[11px] text-primary">
                        {selectedSite.block_picture}
                      </span>
                    </div>
                  )}
                  <div className="flex justify-between text-secondary">
                    <span>Текущий слой</span>
                    <span className="font-mono uppercase text-primary">{selectedSite.effective_layer}</span>
                  </div>
                  <div className="flex justify-between text-secondary">
                    <span>Стратегия</span>
                    <span className="font-mono text-primary">{selectedSite.strategy_id || "—"}</span>
                  </div>
                  <div className="flex justify-between text-secondary">
                    <span>TTFB / сбои</span>
                    <span className="font-mono text-primary tabular-nums">
                      {selectedSite.ttfb_ms !== null ? `${Math.round(selectedSite.ttfb_ms)} ms` : "—"} · {selectedSite.consecutive_fails}
                    </span>
                  </div>
                </div>

                {/* DPI strategy stats */}
                {selectedSite.effective_layer.toLowerCase() === "dpi" && (
                  <div className="space-y-1.5 rounded-xl border border-subtle bg-canvas p-3.5 text-xs">
                    <div className="flex items-center gap-1.5 pb-1 text-[11px] font-medium uppercase tracking-wider text-muted">
                      <span>Статистика DPI-стратегии</span>
                      <InfoTip text="Скользящая оценка стратегии на вашем провайдере: свежие проверки весят больше старых." />
                    </div>
                    {stat ? (
                      <>
                        <div className="flex justify-between text-secondary">
                          <span>EWMA-винрейт</span>
                          <span
                            className={`font-mono font-medium tabular-nums ${
                              stat.win_rate >= 70
                                ? "text-emerald-400"
                                : stat.win_rate >= 40
                                  ? "text-amber-400"
                                  : "text-rose-400"
                            }`}
                          >
                            {stat.win_rate.toFixed(1)}%
                          </span>
                        </div>
                        <div className="flex justify-between text-secondary">
                          <span>W / F</span>
                          <span className="font-mono text-primary tabular-nums">
                            {stat.ewma_wins.toFixed(1)} / {stat.ewma_fails.toFixed(1)}
                          </span>
                        </div>
                        <div className="flex justify-between text-secondary">
                          <span>Средний TTFB</span>
                          <span className="font-mono text-primary tabular-nums">
                            {stat.ewma_ttfb_ms !== null ? `${Math.round(stat.ewma_ttfb_ms)} ms` : "—"}
                          </span>
                        </div>
                        <div className="flex justify-between text-secondary">
                          <span>Cooldown</span>
                          <span className={`font-mono tabular-nums ${stat.in_cooldown ? "text-amber-400" : "text-emerald-400"}`}>
                            {stat.in_cooldown ? `пауза ${stat.cooldown_remaining_sec}с` : "активна"}
                          </span>
                        </div>
                      </>
                    ) : (
                      <div className="text-[11px] text-muted">
                        Статистика для этой стратегии пока не накоплена.
                      </div>
                    )}
                  </div>
                )}

                {/* Active sockets right now */}
                <div className="space-y-2 rounded-xl border border-subtle bg-canvas p-3.5 text-xs">
                  <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-muted">
                    <span className="tabular-nums">Активные сокеты ({siteDetails?.active_sockets_count ?? 0})</span>
                    {(siteDetails?.active_sockets_count ?? 0) > 0 && (
                      <span className="font-mono normal-case text-secondary tabular-nums">
                        ↑ {formatBytes(siteDetails?.active_up_bytes ?? 0)} / ↓ {formatBytes(siteDetails?.active_down_bytes ?? 0)}
                      </span>
                    )}
                  </div>
                  {activeSockets.length > 0 ? (
                    <div className="max-h-40 divide-y divide-subtle overflow-y-auto">
                      {activeSockets.slice(0, 8).map((sock) => (
                        <div
                          key={sock.id}
                          className="flex items-center justify-between gap-2 py-2 text-[11px] first:pt-0.5 last:pb-0.5"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-primary">{sock.process || "—"}</div>
                            <div className="truncate font-mono text-[10px] text-muted">
                              {sock.rule || sock.strategy_id || "—"}
                            </div>
                          </div>
                          <span className="shrink-0 font-mono text-[10px] text-secondary tabular-nums">
                            ↑ {formatBytes(sock.upload_bytes)} / ↓ {formatBytes(sock.download_bytes)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-muted">Сейчас нет открытых сокетов.</div>
                  )}
                </div>

                {/* Last check / autopick result */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                    Последняя проверка
                  </div>
                  {activeCheck ? (
                    <div
                      className={`space-y-1 rounded-xl border p-3.5 text-xs ${
                        activeCheck.ok
                          ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                          : "border-rose-500/25 bg-rose-500/10 text-rose-300"
                      }`}
                    >
                      <div className="flex items-center justify-between font-medium">
                        <span>{activeCheck.diagnosis_label}</span>
                        <span className="font-mono tabular-nums">
                          {activeCheck.latency_ms !== null ? `${Math.round(activeCheck.latency_ms)} ms` : "—"}
                        </span>
                      </div>
                      <div className="break-words font-mono text-[11px] opacity-85">
                        {activeCheck.status_code !== null
                          ? `HTTP ${activeCheck.status_code}`
                          : activeCheck.error || "Нет ответа"}
                      </div>
                      {activeCheck.tested_at && (
                        <div className="font-mono text-[10px] opacity-70 tabular-nums">
                          {activeCheck.tested_at === "только что" ? "только что" : formatUpdated(activeCheck.tested_at)}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="rounded-xl border border-subtle bg-canvas p-3.5 text-[11px] text-muted">
                      Проверка ещё не запускалась.
                    </div>
                  )}
                </div>

                {/* Destructive actions below divider */}
                <div className="grid grid-cols-2 gap-2 border-t border-subtle pt-3">
                  <button
                    type="button"
                    disabled={inspectorBusy}
                    onClick={() => void applyInspector("auto")}
                    className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Сбросить в Авто</span>
                  </button>
                  <button
                    type="button"
                    disabled={inspectorBusy}
                    onClick={() => void forgetInspectorDomain()}
                    className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-rose-500/25 bg-rose-500/10 px-3 text-xs text-rose-300 transition-colors duration-150 hover:bg-rose-500/20 disabled:opacity-50"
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
          className="fixed inset-0 z-40 flex justify-end bg-black/60"
          role="dialog"
          aria-modal="true"
          aria-labelledby="group-inspector-title"
          onClick={() => {
            setSelectedGroupKey(null);
            setGroupStratOpen(false);
          }}
        >
          <div
            className="flex h-full w-full max-w-md flex-col border-l border-strong bg-surface shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex shrink-0 items-start justify-between gap-3 border-b border-subtle px-5 py-4">
              <div className="min-w-0">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted">
                  Инспектор группы
                </div>
                <div id="group-inspector-title" className="mt-0.5 truncate text-sm font-semibold text-primary tabular-nums">
                  {selectedGroup.label} · {pluralizeDomains(selectedGroup.items.length)}
                </div>
              </div>
              <button
                type="button"
                aria-label="Закрыть инспектор группы"
                onClick={() => {
                  setSelectedGroupKey(null);
                  setGroupStratOpen(false);
                }}
                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 overflow-y-auto px-5 py-4">
              {/* Group route settings */}
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-secondary">Слой для всей группы</div>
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
                      <span className="text-xs font-medium text-secondary">Стратегия DPI (TLS)</span>
                      <span className="font-mono text-[10px] text-muted tabular-nums">
                        {availableStrategies.length} шт.
                      </span>
                    </div>
                    <div ref={groupStratRef} className="relative">
                      <button
                        type="button"
                        onClick={() => setGroupStratOpen((v) => !v)}
                        aria-expanded={groupStratOpen}
                        className="flex h-9 w-full items-center justify-between gap-2 rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary transition-colors duration-150 hover:bg-hover/60 focus-visible:border-emerald-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
                      >
                        <span className="truncate">{groupInspectorStrategy || "По умолчанию"}</span>
                        <ChevronDown className={`h-3.5 w-3.5 shrink-0 text-muted transition-transform duration-150 ${groupStratOpen ? "rotate-180" : ""}`} />
                      </button>
                      {groupStratOpen && (
                        <div className="absolute left-0 right-0 z-30 mt-1 max-h-56 overflow-y-auto rounded-lg border border-strong bg-elevated py-1 shadow-xl">
                          <button
                            type="button"
                            onClick={() => {
                              setGroupInspectorStrategy("");
                              setGroupStratOpen(false);
                            }}
                            className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors duration-150 hover:bg-hover ${
                              !groupInspectorStrategy ? "font-medium text-primary" : "text-secondary"
                            }`}
                          >
                            <span>По умолчанию</span>
                            {!groupInspectorStrategy && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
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
                                className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-xs transition-colors duration-150 hover:bg-hover ${
                                  active ? "font-medium text-primary" : "text-secondary"
                                }`}
                              >
                                <span className="truncate">{sid}</span>
                                {active && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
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
                    className="flex h-9 w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                  >
                    {groupInspectorBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>Применить ко всей группе</span>
                  </button>
                  <button
                    type="button"
                    disabled={groupInspectorBusy}
                    onClick={() => void applyGroupInspector("auto")}
                    className="flex h-8 w-full items-center justify-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Сбросить всю группу в Авто</span>
                  </button>
                </div>
              </div>

              {/* Group summary */}
              <div className="space-y-1.5 rounded-xl border border-subtle bg-canvas p-3.5 text-xs">
                <div className="pb-1 text-[11px] font-medium uppercase tracking-wider text-muted">
                  Сводка группы
                </div>
                <div className="flex justify-between text-secondary">
                  <span>Текущий слой</span>
                  <span className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${selectedGroup.summaryCls}`}>
                    {selectedGroup.summaryLabel}
                  </span>
                </div>
                <div className="flex justify-between text-secondary">
                  <span>Суммарный трафик</span>
                  <span className="font-mono text-primary tabular-nums">
                    {selectedGroup.totalBytes > 0 ? formatBytes(selectedGroup.totalBytes) : "—"}
                  </span>
                </div>
                <div className="flex justify-between text-secondary">
                  <span>Последняя активность</span>
                  <span className="font-mono text-primary tabular-nums">
                    {formatRelativeTime(selectedGroup.maxLastSeen || null)}
                  </span>
                </div>
              </div>

              {/* Domains inside group */}
              <div className="space-y-2 rounded-xl border border-subtle bg-canvas p-3.5 text-xs">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted tabular-nums">
                  Домены в группе ({selectedGroup.items.length})
                </div>
                <div className="max-h-72 space-y-1.5 overflow-y-auto pr-0.5">
                  {selectedGroup.items.map((site) => {
                    const badge = LAYER_BADGE[site.effective_layer] ?? {
                      label: site.effective_layer,
                      cls: "border-subtle bg-elevated text-secondary",
                    };
                    return (
                      <button
                        key={site.domain}
                        type="button"
                        onClick={() => openInspector(site)}
                        className="flex w-full items-center justify-between gap-2 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-left transition-colors duration-150 hover:border-strong hover:bg-hover"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-[11px] text-primary">{site.domain}</div>
                          {siteTrafficBytes(site) > 0 ? (
                            <div className="font-mono text-[10px] text-muted tabular-nums">
                              {formatBytes(siteTrafficBytes(site))}
                            </div>
                          ) : null}
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <span className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase leading-none ${badge.cls}`}>
                            {badge.label}
                          </span>
                          <ChevronRight className="h-3.5 w-3.5 text-muted" />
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
      <BugReportModal open={bundleModalOpen} onClose={() => setBundleModalOpen(false)} />
    </div>
  );
}
