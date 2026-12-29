import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "../api/client";
import { useEventStream } from "../hooks/useEventStream";
import {
  CoalescedMutationManager,
  type CoalescedMutationOptions as BaseCoalescedMutationOptions,
} from "../utils/coalescedMutation";
import type {
  AppGroupItem,
  AppRouteMode,
  DiagnosticCheckResponse,
  DomainFixResponse,
  SettingsResponse,
  StackMode,
  StatusResponse,
  ToastMessage,
  UserDomainRuleItem,
  VpnOverviewResponse,
} from "../types";

interface CoalescedMutationOptions<T, R = unknown>
  extends Omit<BaseCoalescedMutationOptions<T, R>, "onError"> {
  errorMessage?: string;
}

export interface TrafficSample {
  vpn: number;
  dpi: number;
  direct: number;
  dns: number;
}

const MAX_TRAFFIC_SAMPLES = 40;

function mergeTrafficHistory(prev: TrafficSample[], merged: StatusResponse): TrafficSample[] {
  if (!merged.running) {
    return prev.length === 0 ? prev : [];
  }
  const serverHistory = merged.traffic?.traffic_history;
  if (Array.isArray(serverHistory) && serverHistory.length > 0) {
    const mapped = serverHistory.map((pt) => ({
      vpn: Math.max(0, pt.vpn_bps ?? 0),
      dpi: Math.max(0, pt.dpi_bps ?? 0),
      direct: Math.max(0, pt.direct_bps ?? 0),
      dns: Math.max(0, pt.dns_bps ?? 0),
    }));
    return mapped.length > MAX_TRAFFIC_SAMPLES
      ? mapped.slice(mapped.length - MAX_TRAFFIC_SAMPLES)
      : mapped;
  }
  const lb = merged.traffic?.layer_bps;
  const sample: TrafficSample = {
    vpn: Math.max(0, (lb?.vpn ?? 0) + (lb?.ai ?? 0)),
    dpi: Math.max(0, lb?.dpi ?? 0),
    direct: Math.max(0, lb?.direct ?? 0),
    dns: Math.max(0, lb?.dns ?? 0),
  };
  const updated = [...prev, sample];
  return updated.length > MAX_TRAFFIC_SAMPLES
    ? updated.slice(updated.length - MAX_TRAFFIC_SAMPLES)
    : updated;
}

interface AppStateContextValue {
  status: StatusResponse | null;
  trafficHistory: TrafficSample[];
  setStatus: React.Dispatch<React.SetStateAction<StatusResponse | null>>;
  refreshStatus: () => Promise<void>;
  toasts: ToastMessage[];
  pushToast: (level: ToastMessage["level"], message: string) => void;
  dismissToast: (id: number) => void;

  lockField: (key: string, value: unknown, ttlMs?: number) => void;
  releaseLock: (key: string, graceMs?: number) => void;
  clearLock: (key: string) => void;
  overlayLocks: <T extends Record<string, unknown>>(prefix: string, incoming: T) => T;
  runCoalescedMutation: <T, R = unknown>(opts: CoalescedMutationOptions<T, R>) => void;

  checkResult: DiagnosticCheckResponse | null;
  isChecking: boolean;
  lastCheckedAt: string | null;
  runConnectivityCheck: () => Promise<void>;

  fixResult: DomainFixResponse | null;
  setFixResult: (res: DomainFixResponse | null) => void;
  userDomainRules: UserDomainRuleItem[];
  refreshUserDomainRules: () => Promise<void>;
  deleteUserDomainRule: (domain: string) => Promise<void>;

  apps: AppGroupItem[];
  appsLoading: boolean;
  appsLoaded: boolean;
  setApps: React.Dispatch<React.SetStateAction<AppGroupItem[]>>;
  refreshApps: (opts?: { silent?: boolean }) => Promise<void>;

  vpnOverview: VpnOverviewResponse | null;
  setVpnOverview: React.Dispatch<React.SetStateAction<VpnOverviewResponse | null>>;
  vpnLoading: boolean;
  vpnTesting: boolean;
  refreshVpnOverview: (opts?: { silent?: boolean }) => Promise<void>;
  testVpnNodes: (opts?: { node_tag?: string; reset_quarantine?: boolean }) => Promise<void>;

  settings: SettingsResponse | null;
  settingsLoading: boolean;
  setSettings: React.Dispatch<React.SetStateAction<SettingsResponse | null>>;
  refreshSettings: (opts?: { silent?: boolean }) => Promise<void>;
}

const AppStateContext = createContext<AppStateContextValue | null>(null);

export function AppStateProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [trafficHistory, setTrafficHistory] = useState<TrafficSample[]>([]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const nextToastId = useRef(1);
  const managerRef = useRef<CoalescedMutationManager | null>(null);
  if (!managerRef.current) {
    managerRef.current = new CoalescedMutationManager();
  }

  const [checkResult, setCheckResult] = useState<DiagnosticCheckResponse | null>(null);
  const [isChecking, setIsChecking] = useState(false);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);

  const [fixResult, setFixResult] = useState<DomainFixResponse | null>(null);
  const [userDomainRules, setUserDomainRules] = useState<UserDomainRuleItem[]>([]);

  const [apps, setApps] = useState<AppGroupItem[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsLoaded, setAppsLoaded] = useState(false);

  const [vpnOverview, setVpnOverview] = useState<VpnOverviewResponse | null>(null);
  const [vpnLoading, setVpnLoading] = useState(false);
  const [vpnTesting, setVpnTesting] = useState(false);

  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(false);

  const getActiveLock = useCallback((key: string) => managerRef.current!.getActiveLock(key), []);
  const pruneExpiredLocks = useCallback(() => managerRef.current!.pruneExpired(), []);
  const lockField = useCallback(
    (key: string, value: unknown, ttlMs = 15000) => managerRef.current!.lock(key, value, ttlMs),
    []
  );
  const releaseLock = useCallback(
    (key: string, graceMs = 1200) => managerRef.current!.release(key, graceMs),
    []
  );
  const clearLock = useCallback((key: string) => managerRef.current!.clear(key), []);
  const overlayLocks = useCallback(
    <T extends Record<string, unknown>>(prefix: string, incoming: T): T =>
      managerRef.current!.overlayLocks(prefix, incoming),
    []
  );

  const pushToast = useCallback((level: ToastMessage["level"], message: string) => {
    const id = nextToastId.current++;
    setToasts((prev) => [...prev.slice(-3), { id, level, message }]);
    const ttlMs = level === "error" ? 15000 : level === "warn" ? 6000 : 4500;
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, ttlMs);
  }, []);

  const runCoalescedMutation = useCallback(
    <T, R = unknown>(opts: CoalescedMutationOptions<T, R>) => {
      const { errorMessage = "Не удалось сохранить изменение", ...rest } = opts;
      managerRef.current!.run({
        ...rest,
        onError: (err) => {
          pushToast("error", err instanceof Error ? err.message : errorMessage);
        },
      });
    },
    [pushToast]
  );

  useEffect(() => {
    const mgr = managerRef.current!;
    return () => {
      mgr.dispose();
    };
  }, []);

  const applyStatusLocks = useCallback(
    (incoming: StatusResponse): StatusResponse => {
      pruneExpiredLocks();
      let out = incoming;
      const modeLock = getActiveLock("stack_mode");
      if (modeLock && (modeLock.value === "hybrid" || modeLock.value === "dpi_only")) {
        out = { ...out, stack_mode: modeLock.value as StackMode };
      }
      const expertLock = getActiveLock("setting:expert_mode");
      if (expertLock && typeof expertLock.value === "boolean") {
        out = { ...out, expert_mode: expertLock.value };
      }
      const ccLock = getActiveLock("setting:local_country");
      if (ccLock && typeof ccLock.value === "string") {
        out = { ...out, local_country_setting: ccLock.value };
      }
      return out;
    },
    [getActiveLock, pruneExpiredLocks]
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await api.getStatus();
      const merged = applyStatusLocks(next);
      setStatus(merged);
      setTrafficHistory((prev) => mergeTrafficHistory(prev, merged));
    } catch {
      // handled gracefully via WS reconnect or user actions
    }
  }, [applyStatusLocks]);

  const refreshUserDomainRules = useCallback(async () => {
    try {
      const rules = await api.getUserDomainRules();
      setUserDomainRules(rules);
    } catch {
      // non-fatal
    }
  }, []);

  const deleteUserDomainRule = useCallback(
    async (domain: string) => {
      try {
        await api.deleteUserDomainRule(domain);
        setUserDomainRules((prev) => prev.filter((r) => r.domain !== domain));
        await refreshStatus();
      } catch (err) {
        pushToast("error", err instanceof Error ? err.message : "Не удалось удалить правило");
      }
    },
    [pushToast, refreshStatus]
  );

  const runConnectivityCheck = useCallback(async () => {
    setIsChecking(true);
    try {
      const res = await api.runDiagnosticsCheck();
      setCheckResult(res);
      setLastCheckedAt(res.checked_at ?? new Date().toISOString());
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось проверить связь");
    } finally {
      setIsChecking(false);
    }
  }, [pushToast]);

  const refreshApps = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setAppsLoading(true);
      try {
        const list = await api.getApps();
        pruneExpiredLocks();
        const patched = list.map((item) => {
          const lock = getActiveLock(`app:${item.app_key}`);
          if (lock && typeof lock.value === "string") {
            return { ...item, route_mode: lock.value as AppRouteMode };
          }
          return item;
        });
        setApps(patched);
        setAppsLoaded(true);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить программы");
        }
      } finally {
        setAppsLoading(false);
      }
    },
    [getActiveLock, pruneExpiredLocks, pushToast]
  );

  const refreshVpnOverview = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setVpnLoading(true);
      try {
        const ov = await api.getVpnOverview();
        pruneExpiredLocks();
        let patched = ov;
        const mainLock = getActiveLock("vpn_select:main");
        if (mainLock && typeof mainLock.value === "object" && mainLock.value !== null) {
          const v = mainLock.value as { main_is_auto: boolean; priority_node: string; active_main?: string };
          patched = {
            ...patched,
            main_is_auto: v.main_is_auto,
            priority_node: v.priority_node,
            ...(v.active_main !== undefined
              ? { active_main: v.active_main, effective_main_node: v.active_main || v.priority_node }
              : {}),
          };
        }
        const aiLock = getActiveLock("vpn_select:ai");
        if (aiLock && typeof aiLock.value === "object" && aiLock.value !== null) {
          const v = aiLock.value as { ai_is_auto: boolean; ai_node: string; active_ai?: string };
          patched = {
            ...patched,
            ai_is_auto: v.ai_is_auto,
            ai_node: v.ai_node,
            ...(v.active_ai !== undefined
              ? { active_ai: v.active_ai, effective_ai_node: v.active_ai || v.ai_node }
              : {}),
          };
        }
        setVpnOverview(patched);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить VPN");
        }
      } finally {
        setVpnLoading(false);
      }
    },
    [getActiveLock, pruneExpiredLocks, pushToast]
  );

  const testVpnNodes = useCallback(
    async (opts?: { node_tag?: string; reset_quarantine?: boolean }) => {
      setVpnTesting(true);
      try {
        await api.testVpnNodes(opts);
        await refreshVpnOverview({ silent: true });
        await refreshStatus();
      } catch (err) {
        pushToast("error", err instanceof Error ? err.message : "Не удалось проверить серверы");
      } finally {
        setVpnTesting(false);
      }
    },
    [pushToast, refreshStatus, refreshVpnOverview]
  );

  const refreshSettings = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setSettingsLoading(true);
      try {
        const s = await api.getSettings();
        pruneExpiredLocks();
        const patched: SettingsResponse = { ...s };
        for (const key of Object.keys(s) as Array<keyof SettingsResponse>) {
          const lock = getActiveLock(`setting:${key}`);
          if (lock !== undefined) {
            (patched as unknown as Record<string, unknown>)[key] = lock.value;
          }
        }
        setSettings(patched);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить настройки");
        }
      } finally {
        setSettingsLoading(false);
      }
    },
    [getActiveLock, pruneExpiredLocks, pushToast]
  );

  useEffect(() => {
    void refreshStatus();
    void refreshUserDomainRules();
    void (async () => {
      try {
        const last = await api.getLastDiagnosticsCheck();
        if (last) {
          setCheckResult(last);
          setLastCheckedAt(last.checked_at ?? null);
        }
      } catch {
        // ignore
      }
    })();
  }, [refreshStatus, refreshUserDomainRules]);

  useEventStream({
    onStatus: (next) => {
      const merged = applyStatusLocks(next);
      setStatus(merged);
      setTrafficHistory((prev) => mergeTrafficHistory(prev, merged));
    },
    onToast: pushToast,
  });

  return (
    <AppStateContext.Provider
      value={{
        status,
        trafficHistory,
        setStatus,
        refreshStatus,
        toasts,
        pushToast,
        dismissToast,
        lockField,
        releaseLock,
        clearLock,
        overlayLocks,
        runCoalescedMutation,
        checkResult,
        isChecking,
        lastCheckedAt,
        runConnectivityCheck,
        fixResult,
        setFixResult,
        userDomainRules,
        refreshUserDomainRules,
        deleteUserDomainRule,
        apps,
        appsLoading,
        appsLoaded,
        setApps,
        refreshApps,
        vpnOverview,
        setVpnOverview,
        vpnLoading,
        vpnTesting,
        refreshVpnOverview,
        testVpnNodes,
        settings,
        settingsLoading,
        setSettings,
        refreshSettings,
      }}
    >
      {children}
    </AppStateContext.Provider>
  );
}

export function useAppState(): AppStateContextValue {
  const ctx = useContext(AppStateContext);
  if (!ctx) {
    throw new Error("useAppState must be used inside AppStateProvider");
  }
  return ctx;
}
