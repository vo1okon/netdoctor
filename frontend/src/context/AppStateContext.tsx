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

interface LockEntry {
  value: unknown;
  expiresAt: number;
}

interface CoalescedMutationOptions<T, R = unknown> {
  key: string;
  value: T;
  baseline: T;
  delayMs?: number;
  lockValue?: unknown;
  skipLock?: boolean;
  isEqual?: (a: T, b: T) => boolean;
  applyLocal: (val: T) => void;
  commit: (val: T) => Promise<R>;
  onSuccess?: (res: R, val: T) => void;
  errorMessage?: string;
}

interface AppStateContextValue {
  status: StatusResponse | null;
  setStatus: React.Dispatch<React.SetStateAction<StatusResponse | null>>;
  refreshStatus: () => Promise<void>;
  toasts: ToastMessage[];
  pushToast: (level: ToastMessage["level"], message: string) => void;
  dismissToast: (id: number) => void;

  lockField: (key: string, value: unknown, ttlMs?: number) => void;
  releaseLock: (key: string, graceMs?: number) => void;
  clearLock: (key: string) => void;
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
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const nextToastId = useRef(1);
  const pendingLocksRef = useRef<Map<string, LockEntry>>(new Map());
  const seqRef = useRef<Map<string, number>>(new Map());
  const timerRef = useRef<Map<string, number>>(new Map());
  const baselineRef = useRef<Map<string, unknown>>(new Map());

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

  const getActiveLock = useCallback((key: string): LockEntry | undefined => {
    const map = pendingLocksRef.current;
    const entry = map.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      map.delete(key);
      return undefined;
    }
    return entry;
  }, []);

  const pruneExpiredLocks = useCallback(() => {
    const now = Date.now();
    const map = pendingLocksRef.current;
    for (const [k, v] of map.entries()) {
      if (now > v.expiresAt) map.delete(k);
    }
  }, []);

  const lockField = useCallback((key: string, value: unknown, ttlMs = 15000) => {
    pendingLocksRef.current.set(key, { value, expiresAt: Date.now() + ttlMs });
  }, []);

  const releaseLock = useCallback((key: string, graceMs = 1200) => {
    const existing = pendingLocksRef.current.get(key);
    if (existing) {
      pendingLocksRef.current.set(key, { value: existing.value, expiresAt: Date.now() + graceMs });
    }
  }, []);

  const clearLock = useCallback((key: string) => {
    pendingLocksRef.current.delete(key);
  }, []);

  const pushToast = useCallback((level: ToastMessage["level"], message: string) => {
    const id = nextToastId.current++;
    setToasts((prev) => [...prev.slice(-3), { id, level, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const runCoalescedMutation = useCallback(
    <T, R = unknown>(opts: CoalescedMutationOptions<T, R>) => {
      const {
        key,
        value,
        baseline,
        delayMs = 180,
        lockValue,
        skipLock = false,
        isEqual,
        applyLocal,
        commit,
        onSuccess,
        errorMessage = "Не удалось сохранить изменение",
      } = opts;

      const prevSeq = seqRef.current.get(key) ?? 0;
      const mySeq = prevSeq + 1;
      seqRef.current.set(key, mySeq);

      const existingTimer = timerRef.current.get(key);
      if (existingTimer !== undefined) {
        window.clearTimeout(existingTimer);
        timerRef.current.delete(key);
      }

      if (!baselineRef.current.has(key)) {
        baselineRef.current.set(key, baseline);
      }

      if (!skipLock) {
        lockField(key, lockValue !== undefined ? lockValue : value);
      }
      applyLocal(value);

      const eqFn =
        isEqual ??
        ((a: T, b: T) => {
          if (Object.is(a, b)) return true;
          try {
            return JSON.stringify(a) === JSON.stringify(b);
          } catch {
            return false;
          }
        });

      const tid = window.setTimeout(() => {
        timerRef.current.delete(key);
        if (seqRef.current.get(key) !== mySeq) return;

        const baseVal = baselineRef.current.get(key) as T;
        if (eqFn(value, baseVal)) {
          baselineRef.current.delete(key);
          if (!skipLock) clearLock(key);
          return;
        }

        void commit(value)
          .then((res) => {
            if (seqRef.current.get(key) !== mySeq) return;
            baselineRef.current.delete(key);
            if (!skipLock) releaseLock(key, 1200);
            onSuccess?.(res, value);
          })
          .catch((err: unknown) => {
            if (seqRef.current.get(key) !== mySeq) return;
            baselineRef.current.delete(key);
            if (!skipLock) clearLock(key);
            applyLocal(baseVal);
            pushToast("error", err instanceof Error ? err.message : errorMessage);
          });
      }, delayMs);

      timerRef.current.set(key, tid);
    },
    [clearLock, lockField, pushToast, releaseLock]
  );

  useEffect(() => {
    const timers = timerRef.current;
    return () => {
      for (const tid of timers.values()) {
        window.clearTimeout(tid);
      }
      timers.clear();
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
      setStatus(applyStatusLocks(next));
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
        pushToast("error", err instanceof Error ? err.message : "Ошибка проверки серверов");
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
    onStatus: (next) => setStatus(applyStatusLocks(next)),
    onToast: pushToast,
  });

  return (
    <AppStateContext.Provider
      value={{
        status,
        setStatus,
        refreshStatus,
        toasts,
        pushToast,
        dismissToast,
        lockField,
        releaseLock,
        clearLock,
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
