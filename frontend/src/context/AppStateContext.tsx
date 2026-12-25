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
  DiagnosticCheckResponse,
  DomainFixResponse,
  SettingsResponse,
  StatusResponse,
  ToastMessage,
  UserDomainRuleItem,
  VpnOverviewResponse,
} from "../types";

interface AppStateContextValue {
  status: StatusResponse | null;
  refreshStatus: () => Promise<void>;
  toasts: ToastMessage[];
  pushToast: (level: ToastMessage["level"], message: string) => void;
  dismissToast: (id: number) => void;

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

  const pushToast = useCallback((level: ToastMessage["level"], message: string) => {
    const id = nextToastId.current++;
    setToasts((prev) => [...prev.slice(-3), { id, level, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await api.getStatus();
      setStatus(next);
    } catch {
      // handled gracefully via WS reconnect or user actions
    }
  }, []);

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
        setApps(list);
        setAppsLoaded(true);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить программы");
        }
      } finally {
        setAppsLoading(false);
      }
    },
    [pushToast]
  );

  const refreshVpnOverview = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!opts?.silent) setVpnLoading(true);
      try {
        const ov = await api.getVpnOverview();
        setVpnOverview(ov);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить VPN");
        }
      } finally {
        setVpnLoading(false);
      }
    },
    [pushToast]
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
        setSettings(s);
      } catch (err) {
        if (!opts?.silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить настройки");
        }
      } finally {
        setSettingsLoading(false);
      }
    },
    [pushToast]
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
    onStatus: (next) => setStatus(next),
    onToast: pushToast,
  });

  return (
    <AppStateContext.Provider
      value={{
        status,
        refreshStatus,
        toasts,
        pushToast,
        dismissToast,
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
