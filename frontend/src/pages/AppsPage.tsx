import { useEffect, useMemo, useState } from "react";
import { AppWindow, ChevronDown, ChevronRight, Plus, Search } from "lucide-react";
import { api, getAppIconUrl } from "../api/client";
import { EmptyState } from "../components/ui/EmptyState";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { AppGroupItem, AppRouteMode } from "../types";

const BASIC_MODES: Array<{ value: AppRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-elevated text-primary" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
];

const EXPERT_MODES: Array<{ value: AppRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-elevated text-primary" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
  { value: "dpi", label: "DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "tcp_vpn", label: "TCP→VPN", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
];

const MONOGRAM_COLORS = [
  "bg-emerald-500/15 text-emerald-300 border-emerald-500/25",
  "bg-blue-500/15 text-blue-300 border-blue-500/25",
  "bg-violet-500/15 text-violet-300 border-violet-500/25",
  "bg-amber-500/15 text-amber-300 border-amber-500/25",
  "bg-cyan-500/15 text-cyan-300 border-cyan-500/25",
  "bg-rose-500/15 text-rose-300 border-rose-500/25",
];

function monogramColor(seed: string): string {
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  return MONOGRAM_COLORS[Math.abs(hash) % MONOGRAM_COLORS.length];
}

function AppIconTile({ app }: { app: AppGroupItem }) {
  const [failed, setFailed] = useState(false);
  const label = (app.display_name || app.name || app.root_name || "?").trim();
  const initials = label.slice(0, 2).toUpperCase();
  const showImage = Boolean(app.has_icon) && !failed;

  return (
    <div
      className={`relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
        showImage
          ? "border-subtle bg-canvas"
          : monogramColor(app.app_key)
      }`}
    >
      {showImage ? (
        <img
          src={getAppIconUrl(app.app_key)}
          alt={label}
          className="h-6 w-6 object-contain"
          loading="lazy"
          onError={() => setFailed(true)}
        />
      ) : (
        <span className="font-mono text-xs font-semibold">{initials}</span>
      )}
      <span
        className={`absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-surface ${
          app.running ? "bg-emerald-400" : "bg-zinc-600"
        }`}
        title={app.running ? "Запущено" : "Не запущено"}
      />
    </div>
  );
}

export function AppsPage() {
  const {
    status,
    apps,
    appsLoading,
    appsLoaded,
    setApps,
    refreshApps,
    pushToast,
    runCoalescedMutation,
  } = useAppState();
  const expertMode = Boolean(status?.expert_mode);

  const [query, setQuery] = useState("");
  const [onlyRunning, setOnlyRunning] = useState(false);
  const [hideSystem, setHideSystem] = useState(true);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [showAddModal, setShowAddModal] = useState(false);
  const [manualExe, setManualExe] = useState("");

  useEffect(() => {
    void refreshApps({ silent: appsLoaded });
  }, [appsLoaded, refreshApps]);

  useEffect(() => {
    if (!showAddModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShowAddModal(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showAddModal]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((a) => {
      if (onlyRunning && !a.running) return false;
      if (hideSystem && a.is_system) return false;
      if (!q) return true;
      return (
        (a.display_name || "").toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.root_name.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q)
      );
    });
  }, [apps, query, onlyRunning, hideSystem]);

  const handleSetMode = (app: AppGroupItem, mode: AppRouteMode) => {
    if (app.route_mode === mode) return;
    runCoalescedMutation<AppRouteMode>({
      key: `app:${app.app_key}`,
      value: mode,
      baseline: app.route_mode,
      applyLocal: (nextMode) => {
        setApps((prev) =>
          prev.map((item) => (item.app_key === app.app_key ? { ...item, route_mode: nextMode } : item))
        );
      },
      commit: (nextMode) => api.setAppRoute(app.app_key, nextMode),
      errorMessage: "Не удалось изменить маршрут",
    });
  };

  const handleAddApp = async () => {
    const picker = window.pywebview?.api?.pick_executable;
    if (picker) {
      const chosen = await picker();
      if (!chosen) return;
      try {
        await api.addCustomApp(chosen, "vpn");
        await refreshApps({ silent: true });
      } catch (err) {
        pushToast("error", err instanceof Error ? err.message : "Не удалось добавить программу");
      }
      return;
    }
    setShowAddModal(true);
  };

  const handleManualAddSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualExe.trim()) return;
    try {
      await api.addCustomApp(manualExe.trim(), "vpn");
      setManualExe("");
      setShowAddModal(false);
      await refreshApps({ silent: true });
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось добавить программу");
    }
  };

  const modeButtons = expertMode ? EXPERT_MODES : BASIC_MODES;
  const hiddenCount = useMemo(
    () => (hideSystem ? apps.filter((a) => a.is_system).length : 0),
    [apps, hideSystem]
  );

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1440px] space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-primary">Программы</h1>
            <p className="text-sm text-muted">Отдельные маршруты для приложений</p>
          </div>
          <button
            type="button"
            onClick={() => void handleAddApp()}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Добавить программу</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Поиск по названию или exe..."
              className="h-8 w-full rounded-lg border border-subtle bg-surface pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
            />
          </div>
          <div className="flex min-h-8 flex-wrap items-center gap-3 rounded-lg border border-subtle bg-surface px-3 py-1">
            <Switch
              checked={onlyRunning}
              onChange={setOnlyRunning}
              label="Только запущенные"
              accent="emerald"
              size="sm"
            />
            <span className="h-3.5 w-px bg-subtle" />
            <span className="tabular-nums">
              <Switch
                checked={hideSystem}
                onChange={setHideSystem}
                label={hiddenCount > 0 ? `Скрыть системные (${hiddenCount})` : "Скрыть системные"}
                accent="blue"
                size="sm"
              />
            </span>
            {expertMode && (
              <>
                <span className="h-3.5 w-px bg-subtle" />
                <span className="inline-flex items-center gap-1 text-[11px] text-secondary">
                  TCP→VPN
                  <InfoTip text="Авторизация и TCP-запросы идут через VPN, а игровой UDP-трафик напрямую, чтобы не рос пинг." />
                </span>
              </>
            )}
          </div>
        </div>

        {appsLoading && !appsLoaded ? (
          <SkeletonRows count={6} heightClass="h-16" roundedClass="rounded-xl" />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={AppWindow}
            title="Приложения не найдены"
            description="Измените запрос или добавьте .exe вручную."
            action={
              <button
                type="button"
                onClick={() => void handleAddApp()}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Добавить программу</span>
              </button>
            }
          />
        ) : (
          <div className="grid grid-cols-1 items-start gap-2.5 xl:grid-cols-2">
            {filtered.map((app) => {
              const isExpanded = Boolean(expanded[app.app_key]);
              const displayName = app.display_name || app.name || app.root_name;
              const effectiveBasicMode: AppRouteMode =
                !expertMode && (app.route_mode === "dpi" || app.route_mode === "tcp_vpn")
                  ? "auto"
                  : app.route_mode;
              const selectedMode = expertMode ? app.route_mode : effectiveBasicMode;
              return (
                <div
                  key={app.app_key}
                  className="rounded-xl border border-subtle bg-surface px-4 py-3 transition-colors duration-150 hover:border-strong"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex min-w-0 flex-1 items-center gap-3">
                      {expertMode && app.domains.length > 0 && (
                        <button
                          type="button"
                          onClick={(e) => {
                            if (e.detail > 0) e.currentTarget.blur();
                            setExpanded((prev) => ({ ...prev, [app.app_key]: !isExpanded }));
                          }}
                          className="rounded-md p-0.5 text-muted transition-colors duration-150 hover:bg-hover hover:text-primary focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
                          aria-label="Показать домены"
                        >
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </button>
                      )}
                      <AppIconTile app={app} />
                      <div className="min-w-0" title={app.root_exe || app.root_name}>
                        <div className="flex items-center gap-2">
                          <span className="truncate text-sm font-medium text-primary">
                            {displayName}
                          </span>
                          {expertMode && app.has_raw_sockets && (
                            <span className="rounded-md border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-amber-300">
                              Raw IP/UDP
                            </span>
                          )}
                        </div>
                        <div className="truncate font-mono text-[11px] text-muted">
                          {app.root_name}
                          {expertMode && app.publisher ? ` · ${app.publisher}` : ""}
                        </div>
                      </div>
                    </div>

                    <SegmentedControl
                      value={selectedMode}
                      options={modeButtons}
                      onChange={(mode) => handleSetMode(app, mode)}
                    />
                  </div>

                  {expertMode && isExpanded && app.domains.length > 0 && (
                    <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-subtle pt-2.5 animate-fade-slide-in">
                      {app.domains.map((dom) => (
                        <span
                          key={dom}
                          className="rounded-md border border-subtle bg-canvas px-2 py-0.5 font-mono text-[11px] text-secondary"
                        >
                          {dom}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {showAddModal && (
          <div
            className="fixed inset-0 z-40 flex items-center justify-center bg-black/60 p-4"
            role="dialog"
            aria-modal="true"
            aria-labelledby="add-app-modal-title"
            onClick={() => setShowAddModal(false)}
          >
            <form
              onSubmit={handleManualAddSubmit}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-md space-y-4 rounded-xl border border-strong bg-surface p-5 shadow-2xl animate-fade-slide-in"
            >
              <h3 id="add-app-modal-title" className="text-base font-medium text-primary">Добавить программу</h3>
              <input
                type="text"
                value={manualExe}
                onChange={(e) => setManualExe(e.target.value)}
                placeholder="C:\Program Files\App\app.exe"
                className="h-9 w-full rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="h-8 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
                >
                  Отмена
                </button>
                <button
                  type="submit"
                  className="h-8 rounded-lg bg-blue-600 px-3.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50"
                >
                  Добавить
                </button>
              </div>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
