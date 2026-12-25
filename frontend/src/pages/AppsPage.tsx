import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Plus, Search } from "lucide-react";
import { api, getAppIconUrl } from "../api/client";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { AppGroupItem, AppRouteMode } from "../types";

const BASIC_MODES: Array<{ value: AppRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-zinc-700/60 text-zinc-100" },
  { value: "direct", label: "Напрямую", activeClass: "bg-[#71717A]/25 text-zinc-200" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
];

const EXPERT_MODES: Array<{ value: AppRouteMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто", activeClass: "bg-zinc-700/60 text-zinc-100" },
  { value: "direct", label: "Напрямую", activeClass: "bg-[#71717A]/25 text-zinc-200" },
  { value: "dpi", label: "DPI", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "tcp_vpn", label: "TCP→VPN", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "vpn", label: "VPN", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
];

const MONOGRAM_COLORS = [
  "bg-emerald-500/20 text-emerald-300 border-emerald-500/30",
  "bg-blue-500/20 text-blue-300 border-blue-500/30",
  "bg-purple-500/20 text-purple-300 border-purple-500/30",
  "bg-amber-500/20 text-amber-300 border-amber-500/30",
  "bg-cyan-500/20 text-cyan-300 border-cyan-500/30",
  "bg-rose-500/20 text-rose-300 border-rose-500/30",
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
          ? "border-[#27272A] bg-[#09090B]"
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
        className={`absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-[#111114] ${
          app.running ? "bg-[#10B981]" : "bg-zinc-600"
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
      errorMessage: "Ошибка изменения маршрута",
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
      <div className="mx-auto w-full max-w-[1600px] space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Программы</h1>
          <p className="text-sm text-zinc-500">Отдельные маршруты для приложений</p>
        </div>
        <button
          type="button"
          onClick={() => void handleAddApp()}
          className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-sm font-medium text-zinc-100 transition-all duration-150 ease-out hover:bg-zinc-800 active:scale-[0.98]"
        >
          <Plus className="h-4 w-4" />
          <span>Добавить программу</span>
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск по названию или exe..."
            className="w-full rounded-md border border-[#27272A] bg-[#111114] py-1.5 pl-9 pr-3 text-sm text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-3 rounded-md border border-[#27272A] bg-[#111114] px-3 py-1.5">
          <Switch
            checked={onlyRunning}
            onChange={setOnlyRunning}
            label="Только запущенные"
            accent="emerald"
            size="sm"
          />
          <span className="h-3.5 w-px bg-[#27272A]" />
          <Switch
            checked={hideSystem}
            onChange={setHideSystem}
            label={hiddenCount > 0 ? `Скрыть системные (${hiddenCount})` : "Скрыть системные"}
            accent="blue"
            size="sm"
          />
          {expertMode && (
            <>
              <span className="h-3.5 w-px bg-[#27272A]" />
              <span className="inline-flex items-center gap-1 text-[11px] text-zinc-400">
                TCP→VPN
                <InfoTip text="Сайт и авторизация игры идут через VPN, а игровой UDP-трафик летит напрямую для низкого пинга." />
              </span>
            </>
          )}
        </div>
      </div>

      {appsLoading && !appsLoaded ? (
        <SkeletonRows count={6} heightClass="h-16" />
      ) : filtered.length === 0 ? (
        <div className="rounded-lg border border-[#27272A] bg-[#111114] p-8 text-center text-sm text-zinc-500">
          Ничего не найдено. Нажмите «Добавить программу», чтобы выбрать .exe.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-2.5 xl:grid-cols-2">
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
                className="rounded-lg border border-[#27272A] bg-[#111114] px-4 py-3 transition-colors duration-150 hover:border-zinc-700"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    {expertMode && app.domains.length > 0 && (
                      <button
                        type="button"
                        onClick={() =>
                          setExpanded((prev) => ({ ...prev, [app.app_key]: !isExpanded }))
                        }
                        className="text-zinc-500 transition-colors hover:text-zinc-300"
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
                        <span className="truncate text-sm font-medium text-zinc-100">
                          {displayName}
                        </span>
                        {expertMode && app.has_raw_sockets && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            Raw IP/UDP
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-500">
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
                  <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-[#27272A] pt-2.5 animate-fade-slide-in">
                    {app.domains.map((dom) => (
                      <span
                        key={dom}
                        className="rounded border border-[#27272A] bg-[#09090B] px-2 py-0.5 font-mono text-[11px] text-zinc-400"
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
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleManualAddSubmit}
            className="w-full max-w-md rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-4 animate-fade-slide-in"
          >
            <h3 className="text-base font-medium text-zinc-100">Добавить программу</h3>
            <input
              type="text"
              value={manualExe}
              onChange={(e) => setManualExe(e.target.value)}
              placeholder="C:\Program Files\App\app.exe"
              className="w-full rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                className="rounded-md border border-[#27272A] px-3 py-1.5 text-sm text-zinc-300 hover:bg-[#18181B]"
              >
                Отмена
              </button>
              <button
                type="submit"
                className="rounded-md bg-[#3B82F6] px-3.5 py-1.5 text-sm font-medium text-white hover:bg-blue-500"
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
