import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Loader2, Plus, Search } from "lucide-react";
import { api } from "../api/client";
import type { AppGroupItem, AppRouteMode, StatusResponse, ToastMessage } from "../types";

interface AppsPageProps {
  status: StatusResponse | null;
  onToast: (level: ToastMessage["level"], message: string) => void;
}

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

export function AppsPage({ status, onToast }: AppsPageProps) {
  const expertMode = Boolean(status?.expert_mode);
  const [apps, setApps] = useState<AppGroupItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [onlyRunning, setOnlyRunning] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [showAddModal, setShowAddModal] = useState(false);
  const [manualExe, setManualExe] = useState("");

  const loadApps = useCallback(async () => {
    try {
      const list = await api.getApps();
      setApps(list);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Не удалось загрузить программы");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadApps();
  }, [loadApps]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((a) => {
      if (onlyRunning && !a.running) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.root_name.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q)
      );
    });
  }, [apps, query, onlyRunning]);

  const handleSetMode = async (app: AppGroupItem, mode: AppRouteMode) => {
    if (app.route_mode === mode) return;
    setBusyKey(app.app_key);
    setApps((prev) =>
      prev.map((item) => (item.app_key === app.app_key ? { ...item, route_mode: mode } : item))
    );
    try {
      await api.setAppRoute(app.app_key, mode);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка изменения маршрута");
      await loadApps();
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddApp = async () => {
    const picker = window.pywebview?.api?.pick_executable;
    if (picker) {
      const chosen = await picker();
      if (!chosen) return;
      try {
        await api.addCustomApp(chosen, "vpn");
        await loadApps();
      } catch (err) {
        onToast("error", err instanceof Error ? err.message : "Не удалось добавить программу");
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
      await loadApps();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Не удалось добавить программу");
    }
  };

  const modeButtons = expertMode ? EXPERT_MODES : BASIC_MODES;

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Программы</h1>
          <p className="text-sm text-zinc-500">
            Выберите, какие приложения пускать напрямую или через VPN
          </p>
        </div>
        <button
          type="button"
          onClick={handleAddApp}
          className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-sm font-medium text-zinc-100 transition-colors hover:bg-zinc-800"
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
            className="w-full rounded-md border border-[#27272A] bg-[#111114] py-1.5 pl-9 pr-3 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
          />
        </div>
        <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-[#27272A] bg-[#111114] px-3 py-1.5 text-xs text-zinc-300">
          <input
            type="checkbox"
            checked={onlyRunning}
            onChange={(e) => setOnlyRunning(e.target.checked)}
            className="accent-[#10B981]"
          />
          <span>Только запущенные</span>
        </label>
      </div>

      {loading ? (
        <div className="flex items-center justify-center py-12 text-zinc-500">
          <Loader2 className="h-5 w-5 animate-spin mr-2" />
          Загрузка списка...
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-lg border border-[#27272A] bg-[#111114] p-8 text-center text-sm text-zinc-500">
          Приложения не найдены. Нажмите «Добавить программу», чтобы выбрать `.exe` вручную.
        </div>
      ) : (
        <div className="space-y-2">
          {filtered.map((app) => {
            const isExpanded = Boolean(expanded[app.app_key]);
            const effectiveBasicMode: AppRouteMode =
              !expertMode && (app.route_mode === "dpi" || app.route_mode === "tcp_vpn")
                ? "auto"
                : app.route_mode;
            return (
              <div
                key={app.app_key}
                className="rounded-lg border border-[#27272A] bg-[#111114] px-4 py-3 transition-colors hover:border-zinc-700"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    {expertMode && app.domains.length > 0 && (
                      <button
                        type="button"
                        onClick={() =>
                          setExpanded((prev) => ({ ...prev, [app.app_key]: !isExpanded }))
                        }
                        className="text-zinc-500 hover:text-zinc-300"
                        aria-label="Показать домены"
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-4 w-4" />
                        ) : (
                          <ChevronRight className="h-4 w-4" />
                        )}
                      </button>
                    )}
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            app.running ? "bg-[#10B981]" : "bg-zinc-700"
                          }`}
                          title={app.running ? "Запущено" : "Не запущено"}
                        />
                        <span className="truncate text-sm font-medium text-zinc-100">
                          {app.name}
                        </span>
                        {expertMode && app.has_raw_sockets && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            Raw IP/UDP
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-xs text-zinc-500">
                        {app.root_name}
                        {app.publisher ? ` · ${app.publisher}` : ""}
                      </div>
                    </div>
                  </div>

                  <div className="inline-flex rounded-md border border-[#27272A] bg-[#09090B] p-0.5">
                    {modeButtons.map((btn) => {
                      const active = (expertMode ? app.route_mode : effectiveBasicMode) === btn.value;
                      return (
                        <button
                          key={btn.value}
                          type="button"
                          disabled={busyKey === app.app_key}
                          onClick={() => handleSetMode(app, btn.value)}
                          className={`rounded px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-60 ${
                            active ? btn.activeClass : "text-zinc-400 hover:text-zinc-200"
                          }`}
                        >
                          {btn.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {expertMode && isExpanded && app.domains.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-[#27272A] pt-2.5">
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
            className="w-full max-w-md rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-4"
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
  );
}
