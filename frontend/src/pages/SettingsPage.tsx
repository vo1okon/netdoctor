import { useEffect, useState } from "react";
import { Bug, FolderOpen, Loader2, Lock, RefreshCw, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { DiagnosticBundleResponse, SettingsResponse, UpdatesInfo } from "../types";

const COUNTRY_OPTIONS = [
  { value: "auto", label: "Авто", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "ru", label: "RU", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "kz", label: "KZ", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "by", label: "BY", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "off", label: "Выкл", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
];

export function SettingsPage() {
  const {
    status,
    setStatus,
    settings,
    settingsLoading,
    setSettings,
    refreshSettings,
    refreshStatus,
    pushToast,
    runCoalescedMutation,
  } = useAppState();
  const isRunning = Boolean(status?.running);

  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdatesInfo | null>(null);
  const [flushingDns, setFlushingDns] = useState(false);

  const [bundleModalOpen, setBundleModalOpen] = useState(false);
  const [bundleComment, setBundleComment] = useState("");
  const [bundleBusy, setBundleBusy] = useState(false);
  const [bundleResult, setBundleResult] = useState<DiagnosticBundleResponse | null>(null);

  useEffect(() => {
    void refreshSettings({ silent: settings !== null });
  }, [settings, refreshSettings]);

  const patch = (updates: Partial<SettingsResponse>) => {
    if (!settings) return;
    const keys = Object.keys(updates) as Array<keyof SettingsResponse>;
    for (const k of keys) {
      const nextVal = updates[k];
      const baseVal = settings[k];
      runCoalescedMutation({
        key: `setting:${k}`,
        value: nextVal,
        baseline: baseVal,
        applyLocal: (val) => {
          setSettings((prev) => (prev ? { ...prev, [k]: val } : prev));
          if (k === "expert_mode" && typeof val === "boolean") {
            setStatus((prev) => (prev ? { ...prev, expert_mode: val } : prev));
          }
          if (k === "local_country" && typeof val === "string") {
            setStatus((prev) => (prev ? { ...prev, local_country_setting: val } : prev));
          }
        },
        commit: (val) => api.patchSettings({ [k]: val } as Partial<SettingsResponse>),
        onSuccess: (next) => {
          setSettings((prev) => (prev ? { ...prev, [k]: next[k] } : next));
          void refreshStatus();
        },
        errorMessage: "Ошибка сохранения настройки",
      });
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      const info = await api.checkUpdates(true);
      setUpdateInfo(info);
      if (info.update_available) {
        pushToast("info", `Доступно обновление: ${String(info.latest_version ?? "")}`);
      } else {
        pushToast("info", "Установлена актуальная версия");
      }
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось проверить обновления");
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleFlushDns = async () => {
    setFlushingDns(true);
    try {
      await api.flushDns();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сбросить DNS-кэш");
    } finally {
      setFlushingDns(false);
    }
  };

  const handleCreateBundle = async (e: React.FormEvent) => {
    e.preventDefault();
    setBundleBusy(true);
    try {
      const res = await api.createDiagnosticsBundle(bundleComment.trim());
      setBundleResult(res);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось создать баг-репорт");
    } finally {
      setBundleBusy(false);
    }
  };

  const handleRevealFolder = async (path: string) => {
    const reveal = window.pywebview?.api?.reveal_path;
    if (reveal) {
      await reveal(path);
    } else {
      pushToast("info", `Файл сохранён: ${path}`);
    }
  };

  if (settingsLoading && !settings) {
    return (
      <div className="mx-auto max-w-3xl space-y-5">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Настройки</h1>
          <p className="text-sm text-zinc-500">Автозапуск, обновления, диагностика и режим эксперта</p>
        </div>
        <SkeletonRows count={4} heightClass="h-16" />
      </div>
    );
  }

  if (!settings) return null;

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Настройки</h1>
        <p className="text-sm text-zinc-500">Автозапуск, обновления, диагностика и режим эксперта</p>
      </div>

      {/* General */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] divide-y divide-[#27272A]">
        <div className="flex items-center justify-between gap-4 p-4">
          <div>
            <div className="text-sm font-medium text-zinc-100">Автозапуск защиты</div>
            <div className="text-xs text-zinc-500">
              Автоматически запускать стек при старте Netdoctor
            </div>
          </div>
          <Switch
            checked={settings.auto_start_protection}
            onChange={(checked) => patch({ auto_start_protection: checked })}
            accent="emerald"
          />
        </div>

        <div className="flex items-center justify-between gap-4 p-4">
          <div>
            <div className="text-sm font-medium text-zinc-100">Блокировать рекламу и трекеры</div>
            <div className="text-xs text-zinc-500">
              Использует фильтрующий DNS (AdGuard / Control D). Может скрывать отдельные счётчики
            </div>
          </div>
          <Switch
            checked={Boolean(settings.adblock_dns_enabled)}
            onChange={(checked) => patch({ adblock_dns_enabled: checked })}
            accent="emerald"
          />
        </div>

        <div className="flex items-center justify-between gap-4 p-4">
          <div>
            <div className="text-sm font-medium text-zinc-100">Обновления</div>
            <div className="text-xs text-zinc-500 font-mono">
              {updateInfo
                ? updateInfo.update_available
                  ? `Доступна версия ${String(updateInfo.latest_version ?? "")}`
                  : `Актуальная версия (${String(updateInfo.current_version ?? "")})`
                : "Проверить наличие новой версии Netdoctor"}
            </div>
          </div>
          <button
            type="button"
            disabled={checkingUpdates}
            onClick={() => void handleCheckUpdates()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-all hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdates ? "animate-spin" : ""}`} />
            <span>Проверить</span>
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 p-4">
          <div>
            <div className="text-sm font-medium text-zinc-100">Диагностика и баг-репорт</div>
            <div className="text-xs text-zinc-500">
              Создать очищенный от секретов ZIP-архив с логами и конфигами
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              setBundleResult(null);
              setBundleComment("");
              setBundleModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-all hover:bg-zinc-800 active:scale-[0.98]"
          >
            <Bug className="h-3.5 w-3.5" />
            <span>Создать баг-репорт</span>
          </button>
        </div>
      </section>

      {/* Expert mode toggle */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] divide-y divide-[#27272A]">
        <div className="flex items-center justify-between gap-4 p-4">
          <div>
            <div className="text-sm font-medium text-zinc-100">Режим эксперта</div>
            <div className="text-xs text-zinc-500">
              Открывает разделы «Маршрутизация», «Монитор сети», «DNS и DPI», расширенные режимы программ (DPI, TCP→VPN) и тонкие настройки региона.
            </div>
          </div>
          <Switch
            checked={settings.expert_mode}
            onChange={(checked) => patch({ expert_mode: checked })}
            accent="purple"
          />
        </div>

        {settings.expert_mode && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-4 p-4 animate-fade-slide-in">
              <div>
                <div className="text-sm font-medium text-zinc-100">Локальный регион (local_country)</div>
                <div className="text-xs text-zinc-500 font-mono">
                  Определён: {settings.direct_country ?? "не определён"}
                </div>
                {isRunning && (
                  <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-300/90">
                    <Lock className="h-3 w-3 shrink-0" />
                    <span>Остановите защиту, чтобы сменить локальный регион</span>
                  </div>
                )}
              </div>
              <SegmentedControl
                value={settings.local_country}
                options={COUNTRY_OPTIONS}
                onChange={(val) => {
                  if (!isRunning) patch({ local_country: val });
                }}
                disabled={isRunning}
                disabledReason="Остановите защиту, чтобы сменить локальный регион"
              />
            </div>

            <div className="flex items-center justify-between gap-4 p-4 animate-fade-slide-in">
              <div>
                <div className="text-sm font-medium text-zinc-100">DNS-кэш Windows</div>
                <div className="text-xs text-zinc-500">
                  Выполнить `DnsFlushResolverCache()` для немедленного применения правил
                </div>
              </div>
              <button
                type="button"
                disabled={flushingDns}
                onClick={() => void handleFlushDns()}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-all hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Сбросить DNS-кэш Windows</span>
              </button>
            </div>
          </>
        )}
      </section>

      {bundleModalOpen && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-4 animate-fade-slide-in">
            <h3 className="text-base font-medium text-zinc-100">Создать баг-репорт</h3>
            {bundleResult ? (
              <div className="space-y-3">
                <div className="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 p-3 text-xs text-zinc-200 space-y-1">
                  <div className="font-medium text-[#10B981]">Архив успешно создан</div>
                  <div className="font-mono break-all text-zinc-300">{bundleResult.path}</div>
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setBundleModalOpen(false)}
                    className="rounded-md border border-[#27272A] px-3 py-1.5 text-sm text-zinc-300 hover:bg-[#18181B]"
                  >
                    Закрыть
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRevealFolder(bundleResult.path)}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-3.5 py-1.5 text-sm font-medium text-white hover:bg-blue-500"
                  >
                    <FolderOpen className="h-4 w-4" />
                    <span>Открыть папку</span>
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateBundle} className="space-y-3">
                <textarea
                  rows={3}
                  value={bundleComment}
                  onChange={(e) => setBundleComment(e.target.value)}
                  placeholder="Опишите проблему (необязательно)..."
                  className="w-full rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setBundleModalOpen(false)}
                    className="rounded-md border border-[#27272A] px-3 py-1.5 text-sm text-zinc-300 hover:bg-[#18181B]"
                  >
                    Отмена
                  </button>
                  <button
                    type="submit"
                    disabled={bundleBusy}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-3.5 py-1.5 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                  >
                    {bundleBusy && <Loader2 className="h-4 w-4 animate-spin" />}
                    <span>Собрать ZIP</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
