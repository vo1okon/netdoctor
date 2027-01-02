import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bug,
  Copy,
  Download,
  Eraser,
  FolderOpen,
  Loader2,
  Lock,
  RefreshCw,
  RotateCcw,
  Send,
  Trash2,
  Wand2,
} from "lucide-react";
import { api } from "../api/client";
import { BugReportModal } from "../components/BugReportModal";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { SettingsResponse, UpdatesInfo } from "../types";

const COUNTRY_OPTIONS = [
  { value: "auto", label: "Авто", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "ru", label: "RU", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "kz", label: "KZ", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "by", label: "BY", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "off", label: "Выкл", activeClass: "bg-violet-500/15 text-violet-300" },
];

const TUN_STACK_OPTIONS: Array<{
  value: "mixed" | "gvisor" | "system";
  label: string;
  activeClass: string;
}> = [
  { value: "mixed", label: "mixed", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "gvisor", label: "gvisor", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "system", label: "system", activeClass: "bg-violet-500/15 text-violet-300" },
];

const SUB_INTERVAL_OPTIONS = [1, 3, 6, 12, 24];

interface SettingsPageProps {
  onOpenOnboarding?: () => void;
}

export function SettingsPage({ onOpenOnboarding }: SettingsPageProps) {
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
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdatesInfo | null>(null);
  const [flushingDns, setFlushingDns] = useState(false);
  const [resettingDpi, setResettingDpi] = useState(false);
  const [clearingCache, setClearingCache] = useState(false);

  const [tgPortDraft, setTgPortDraft] = useState("10808");
  const [exclusionsDraft, setExclusionsDraft] = useState("");
  const [savingPort, setSavingPort] = useState(false);
  const [savingExclusions, setSavingExclusions] = useState(false);

  const [bundleModalOpen, setBundleModalOpen] = useState(false);

  const hasSettingsRef = useRef(settings !== null);
  hasSettingsRef.current = settings !== null;

  useEffect(() => {
    void refreshSettings({ silent: hasSettingsRef.current });
  }, [refreshSettings]);

  useEffect(() => {
    if (settings) {
      setTgPortDraft(String(settings.tg_ws_port || 10808));
      setExclusionsDraft(settings.unlocker_exclusions || "");
    }
  }, [settings?.tg_ws_port, settings?.unlocker_exclusions]);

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
        errorMessage: "Не удалось сохранить настройку",
      });
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      const info = await api.checkUpdates(true);
      setUpdateInfo(info);
      if (info.ok === false || info.error) {
        pushToast("error", String(info.error || "Не удалось проверить обновления"));
      } else if (info.update_available) {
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

  const handleApplyUpdate = async () => {
    setApplyingUpdate(true);
    try {
      const res = await api.applyUpdate({
        target_version: typeof updateInfo?.latest_version === "string" ? updateInfo.latest_version : undefined,
        download_url: typeof updateInfo?.download_url === "string" ? updateInfo.download_url : undefined,
        expected_sha256:
          typeof (updateInfo?.expected_sha256 ?? updateInfo?.sha256) === "string" &&
          String(updateInfo?.expected_sha256 ?? updateInfo?.sha256).trim()
            ? String(updateInfo?.expected_sha256 ?? updateInfo?.sha256).trim()
            : undefined,
      });
      pushToast(res.ok ? "info" : "error", res.message || "Обновление установлено");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось установить обновление");
    } finally {
      setApplyingUpdate(false);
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

  const handleResetDpiStats = async () => {
    setResettingDpi(true);
    try {
      const res = await api.resetDpiStats();
      pushToast("info", res.message || "Статистика DPI сброшена");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сбросить статистику DPI");
    } finally {
      setResettingDpi(false);
    }
  };

  const handleClearUnpinned = async () => {
    setClearingCache(true);
    try {
      const res = await api.maintainMonitorSites("clear_unpinned");
      pushToast("info", res.message || "Кэш автоподбора доменов очищен");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось очистить кэш доменов");
    } finally {
      setClearingCache(false);
    }
  };

  const handleSaveTgPort = async (e: React.FormEvent) => {
    e.preventDefault();
    const port = Number.parseInt(tgPortDraft.trim(), 10);
    if (!Number.isFinite(port) || port < 1024 || port > 65535) {
      pushToast("error", "Введите порт от 1024 до 65535");
      return;
    }
    setSavingPort(true);
    try {
      const next = await api.patchSettings({ tg_ws_port: port });
      setSettings(next);
      void refreshStatus();
      pushToast("info", `Порт MTProto-прокси сохранён: ${port}`);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сохранить порт");
    } finally {
      setSavingPort(false);
    }
  };

  const handleSaveExclusions = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingExclusions(true);
    try {
      const next = await api.patchSettings({ unlocker_exclusions: exclusionsDraft.trim() });
      setSettings(next);
      void refreshStatus();
      pushToast("info", "Исключения сохранены");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сохранить исключения");
    } finally {
      setSavingExclusions(false);
    }
  };

  const handleRevealFolder = async (path: string) => {
    if (!path) return;
    try {
      const res = await api.openDiagnosticsFolder(path);
      if (res.ok) return;
      throw new Error(res.message || "Не удалось открыть папку");
    } catch (apiErr) {
      const reveal = window.pywebview?.api?.reveal_path;
      if (reveal) {
        const ok = await reveal(path);
        if (ok) return;
      }
      pushToast(
        "error",
        apiErr instanceof Error ? apiErr.message : `Не удалось открыть папку: ${path}`
      );
    }
  };

  const handleOpenTelegramProxy = async () => {
    try {
      await api.openTelegramProxy();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось открыть Telegram");
    }
  };

  const handleCopyTelegramProxy = async () => {
    let link = status?.telegram_proxy?.tg_link || "";
    if (!link) {
      try {
        const info = await api.getTelegramProxy();
        link = info.tg_link;
      } catch {
        link = "";
      }
    }
    if (!link) {
      pushToast("error", "Ссылка Telegram-прокси недоступна");
      return;
    }
    try {
      await navigator.clipboard.writeText(link);
      pushToast("info", "Ссылка Telegram-прокси скопирована");
    } catch {
      pushToast("error", "Не удалось скопировать ссылку");
    }
  };

  if (settingsLoading && !settings) {
    return (
      <div className="h-full overflow-y-auto px-6 py-5">
        <div className="mx-auto w-full max-w-[1440px] space-y-5">
          <h1 className="text-xl font-semibold tracking-tight text-primary">Настройки</h1>
          <SkeletonRows count={6} heightClass="h-16" roundedClass="rounded-xl" />
        </div>
      </div>
    );
  }

  if (!settings) return null;

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <h1 className="text-xl font-semibold tracking-tight text-primary">Настройки</h1>

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-2">
          {/* Column 1: Basic Settings */}
          <div className="space-y-5">
            <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
              <div className="px-4 py-2.5">
                <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                  Основные
                </h2>
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Автозапуск с Windows</div>
                  <div className="text-xs text-muted">Запускает Tako при входе в систему</div>
                </div>
                <Switch
                  checked={Boolean(settings.windows_autostart)}
                  ariaLabel="Автозапуск с Windows"
                  onChange={(checked) =>
                    patch({ windows_autostart: checked, autostart_enabled: checked })
                  }
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Запускать свёрнутым</div>
                  <div className="text-xs text-muted">Открывает Tako в трее, не показывая окно</div>
                </div>
                <Switch
                  checked={Boolean(settings.start_minimized)}
                  ariaLabel="Запускать свёрнутым"
                  onChange={(checked) => patch({ start_minimized: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Сворачивать в трей при закрытии</div>
                  <div className="text-xs text-muted">Кнопка закрытия прячет окно в трей, защита продолжает работать</div>
                </div>
                <Switch
                  checked={Boolean(settings.minimize_to_tray)}
                  ariaLabel="Сворачивать в трей при закрытии"
                  onChange={(checked) => patch({ minimize_to_tray: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Включать защиту при старте</div>
                  <div className="text-xs text-muted">Сразу включает обход после запуска Tako</div>
                </div>
                <Switch
                  checked={settings.auto_start_protection}
                  ariaLabel="Включать защиту при старте"
                  onChange={(checked) => patch({ auto_start_protection: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                    <span>Блокировка рекламы (DNS)</span>
                    <InfoTip text="Переключает DNS на фильтрующий сервер (AdGuard или Control D), который режет рекламу и трекеры." />
                  </div>
                  <div className="text-xs text-muted">Режет рекламу и трекеры через фильтрующий DNS</div>
                </div>
                <Switch
                  checked={Boolean(settings.adblock_dns_enabled)}
                  ariaLabel="Блокировка рекламы (DNS)"
                  onChange={(checked) => patch({ adblock_dns_enabled: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                    <span>Game Filter (UDP DPI)</span>
                    <InfoTip text="Подключает обход DPI на UDP-портах 1024–65535 для онлайн-игр и голосовых каналов Discord без использования VPN." />
                  </div>
                  <div className="text-xs text-muted">
                    Улучшает подключение к игровым UDP-серверам без VPN
                  </div>
                </div>
                <Switch
                  checked={Boolean(settings.game_filter)}
                  ariaLabel="Game Filter (UDP DPI)"
                  onChange={(checked) => patch({ game_filter: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Обновления</div>
                  <div className="font-mono text-xs text-muted tabular-nums">
                    {updateInfo
                      ? updateInfo.update_available
                        ? `Доступна версия ${String(updateInfo.latest_version ?? "")} (текущая v${status?.version ?? ""})`
                        : `Установлена последняя версия v${String(updateInfo.current_version ?? status?.version ?? "")}`
                      : `Tako v${status?.version ?? "0.7.13"}`}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {Boolean(updateInfo?.update_available) && (
                    <button
                      type="button"
                      disabled={applyingUpdate}
                      onClick={() => void handleApplyUpdate()}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/15 px-3 text-xs font-medium text-emerald-300 transition-colors duration-150 hover:bg-emerald-500/25 disabled:opacity-50"
                    >
                      {applyingUpdate ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Download className="h-3.5 w-3.5" />
                      )}
                      <span>Установить обновление</span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={checkingUpdates}
                    onClick={() => void handleCheckUpdates()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdates ? "animate-spin" : ""}`} />
                    <span>Проверить</span>
                  </button>
                </div>
              </div>

              {onOpenOnboarding && (
                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">Мастер настройки</div>
                    <div className="text-xs text-muted">
                      Помогает сменить режим работы и добавить подписку VPN
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={onOpenOnboarding}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    <Wand2 className="h-3.5 w-3.5 text-secondary" />
                    <span>Открыть мастер</span>
                  </button>
                </div>
              )}

              <div className="space-y-2.5 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Диагностика и баг-репорт</div>
                  <div className="text-xs text-muted">
                    Собирает tako_report_*.zip с логами, конфигами и состоянием проверок. Ссылки подписок, ключи, токены и имя пользователя Windows вырезаются автоматически.
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setBundleModalOpen(true);
                    }}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    <Bug className="h-3.5 w-3.5 text-secondary" />
                    <span>Собрать баг-репорт</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRevealFolder(settings.configs_dir)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    <FolderOpen className="h-3.5 w-3.5 text-muted" />
                    <span>Открыть папку конфигов</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRevealFolder(settings.logs_dir)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    <FolderOpen className="h-3.5 w-3.5 text-muted" />
                    <span>Открыть папку логов</span>
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">
                    Прокси для Telegram (127.0.0.1:{status?.telegram_proxy?.port ?? settings.tg_ws_port ?? 10808})
                  </div>
                  <div className="text-xs text-muted">
                    {status?.telegram_proxy?.running
                      ? "Работает, для ручного подключения"
                      : "Остановлен, для ручного подключения"}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleOpenTelegramProxy()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 text-xs font-medium text-blue-300 transition-colors duration-150 hover:bg-blue-500/20"
                  >
                    <Send className="h-3.5 w-3.5" />
                    <span>Подключить</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopyTelegramProxy()}
                    title="Скопировать ссылку"
                    aria-label="Скопировать ссылку"
                    className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </section>

            {/* Expert mode master switch */}
            <section className="rounded-xl border border-subtle bg-surface p-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-primary">Режим эксперта</div>
                  <div className="text-xs text-muted">
                    Показывает вкладки «Маршрутизация», «Монитор сети», «DNS и DPI» и расширенные настройки справа
                  </div>
                </div>
                <Switch
                  checked={settings.expert_mode}
                  ariaLabel="Режим эксперта"
                  onChange={(checked) => patch({ expert_mode: checked })}
                  accent="purple"
                />
              </div>
            </section>
          </div>

          {/* Column 2: Expert Settings */}
          {settings.expert_mode && (
            <div className="space-y-5 animate-fade-slide-in">
              <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
                <div className="px-4 py-2.5">
                  <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                    Расширенные настройки
                  </h2>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">
                      Автообновление VPN-подписок
                    </div>
                    <div className="text-xs text-muted">
                      Как часто обновлять список серверов из подписок в фоне
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <select
                      value={
                        SUB_INTERVAL_OPTIONS.includes(Math.round(settings.vpn_sub_auto_update_hours))
                          ? Math.round(settings.vpn_sub_auto_update_hours)
                          : 6
                      }
                      disabled={!settings.vpn_sub_auto_update_enabled}
                      onChange={(e) =>
                        patch({ vpn_sub_auto_update_hours: Number.parseInt(e.target.value, 10) })
                      }
                      className="h-8 rounded-lg border border-subtle bg-canvas px-2.5 font-mono text-xs text-primary tabular-nums transition-colors duration-150 focus-visible:border-violet-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/30 disabled:opacity-50"
                    >
                      {SUB_INTERVAL_OPTIONS.map((h) => (
                        <option key={h} value={h}>
                          {h} ч
                        </option>
                      ))}
                    </select>
                    <Switch
                      checked={Boolean(settings.vpn_sub_auto_update_enabled)}
                      ariaLabel="Автообновление VPN-подписок"
                      onChange={(checked) => patch({ vpn_sub_auto_update_enabled: checked })}
                      accent="purple"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">Регион провайдера</div>
                    <div className="font-mono text-xs text-muted">
                      Определён: {settings.direct_country ?? "не определён"}
                    </div>
                    {isRunning && (
                      <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-300/90">
                        <Lock className="h-3 w-3 shrink-0" />
                        <span>После смены потребуется перезапуск защиты</span>
                      </div>
                    )}
                  </div>
                  <SegmentedControl
                    value={settings.local_country}
                    options={COUNTRY_OPTIONS}
                    onChange={(val) => patch({ local_country: val })}
                  />
                </div>

                <div className="flex items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">Автовосстановление доменов</div>
                    <div className="text-xs text-muted">
                      Подбирает новый обход, если сайт перестал открываться по текущей стратегии
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(settings.auto_heal_enabled)}
                    ariaLabel="Автовосстановление доменов"
                    onChange={(checked) => patch({ auto_heal_enabled: checked })}
                    accent="purple"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                      <span>TUN-стек sing-box</span>
                      <InfoTip text="Драйвер виртуального адаптера sing-box. По умолчанию используется mixed. Вариант gvisor помогает при конфликтах с сетью, а system снижает нагрузку на процессор." />
                    </div>
                    <div className="text-xs text-muted">Режим виртуального адаптера. По умолчанию выбран mixed</div>
                  </div>
                  <SegmentedControl
                    value={settings.tun_stack}
                    options={TUN_STACK_OPTIONS}
                    onChange={(val) => patch({ tun_stack: val })}
                  />
                </div>

                <div className="flex items-start justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">
                      Подробный лог winws2
                    </div>
                    <div className="text-xs text-muted">
                      Записывает подробную отладку каждого пакета в winws2-tcp.log и winws2-udp.log
                    </div>
                    <div
                      className={
                        settings.winws2_debug_log
                          ? "mt-2 flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200"
                          : "mt-1.5 flex items-start gap-1.5 text-[11px] text-amber-300/90"
                      }
                    >
                      <AlertTriangle
                        className={
                          settings.winws2_debug_log
                            ? "mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400"
                            : "mt-0.5 h-3 w-3 shrink-0"
                        }
                      />
                      <span>
                        Запись каждого пакета на диск вызывает сильные лаги и фризы в играх и
                        голосовых чатах (Discord) — включайте только на время сбора диагностики.
                      </span>
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(settings.winws2_debug_log)}
                    ariaLabel="Подробный лог winws2"
                    onChange={(checked) => patch({ winws2_debug_log: checked })}
                    accent="purple"
                  />
                </div>

                <form onSubmit={handleSaveTgPort} className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">
                      Порт MTProto-прокси Telegram
                    </div>
                    <div className="font-mono text-xs text-muted tabular-nums">
                      127.0.0.1:{settings.tg_ws_port || 10808}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1024}
                      max={65535}
                      value={tgPortDraft}
                      onChange={(e) => setTgPortDraft(e.target.value)}
                      className="h-8 w-24 rounded-lg border border-subtle bg-canvas px-2.5 font-mono text-xs text-primary tabular-nums transition-colors duration-150 focus-visible:border-violet-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/30"
                    />
                    <button
                      type="submit"
                      disabled={savingPort}
                      className="h-8 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                    >
                      {savingPort ? "..." : "Сохранить"}
                    </button>
                  </div>
                </form>

                <div className="space-y-3 p-4">
                  <div className="flex items-center justify-between gap-4">
                    <div>
                      <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                        <span>Защита от перехвата (Unlocker Guard)</span>
                        <InfoTip text="Изолирует маршруты Tako от сторонних обходов и правок файла hosts (Antigravity, Cursor, ag_dns, xray/happ), чтобы они не ломали соединение." />
                      </div>
                      <div className="text-xs text-muted">
                        Защищает маршруты от сторонних обходов и правок файла hosts
                      </div>
                    </div>
                    <Switch
                      checked={Boolean(settings.unlocker_guard)}
                      ariaLabel="Защита от перехвата (Unlocker Guard)"
                      onChange={(checked) => patch({ unlocker_guard: checked })}
                      accent="emerald"
                    />
                  </div>
                  <form onSubmit={handleSaveExclusions} className="flex items-center gap-2">
                    <input
                      type="text"
                      value={exclusionsDraft}
                      onChange={(e) => setExclusionsDraft(e.target.value)}
                      placeholder="Исключения через запятую: app.exe, example.com, 1.2.3.4"
                      className="h-8 min-w-0 flex-1 rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-violet-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/30"
                    />
                    <button
                      type="submit"
                      disabled={savingExclusions}
                      className="h-8 shrink-0 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                    >
                      {savingExclusions ? "..." : "Сохранить"}
                    </button>
                  </form>
                </div>
              </section>

              <section className="space-y-3 rounded-xl border border-subtle bg-surface p-4">
                <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                  Обслуживание
                </h2>
                <p className="text-xs text-muted">
                  Сбрасывают системный DNS-кэш, статистику DPI для повторной калибровки или автоматический кэш доменов. Подписки VPN, настройки и закреплённые вручную правила не трогают.
                </p>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={flushingDns}
                    onClick={() => void handleFlushDns()}
                    title="Очистит системный DNS-кэш Windows (ipconfig /flushdns)"
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5 text-muted" />
                    <span>Сбросить DNS-кэш Windows</span>
                  </button>
                  <button
                    type="button"
                    disabled={resettingDpi}
                    onClick={() => void handleResetDpiStats()}
                    title="Сотрёт статистику стратегий в текущей сети для повторного подбора. Подписки и правила останутся"
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5 text-muted" />
                    <span>Сбросить статистику DPI</span>
                  </button>
                  <button
                    type="button"
                    disabled={clearingCache}
                    onClick={() => void handleClearUnpinned()}
                    title="Удалит автоматически подобранные маршруты доменов. Закреплённые вручную правила и подписки останутся"
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-rose-500/25 bg-rose-500/10 px-3 text-xs font-medium text-rose-300 transition-colors duration-150 hover:bg-rose-500/20 disabled:opacity-50"
                  >
                    <Eraser className="h-3.5 w-3.5" />
                    <span>Очистить кэш доменов</span>
                  </button>
                </div>
              </section>
            </div>
          )}
        </div>
      </div>

      <BugReportModal open={bundleModalOpen} onClose={() => setBundleModalOpen(false)} />
    </div>
  );
}
