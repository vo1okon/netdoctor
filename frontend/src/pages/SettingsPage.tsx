import { useEffect, useState } from "react";
import {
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
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { DiagnosticBundleResponse, SettingsResponse, UpdatesInfo } from "../types";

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
  const [bundleComment, setBundleComment] = useState("");
  const [bundleBusy, setBundleBusy] = useState(false);
  const [bundleResult, setBundleResult] = useState<DiagnosticBundleResponse | null>(null);

  useEffect(() => {
    void refreshSettings({ silent: settings !== null });
  }, [settings, refreshSettings]);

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

  const handleApplyUpdate = async () => {
    setApplyingUpdate(true);
    try {
      const res = await api.applyUpdate({
        target_version: typeof updateInfo?.latest_version === "string" ? updateInfo.latest_version : undefined,
        download_url: typeof updateInfo?.download_url === "string" ? updateInfo.download_url : undefined,
        expected_sha256: typeof updateInfo?.sha256 === "string" ? updateInfo.sha256 : undefined,
      });
      pushToast(res.ok ? "info" : "error", res.message || "Обновление завершено");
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
      pushToast("info", res.message || "Неподтверждённый кэш доменов очищен");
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
      pushToast("error", "Укажите порт в диапазоне 1024–65535");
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

        <div
          className={`grid grid-cols-1 items-start gap-5 ${
            settings.expert_mode ? "xl:grid-cols-2" : "max-w-3xl"
          }`}
        >
          {/* Column 1: Basic Settings */}
          <div className="space-y-5">
            <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
              <div className="px-4 py-2.5">
                <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                  Основные параметры
                </h2>
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Автозапуск с Windows</div>
                  <div className="text-xs text-muted">Запускает Tako при входе в систему</div>
                </div>
                <Switch
                  checked={Boolean(settings.windows_autostart)}
                  onChange={(checked) =>
                    patch({ windows_autostart: checked, autostart_enabled: checked })
                  }
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Запускать в трей</div>
                  <div className="text-xs text-muted">Скрывать окно при старте</div>
                </div>
                <Switch
                  checked={Boolean(settings.start_minimized)}
                  onChange={(checked) => patch({ start_minimized: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Сворачивать в трей при закрытии</div>
                  <div className="text-xs text-muted">Крестик прячет окно, защита работает дальше</div>
                </div>
                <Switch
                  checked={Boolean(settings.minimize_to_tray)}
                  onChange={(checked) => patch({ minimize_to_tray: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Включать защиту при старте</div>
                  <div className="text-xs text-muted">Автоматически поднимать стек после открытия окна</div>
                </div>
                <Switch
                  checked={settings.auto_start_protection}
                  onChange={(checked) => patch({ auto_start_protection: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex items-center justify-between gap-4 p-4">
                <div>
                  <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                    <span>Блокировка рекламы (DNS)</span>
                    <InfoTip text="Использует фильтрующий DNS (AdGuard / Control D) для отсечения рекламных доменов и трекеров." />
                  </div>
                  <div className="text-xs text-muted">Отсекает рекламу и трекеры на уровне DNS</div>
                </div>
                <Switch
                  checked={Boolean(settings.adblock_dns_enabled)}
                  onChange={(checked) => patch({ adblock_dns_enabled: checked })}
                  accent="emerald"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Telegram (WS-прокси)</div>
                  <div className="font-mono text-xs text-muted tabular-nums">
                    127.0.0.1:{status?.telegram_proxy?.port ?? settings.tg_ws_port ?? 10808}
                    {status?.telegram_proxy?.running ? " · активен" : " · остановлен"}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleOpenTelegramProxy()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 text-xs font-medium text-blue-300 transition-colors duration-150 hover:bg-blue-500/20"
                  >
                    <Send className="h-3.5 w-3.5" />
                    <span>Подключить Telegram</span>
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

              <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Обновления</div>
                  <div className="font-mono text-xs text-muted tabular-nums">
                    {updateInfo
                      ? updateInfo.update_available
                        ? `Доступна версия ${String(updateInfo.latest_version ?? "")} (текущая v${status?.version ?? ""})`
                        : `Актуальная версия (v${String(updateInfo.current_version ?? status?.version ?? "")})`
                      : `Текущая версия: v${status?.version ?? "0.7.11"}`}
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
                    <div className="text-sm font-medium text-primary">Мастер первого запуска</div>
                    <div className="text-xs text-muted">
                      Повторно выбрать режим работы и добавить подписку VPN
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={onOpenOnboarding}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    <Wand2 className="h-3.5 w-3.5 text-secondary" />
                    <span>Запустить мастер настройки</span>
                  </button>
                </div>
              )}

              <div className="space-y-2.5 p-4">
                <div>
                  <div className="text-sm font-medium text-primary">Диагностика и файлы</div>
                  <div className="text-xs text-muted">
                    Создать очищенный от секретов ZIP-архив или открыть рабочие папки
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setBundleResult(null);
                      setBundleComment("");
                      setBundleModalOpen(true);
                    }}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
                  >
                    <Bug className="h-3.5 w-3.5 text-secondary" />
                    <span>Создать баг-репорт</span>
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
            </section>

            {/* Expert mode master switch */}
            <section className="rounded-xl border border-subtle bg-surface p-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-primary">Режим эксперта</div>
                  <div className="text-xs text-muted">
                    Открывает маршрутизацию, монитор, DNS/DPI и тонкие параметры
                  </div>
                </div>
                <Switch
                  checked={settings.expert_mode}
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
                  <h2 className="text-[11px] font-medium uppercase tracking-wider text-violet-300">
                    Экспертные настройки сети и стека
                  </h2>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">
                      Автообновление VPN-подписок
                    </div>
                    <div className="text-xs text-muted">
                      Интервал фонового обновления списка серверов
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
                      Переподбирает обход, если текущая стратегия перестала работать
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(settings.auto_heal_enabled)}
                    onChange={(checked) => patch({ auto_heal_enabled: checked })}
                    accent="purple"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                  <div>
                    <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                      <span>TUN-стек sing-box</span>
                      <InfoTip text="Системный драйвер перехвата трафика. mixed — лучший баланс скорости и стабильности; gvisor — безопаснее при конфликтах; system — минимальная нагрузка." />
                    </div>
                    <div className="text-xs text-muted">Режим виртуального адаптера (mixed — по умолчанию)</div>
                  </div>
                  <SegmentedControl
                    value={settings.tun_stack}
                    options={TUN_STACK_OPTIONS}
                    onChange={(val) => patch({ tun_stack: val })}
                  />
                </div>

                <div className="flex items-center justify-between gap-4 p-4">
                  <div>
                    <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                      <span>Game Filter (UDP DPI)</span>
                      <InfoTip text="Расширяет перехват UDP-портов (1024–65535) для онлайн-игр и голосовых чатов Discord." />
                    </div>
                    <div className="text-xs text-muted">
                      Расширенный диапазон UDP-портов для игр и Discord
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(settings.game_filter)}
                    onChange={(checked) => patch({ game_filter: checked })}
                    accent="purple"
                  />
                </div>

                <div className="flex items-center justify-between gap-4 p-4">
                  <div>
                    <div className="text-sm font-medium text-primary">
                      Подробный лог winws2
                    </div>
                    <div className="text-xs text-muted">
                      Пишет отладку в winws2-tcp.log и winws2-udp.log
                    </div>
                  </div>
                  <Switch
                    checked={Boolean(settings.winws2_debug_log)}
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
                        <InfoTip text="Не даёт сторонним обходам и правкам hosts (Antigravity, Cursor, ag_dns, xray/happ) конфликтовать с программой." />
                      </div>
                      <div className="text-xs text-muted">
                        Обходит сторонние обходы и правки hosts
                      </div>
                    </div>
                    <Switch
                      checked={Boolean(settings.unlocker_guard)}
                      onChange={(checked) => patch({ unlocker_guard: checked })}
                      accent="emerald"
                    />
                  </div>
                  <form onSubmit={handleSaveExclusions} className="flex items-center gap-2">
                    <input
                      type="text"
                      value={exclusionsDraft}
                      onChange={(e) => setExclusionsDraft(e.target.value)}
                      placeholder="Доп. исключения (через запятую: app.exe, example.com, 1.2.3.4)"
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
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={flushingDns}
                    onClick={() => void handleFlushDns()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5 text-muted" />
                    <span>Сбросить DNS-кэш Windows</span>
                  </button>
                  <button
                    type="button"
                    disabled={resettingDpi}
                    onClick={() => void handleResetDpiStats()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5 text-muted" />
                    <span>Сбросить статистику DPI</span>
                  </button>
                  <button
                    type="button"
                    disabled={clearingCache}
                    onClick={() => void handleClearUnpinned()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-rose-500/25 bg-rose-500/10 px-3 text-xs font-medium text-rose-300 transition-colors duration-150 hover:bg-rose-500/20 disabled:opacity-50"
                  >
                    <Eraser className="h-3.5 w-3.5" />
                    <span>Очистить неподтверждённый кэш доменов</span>
                  </button>
                </div>
              </section>
            </div>
          )}
        </div>
      </div>

      {bundleModalOpen && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/60 p-4">
          <div className="w-full max-w-md space-y-4 rounded-xl border border-strong bg-surface p-5 shadow-2xl animate-fade-slide-in">
            <h3 className="text-base font-medium text-primary">Создать баг-репорт</h3>
            {bundleResult ? (
              <div className="space-y-3">
                <div className="space-y-1 rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs text-primary">
                  <div className="font-medium text-emerald-300">Архив успешно создан</div>
                  <div className="break-all font-mono text-secondary">{bundleResult.path}</div>
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setBundleModalOpen(false)}
                    className="h-8 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    Закрыть
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRevealFolder(bundleResult.path)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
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
                  className="w-full rounded-lg border border-subtle bg-canvas px-3 py-2 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setBundleModalOpen(false)}
                    className="h-8 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    Отмена
                  </button>
                  <button
                    type="submit"
                    disabled={bundleBusy}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                  >
                    {bundleBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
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
