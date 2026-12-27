import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Globe,
  Loader2,
  Power,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import { useAppState } from "../context/AppStateContext";
import type { StackMode } from "../types";
import { BrandMark } from "./BrandMark";
import { ProgressBar } from "./ui/ProgressBar";

export const ONBOARDING_STORAGE_KEY = "tako_onboarding_completed";

export function isOnboardingCompleted(): boolean {
  try {
    return window.localStorage.getItem(ONBOARDING_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function markOnboardingCompleted(): void {
  try {
    window.localStorage.setItem(ONBOARDING_STORAGE_KEY, "1");
  } catch {
    // ignore storage restrictions
  }
}

type WizardStep = "mode" | "vpn" | "ready";

interface OnboardingModalProps {
  open: boolean;
  onClose: () => void;
}

function pluralServers(count: number): string {
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 === 1 && mod100 !== 11) return "сервер";
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return "сервера";
  return "серверов";
}

function extractNodeCount(
  data: Record<string, unknown> | undefined,
  fallbackNodesCount: number
): number {
  const candidates = [data?.nodes_added, data?.nodes_count, data?.added_count, data?.count];
  for (const c of candidates) {
    if (typeof c === "number" && Number.isFinite(c) && c >= 0) {
      return Math.round(c);
    }
  }
  return fallbackNodesCount;
}

export function OnboardingModal({ open, onClose }: OnboardingModalProps) {
  const {
    status,
    vpnOverview,
    setStatus,
    refreshStatus,
    refreshVpnOverview,
    testVpnNodes,
    pushToast,
    lockField,
    releaseLock,
    clearLock,
  } = useAppState();

  const [step, setStep] = useState<WizardStep>("mode");
  const [selectedMode, setSelectedMode] = useState<StackMode>("hybrid");
  const [modeBusy, setModeBusy] = useState(false);

  const [subUrl, setSubUrl] = useState("");
  const [subBusy, setSubBusy] = useState(false);
  const [subResult, setSubResult] = useState<{ ok: boolean; text: string; count: number } | null>(
    null
  );

  const [startBusy, setStartBusy] = useState(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isRunning = Boolean(status?.running);
  const existingSubsCount = Math.max(
    status?.counts?.subscriptions ?? 0,
    vpnOverview?.subscriptions?.length ?? 0
  );
  const existingNodesCount = Math.max(
    status?.counts?.vpn_nodes ?? 0,
    (vpnOverview?.nodes ?? []).filter((n) => !n.is_placeholder).length
  );

  useEffect(() => {
    if (!open) return;
    setStep("mode");
    setSelectedMode(status?.stack_mode ?? "hybrid");
    setModeBusy(false);
    setSubUrl("");
    setSubBusy(false);
    setSubResult(null);
    setStartBusy(false);
    // Reset only when modal opens
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const finishAndClose = () => {
    markOnboardingCompleted();
    onClose();
  };

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !startBusy && !modeBusy) {
        finishAndClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, startBusy, modeBusy]);

  if (!open) return null;

  const steps: WizardStep[] = selectedMode === "hybrid" ? ["mode", "vpn", "ready"] : ["mode", "ready"];
  const stepIndex = Math.max(0, steps.indexOf(step));
  const totalSteps = steps.length;
  const busyAny = modeBusy || subBusy || startBusy;

  const handleConfirmMode = async () => {
    if (modeBusy) return;
    const currentMode: StackMode | undefined = status?.stack_mode;
    const needsSwitch = selectedMode !== currentMode;

    if (needsSwitch && isRunning) {
      pushToast("warn", "Остановите защиту, чтобы сменить режим");
      return;
    }

    if (needsSwitch) {
      const prevMode: StackMode = currentMode ?? "hybrid";
      setModeBusy(true);
      lockField("stack_mode", selectedMode);
      if (status) {
        setStatus({ ...status, stack_mode: selectedMode });
      }
      try {
        const res = await api.setStackMode(selectedMode);
        if (!res.ok) {
          throw new Error(res.message || "Не удалось сохранить режим");
        }
        releaseLock("stack_mode", 1200);
        await refreshStatus();
      } catch (err) {
        clearLock("stack_mode");
        if (status) {
          setStatus({ ...status, stack_mode: prevMode });
        }
        pushToast("error", err instanceof Error ? err.message : "Не удалось сменить режим");
        return;
      } finally {
        setModeBusy(false);
      }
    }

    setStep(selectedMode === "hybrid" ? "vpn" : "ready");
  };

  const handleAddSub = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanUrl = subUrl.trim();
    if (!cleanUrl || subBusy) return;
    setSubBusy(true);
    setSubResult(null);
    try {
      const res = await api.addVpnSubscription(cleanUrl, "");
      if (!res.ok) {
        if (mountedRef.current) {
          setSubResult({
            ok: false,
            text: res.message || "Не удалось добавить подписку",
            count: 0,
          });
          setSubBusy(false);
        }
        return;
      }
      const found = extractNodeCount(res.data, existingNodesCount);
      if (mountedRef.current) {
        setSubBusy(false);
        setSubResult({
          ok: true,
          text:
            found > 0
              ? `Добавлено ${found} ${pluralServers(found)}, проверка идёт в фоне`
              : "Подписка добавлена, проверка идёт в фоне",
          count: found,
        });
      }
      void refreshVpnOverview({ silent: true });
      void refreshStatus();
      void testVpnNodes();
    } catch (err) {
      if (mountedRef.current) {
        setSubResult({
          ok: false,
          text: err instanceof Error ? err.message : "Не удалось добавить подписку",
          count: 0,
        });
        setSubBusy(false);
      }
    }
  };

  const handleStartAndFinish = async () => {
    if (isRunning) {
      finishAndClose();
      return;
    }
    setStartBusy(true);
    try {
      const res = await api.startStack();
      if (!res.ok) {
        pushToast("error", res.message || "Не удалось запустить Tako");
        return;
      }
      await refreshStatus();
      pushToast("info", res.message || "Tako запущен");
      finishAndClose();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось запустить Tako");
    } finally {
      setStartBusy(false);
    }
  };

  const subAddedOk = Boolean(subResult?.ok);
  const progressAccent = selectedMode === "dpi_only" ? "emerald" : "blue";
  const barActiveClass = selectedMode === "dpi_only" ? "bg-emerald-500" : "bg-blue-500";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-title"
    >
      <div className="w-full max-w-xl overflow-hidden rounded-xl border border-strong bg-surface shadow-2xl animate-fade-slide-in">
        <ProgressBar active={busyAny} color={progressAccent} />

        {/* Header: progress & Skip */}
        <div className="flex items-center justify-between gap-4 border-b border-subtle px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-3">
            <span className="shrink-0 font-mono text-[11px] text-secondary tabular-nums">
              Шаг {stepIndex + 1} из {totalSteps}
            </span>
            <div className="flex items-center gap-1.5" aria-hidden="true">
              {steps.map((s, idx) => (
                <span
                  key={s}
                  className={`h-1.5 w-8 rounded-full transition-colors duration-150 ${
                    idx <= stepIndex ? barActiveClass : "bg-elevated"
                  }`}
                />
              ))}
            </div>
          </div>
          <button
            type="button"
            disabled={modeBusy || startBusy}
            onClick={finishAndClose}
            className="shrink-0 rounded-md px-2 py-1 text-xs text-muted transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
          >
            Пропустить
          </button>
        </div>

        {/* Body */}
        <div className="p-5">
          {step === "mode" && (
            <div className="space-y-5">
              <div className="flex items-center gap-3.5">
                <BrandMark variant="icon" size={40} />
                <div className="min-w-0">
                  <h2
                    id="onboarding-title"
                    className="text-lg font-semibold tracking-tight text-primary"
                  >
                    Настройка Tako
                  </h2>
                  <p className="text-xs text-secondary">
                    Выберите режим работы. Его можно сменить в любой момент на главной.
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setSelectedMode("hybrid")}
                  className={`flex flex-col justify-between gap-3 rounded-xl border p-4 text-left transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45 ${
                    selectedMode === "hybrid"
                      ? "border-blue-500/50 bg-blue-500/[0.08]"
                      : "border-subtle bg-canvas hover:border-strong hover:bg-hover/60"
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-blue-500/25 bg-blue-500/10 text-blue-300">
                        <Globe className="h-4 w-4" />
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span className="rounded-md border border-blue-500/25 bg-blue-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-blue-300">
                          Рекомендуется
                        </span>
                        {selectedMode === "hybrid" && (
                          <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-blue-500 text-white">
                            <Check className="h-2.5 w-2.5" />
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="text-sm font-medium text-primary">Гибрид (DPI + VPN)</div>
                    <p className="text-xs leading-relaxed text-secondary">
                      Локальные сайты и игры идут напрямую, YouTube и Discord через DPI, а сайты с блокировкой по IP и нейросети через единый VPN со Sticky IP.
                    </p>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setSelectedMode("dpi_only")}
                  className={`flex flex-col justify-between gap-3 rounded-xl border p-4 text-left transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/45 ${
                    selectedMode === "dpi_only"
                      ? "border-emerald-500/50 bg-emerald-500/[0.08]"
                      : "border-subtle bg-canvas hover:border-strong hover:bg-hover/60"
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-300">
                        <ShieldCheck className="h-4 w-4" />
                      </span>
                      {selectedMode === "dpi_only" && (
                        <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-emerald-500 text-zinc-950">
                          <Check className="h-2.5 w-2.5" />
                        </span>
                      )}
                    </div>
                    <div className="text-sm font-medium text-primary">
                      Без VPN (DPI + SmartDNS)
                    </div>
                    <p className="text-xs leading-relaxed text-secondary">
                      Обходит фильтрацию через winws2 и открывает часть геосервисов через SmartDNS. Подписка VPN не нужна.
                    </p>
                  </div>
                </button>
              </div>

              {isRunning && selectedMode !== status?.stack_mode && (
                <div className="flex items-center gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                  <span>Защита сейчас работает. Остановите её, чтобы сменить режим.</span>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  disabled={modeBusy || (isRunning && selectedMode !== status?.stack_mode)}
                  onClick={() => void handleConfirmMode()}
                  className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-blue-600 px-4 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                >
                  {modeBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <span>Далее</span>
                  )}
                  {!modeBusy && <ArrowRight className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>
          )}

          {step === "vpn" && (
            <div className="space-y-5">
              <div className="space-y-1">
                <h2
                  id="onboarding-title"
                  className="text-lg font-semibold tracking-tight text-primary"
                >
                  Подписка VPN
                </h2>
                <p className="text-xs text-secondary">
                  Нужна для сайтов с блокировкой по IP и нейросетей. Подойдёт ссылка подписки (Happ, Amnezia, Sing-box) или отдельный ключ VLESS.
                </p>
              </div>

              {existingSubsCount > 0 && !subResult && (
                <div className="rounded-lg border border-subtle bg-canvas px-3 py-2 text-xs text-secondary tabular-nums">
                  Уже подключено подписок: <strong className="text-primary">{existingSubsCount}</strong>
                  {existingNodesCount > 0 ? ` · серверов: ${existingNodesCount}` : ""}
                </div>
              )}

              <form onSubmit={handleAddSub} className="space-y-3">
                <input
                  type="text"
                  value={subUrl}
                  onChange={(e) => setSubUrl(e.target.value)}
                  placeholder="vless://... или https://..."
                  autoFocus
                  className="h-10 w-full rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="submit"
                    disabled={subBusy || !subUrl.trim()}
                    className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-blue-600 px-4 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                  >
                    {subBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    <span>{subBusy ? "Добавляем..." : "Добавить и проверить"}</span>
                  </button>
                </div>
              </form>

              {subResult && (
                <div
                  className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${
                    subResult.ok
                      ? "border-emerald-500/25 bg-emerald-500/10 text-primary"
                      : "border-rose-500/25 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  {subResult.ok ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <span className="leading-relaxed">{subResult.text}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setStep("mode")}
                  className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Назад</span>
                </button>

                {subAddedOk ? (
                  <button
                    type="button"
                    onClick={() => setStep("ready")}
                    className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-blue-600 px-4 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500"
                  >
                    <span>Далее</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => setStep("ready")}
                    className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3.5 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    <span>Добавить позже</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {step === "ready" && (
            <div className="space-y-5">
              <div className="flex items-center gap-3.5">
                <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/25 bg-emerald-500/10 text-emerald-400">
                  <CheckCircle2 className="h-5 w-5" />
                </span>
                <div className="min-w-0">
                  <h2
                    id="onboarding-title"
                    className="text-lg font-semibold tracking-tight text-primary"
                  >
                    Готово к запуску
                  </h2>
                  <p className="text-xs text-secondary">
                    После нажатия «Запустить Tako» включатся службы обхода и маршрутизации.
                  </p>
                </div>
              </div>

              <div className="divide-y divide-subtle rounded-xl border border-subtle bg-canvas text-xs">
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <span className="text-muted">Режим</span>
                  <span
                    className={`rounded-md border px-2 py-0.5 font-medium ${
                      selectedMode === "hybrid"
                        ? "border-blue-500/25 bg-blue-500/10 text-blue-300"
                        : "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                    }`}
                  >
                    {selectedMode === "hybrid" ? "Гибрид (DPI + VPN)" : "Без VPN (DPI + SmartDNS)"}
                  </span>
                </div>

                {selectedMode === "hybrid" ? (
                  <div className="flex items-center justify-between gap-3 px-4 py-3">
                    <span className="text-muted">Подписка VPN</span>
                    {subResult?.ok ? (
                      <span className="font-medium text-emerald-400 tabular-nums">
                        Добавлена · {subResult.count} {pluralServers(subResult.count)}
                      </span>
                    ) : existingSubsCount > 0 ? (
                      <span className="font-medium text-emerald-400 tabular-nums">
                        Подключена ({existingSubsCount})
                      </span>
                    ) : (
                      <span className="text-amber-300">Не добавлена, можно указать позже во вкладке VPN</span>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center justify-between gap-3 px-4 py-3">
                    <span className="text-muted">Обход блокировок</span>
                    <span className="font-medium text-primary">DPI + SmartDNS</span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  disabled={startBusy}
                  onClick={() => setStep(selectedMode === "hybrid" ? "vpn" : "mode")}
                  className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Назад</span>
                </button>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={startBusy}
                    onClick={finishAndClose}
                    className="inline-flex h-9 items-center rounded-lg border border-subtle bg-elevated px-3.5 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
                  >
                    Открыть без запуска
                  </button>
                  <button
                    type="button"
                    disabled={startBusy}
                    onClick={() => void handleStartAndFinish()}
                    className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-emerald-600 px-4 text-xs font-medium text-white transition-colors duration-150 hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {startBusy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Power className="h-3.5 w-3.5" />
                    )}
                    <span>{isRunning ? "Готово" : "Запустить Tako"}</span>
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
