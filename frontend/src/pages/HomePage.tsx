import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Power,
  Search,
  Wrench,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import type {
  DiagnosticCheckResponse,
  DomainFixResponse,
  NavTab,
  StackMode,
  StatusResponse,
  ToastMessage,
} from "../types";

interface HomePageProps {
  status: StatusResponse | null;
  onRefreshStatus: () => Promise<void>;
  onNavigate: (tab: NavTab) => void;
  onToast: (level: ToastMessage["level"], message: string) => void;
}

const LAYER_META: Record<string, { label: string; color: string }> = {
  dpi: { label: "DPI", color: "#10B981" },
  vpn: { label: "VPN", color: "#3B82F6" },
  ai: { label: "AI", color: "#A855F7" },
  dns: { label: "DNS", color: "#10B981" },
  direct: { label: "Direct", color: "#71717A" },
};

export function HomePage({ status, onRefreshStatus, onNavigate, onToast }: HomePageProps) {
  const [toggleBusy, setToggleBusy] = useState(false);
  const [modeBusy, setModeBusy] = useState(false);
  const [domainInput, setDomainInput] = useState("");
  const [fixBusy, setFixBusy] = useState(false);
  const [fixResult, setFixResult] = useState<DomainFixResponse | null>(null);
  const [checkBusy, setCheckBusy] = useState(false);
  const [checkResult, setCheckResult] = useState<DiagnosticCheckResponse | null>(null);

  const isRunning = Boolean(status?.running);
  const stackMode: StackMode = status?.stack_mode ?? "hybrid";
  const hasSubs = (status?.counts.subscriptions ?? 0) > 0 || (status?.counts.vpn_nodes ?? 0) > 0;
  const activeNode = status?.active_main_node;

  const handleToggleStack = async () => {
    setToggleBusy(true);
    try {
      if (isRunning) {
        await api.stopStack();
      } else {
        await api.startStack();
      }
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка переключения защиты");
    } finally {
      setToggleBusy(false);
    }
  };

  const handleModeChange = async (mode: StackMode) => {
    if (mode === stackMode || modeBusy) return;
    setModeBusy(true);
    try {
      await api.setStackMode(mode);
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка смены режима");
    } finally {
      setModeBusy(false);
    }
  };

  const handleFixDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = domainInput.trim();
    if (!clean) return;
    setFixBusy(true);
    setFixResult(null);
    try {
      const res = await api.fixDomain(clean);
      setFixResult(res);
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка диагностики домена");
    } finally {
      setFixBusy(false);
    }
  };

  const handleQuickCheck = async () => {
    setCheckBusy(true);
    try {
      const res = await api.runDiagnosticsCheck();
      setCheckResult(res);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Не удалось проверить связь");
    } finally {
      setCheckBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-100">Главная</h1>
          <p className="text-sm text-zinc-500">
            Управление обходом блокировок и быстрая проверка доступности
          </p>
        </div>
        {status && !status.admin && (
          <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" />
            Без прав Администратора
          </span>
        )}
      </div>

      {/* Main controller card */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={handleToggleStack}
              disabled={toggleBusy}
              className={`inline-flex h-12 min-w-[136px] items-center justify-center gap-2 rounded-lg border px-5 text-sm font-medium transition-colors disabled:opacity-60 ${
                isRunning
                  ? "border-[#10B981]/50 bg-[#10B981]/15 text-[#10B981] hover:bg-[#10B981]/20"
                  : "border-[#27272A] bg-[#18181B] text-zinc-100 hover:bg-zinc-800"
              }`}
            >
              {toggleBusy ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Power className="h-4 w-4" />
              )}
              <span>{isRunning ? "Выключить" : "Включить"}</span>
            </button>

            <div>
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    isRunning ? "bg-[#10B981]" : "bg-[#71717A]"
                  }`}
                />
                <span className="text-base font-medium text-zinc-100">
                  {isRunning ? "Защита активна" : "Защита остановлена"}
                </span>
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-zinc-400">
                {status?.direct_country && (
                  <span className="font-mono">
                    Регион: <strong className="text-zinc-200">{status.direct_country}</strong>
                  </span>
                )}
                {status?.network_isp && <span className="truncate max-w-[200px]">{status.network_isp}</span>}
                <span className="font-mono tabular-nums">
                  {status?.counts.domains ?? 0} сайтов · {status?.counts.apps ?? 0} программ
                </span>
              </div>
            </div>
          </div>

          {/* Segmented stack mode */}
          <div className="inline-flex rounded-md border border-[#27272A] bg-[#09090B] p-0.5">
            <button
              type="button"
              disabled={modeBusy}
              onClick={() => handleModeChange("hybrid")}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                stackMode === "hybrid"
                  ? "bg-[#3B82F6]/20 text-[#60A5FA]"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              С VPN
            </button>
            <button
              type="button"
              disabled={modeBusy}
              onClick={() => handleModeChange("dpi_only")}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                stackMode === "dpi_only"
                  ? "bg-[#10B981]/20 text-[#34D399]"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Без VPN
            </button>
          </div>
        </div>

        {/* Active node status or hint */}
        {stackMode === "hybrid" && !hasSubs ? (
          <div className="flex items-center justify-between gap-3 rounded-md border border-[#3B82F6]/25 bg-[#3B82F6]/10 px-3.5 py-2.5 text-xs text-zinc-200">
            <span>Подписка VPN не добавлена. Добавьте ссылку, чтобы включить гибридный режим.</span>
            <button
              type="button"
              onClick={() => onNavigate("vpn")}
              className="inline-flex shrink-0 items-center gap-1 font-medium text-[#60A5FA] hover:text-blue-300"
            >
              Перейти в VPN
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 border-t border-[#27272A] pt-3.5 sm:grid-cols-3 text-xs">
            <div>
              <div className="text-zinc-500">Активная нода</div>
              <div className="mt-1 flex items-center gap-2 font-mono text-zinc-200">
                {stackMode === "dpi_only" ? (
                  <span className="text-[#10B981]">Только DPI</span>
                ) : activeNode ? (
                  <>
                    <span className="truncate text-[#3B82F6]">
                      {activeNode.display_name || activeNode.tag}
                    </span>
                    {activeNode.region && activeNode.region !== "other" && (
                      <span className="rounded bg-[#18181B] px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                        {activeNode.region}
                      </span>
                    )}
                  </>
                ) : (
                  <span className="text-zinc-500">Автовыбор</span>
                )}
              </div>
            </div>
            <div>
              <div className="text-zinc-500">Задержка</div>
              <div className="mt-1 font-mono text-zinc-200 tabular-nums">
                {stackMode === "hybrid" && activeNode?.ping_ms != null
                  ? `${Math.round(activeNode.ping_ms)} ms`
                  : "—"}
              </div>
            </div>
            <div>
              <div className="text-zinc-500">Сокеты</div>
              <div className="mt-1 font-mono text-zinc-200 tabular-nums">
                {status?.counts.live_sockets ?? 0}
              </div>
            </div>
          </div>
        )}

        {status?.dns_alert && (
          <div className="flex items-start gap-2 rounded-md border border-[#EF4444]/30 bg-[#EF4444]/10 px-3 py-2 text-xs text-red-300">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-[#EF4444]" />
            <span>{status.dns_alert}</span>
          </div>
        )}
      </section>

      {/* Domain fixer */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Wrench className="h-4 w-4 text-zinc-400" />
          <h2 className="text-sm font-medium text-zinc-100">Не открывается сайт?</h2>
        </div>
        <form onSubmit={handleFixDomain} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="example.com или youtube.com"
              className="w-full rounded-md border border-[#27272A] bg-[#09090B] py-2 pl-9 pr-3 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={fixBusy || !domainInput.trim()}
            className="inline-flex items-center gap-2 rounded-md border border-[#27272A] bg-[#18181B] px-4 py-2 text-sm font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
          >
            {fixBusy && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>Починить</span>
          </button>
        </form>

        {fixResult && (
          <div
            className={`flex items-start gap-2.5 rounded-md border px-3.5 py-2.5 text-sm ${
              fixResult.ok
                ? "border-[#10B981]/30 bg-[#10B981]/10 text-zinc-100"
                : "border-[#EF4444]/30 bg-[#EF4444]/10 text-red-200"
            }`}
          >
            {fixResult.ok ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-[#10B981]" />
            ) : (
              <XCircle className="h-4 w-4 shrink-0 mt-0.5 text-[#EF4444]" />
            )}
            <div className="space-y-0.5">
              <div className="font-mono text-xs text-zinc-300">{fixResult.domain}</div>
              <div className="text-sm">{fixResult.detail}</div>
              {fixResult.latency_ms !== null && (
                <div className="font-mono text-xs text-zinc-400 tabular-nums">
                  Время ответа: {Math.round(fixResult.latency_ms)} ms
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Quick connectivity check */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-zinc-400" />
            <h2 className="text-sm font-medium text-zinc-100">Проверка доступности</h2>
          </div>
          <button
            type="button"
            onClick={handleQuickCheck}
            disabled={checkBusy}
            className="inline-flex items-center gap-2 rounded-md border border-[#27272A] bg-[#18181B] px-3.5 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
          >
            {checkBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>Проверить связь</span>
          </button>
        </div>

        {checkResult ? (
          <div className="space-y-2.5">
            <div className="text-xs text-zinc-400 tabular-nums">
              Доступно {checkResult.passed} из {checkResult.total} ({checkResult.success_rate}%)
            </div>
            <div className="flex flex-wrap gap-2">
              {checkResult.results.map((item) => {
                const layer = LAYER_META[item.layer] ?? {
                  label: item.layer || "—",
                  color: "#71717A",
                };
                return (
                  <div
                    key={item.domain}
                    className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs ${
                      item.ok
                        ? "border-[#27272A] bg-[#18181B] text-zinc-100"
                        : "border-[#EF4444]/40 bg-[#EF4444]/10 text-red-200"
                    }`}
                  >
                    <span
                      className="h-1.5 w-1.5 rounded-full"
                      style={{ backgroundColor: item.ok ? "#10B981" : "#EF4444" }}
                    />
                    <span>{item.label || item.domain}</span>
                    {item.layer && (
                      <span
                        className="font-mono text-[10px] uppercase"
                        style={{ color: layer.color }}
                      >
                        {layer.label}
                      </span>
                    )}
                    {item.latency_ms !== null && (
                      <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
                        {Math.round(item.latency_ms)}ms
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          <p className="text-xs text-zinc-500">
            Нажмите «Проверить связь», чтобы протестировать ключевые сервисы (YouTube, Discord, Spotify, AI).
          </p>
        )}
      </section>
    </div>
  );
}
