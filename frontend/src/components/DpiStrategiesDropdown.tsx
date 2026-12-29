import { useState } from "react";
import { ChevronDown, ChevronRight, Loader2, SlidersHorizontal } from "lucide-react";
import { api } from "../api/client";
import { useAppState } from "../context/AppStateContext";
import type { DpiStrategiesInfo, DpiStrategyFamily } from "../types";

interface DpiStrategiesDropdownProps {
  info: DpiStrategiesInfo | null | undefined;
  onUpdated?: (next: DpiStrategiesInfo) => void;
  defaultOpen?: boolean;
}

const FAMILY_ROWS: Array<{ family: DpiStrategyFamily; label: string; hint: string }> = [
  { family: "video", label: "YouTube (видео)", hint: "googlevideo.com, youtube.com, ytimg.com" },
  { family: "discord", label: "Discord", hint: "discord.com, discord.gg, media" },
  { family: "cloudflare", label: "Cloudflare / сайты", hint: "cloudflare.com и сайты за CF" },
  { family: "general", label: "По умолчанию (слот 1)", hint: "Базовая стратегия для остальных сайтов" },
];

export function DpiStrategiesDropdown({
  info,
  onUpdated,
  defaultOpen = false,
}: DpiStrategiesDropdownProps) {
  const { pushToast, refreshStatus } = useAppState();
  const [open, setOpen] = useState(defaultOpen);
  const [busyFamily, setBusyFamily] = useState<DpiStrategyFamily | null>(null);

  if (!info || info.available.length === 0) {
    return null;
  }

  const activeCount = FAMILY_ROWS.filter((r) => Boolean(info.by_family[r.family])).length;
  const summaryStrategy = info.by_family.general || info.default_strategy || info.by_family.video || "";

  const handleChange = async (family: DpiStrategyFamily, strategyId: string) => {
    if (!strategyId || info.by_family[family] === strategyId) return;
    setBusyFamily(family);
    try {
      const next = await api.patchDpiStrategy(family, strategyId);
      onUpdated?.(next);
      await refreshStatus();
      const rowLabel = FAMILY_ROWS.find((r) => r.family === family)?.label ?? family;
      pushToast("info", `${rowLabel}: ${strategyId}`);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сменить стратегию DPI");
    } finally {
      setBusyFamily(null);
    }
  };

  return (
    <section className="overflow-hidden rounded-xl border border-subtle bg-surface">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors duration-150 hover:bg-hover/60"
        aria-expanded={open}
      >
        <span className="flex min-w-0 items-center gap-2 text-xs font-medium text-primary">
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-muted" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-muted" />
          )}
          <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span className="truncate">Подобранные стратегии DPI</span>
          <span className="rounded-md border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-secondary tabular-nums">
            {activeCount}/{FAMILY_ROWS.length}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-2">
          {summaryStrategy && !open && (
            <span className="hidden max-w-[220px] truncate rounded-md border border-emerald-500/20 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300 sm:inline">
              {summaryStrategy}
            </span>
          )}
          <span className="text-[11px] text-muted">{open ? "Свернуть" : "Развернуть"}</span>
        </span>
      </button>

      {open && (
        <div className="divide-y divide-subtle border-t border-subtle">
          {FAMILY_ROWS.map(({ family, label, hint }) => {
            const current = info.by_family[family] || info.default_strategy || "";
            const isBusy = busyFamily === family;
            const hasCurrentInPool = info.available.some((opt) => opt.id === current);
            return (
              <div
                key={family}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-primary">{label}</span>
                    {current && (
                      <span className="truncate rounded border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                        {current}
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-muted">{hint}</div>
                </div>

                <div className="flex items-center gap-2">
                  {isBusy && <Loader2 className="h-3.5 w-3.5 animate-spin text-muted" />}
                  <select
                    value={current}
                    disabled={isBusy || busyFamily !== null}
                    onChange={(e) => void handleChange(family, e.target.value)}
                    aria-label={`Стратегия DPI: ${label}`}
                    className="h-8 max-w-[280px] rounded-lg border border-subtle bg-canvas px-2.5 font-mono text-[11px] text-primary transition-colors duration-150 focus-visible:border-emerald-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 disabled:opacity-50"
                  >
                    {!hasCurrentInPool && current && (
                      <option value={current}>{current}</option>
                    )}
                    {info.available.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {opt.id}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
