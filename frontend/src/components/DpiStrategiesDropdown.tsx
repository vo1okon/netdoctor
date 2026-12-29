import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, ChevronRight, Loader2, SlidersHorizontal } from "lucide-react";
import { api } from "../api/client";
import { useAppState } from "../context/AppStateContext";
import type { DpiStrategiesInfo, DpiStrategyFamily } from "../types";

export const DPI_FAMILY_ROWS: Array<{ family: DpiStrategyFamily; label: string; hint: string }> = [
  { family: "video", label: "Видео и потоки", hint: "YouTube / GGC" },
  { family: "discord", label: "Чаты и голос", hint: "Discord" },
  { family: "cloudflare", label: "Зарубежные сайты (CDN)", hint: "Cloudflare и др." },
  { family: "general", label: "По умолчанию", hint: "остальные сайты" },
];

interface DpiStrategyListboxProps {
  value: string;
  options: Array<{ id: string }>;
  disabled?: boolean;
  ariaLabel: string;
  onChange: (strategyId: string) => void;
}

export function DpiStrategyListbox({
  value,
  options,
  disabled = false,
  ariaLabel,
  onChange,
}: DpiStrategyListboxProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onMouseDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const hasCurrentInPool = options.some((opt) => opt.id === value);
  const displayOptions =
    !hasCurrentInPool && value ? [{ id: value }, ...options] : options;

  return (
    <div ref={rootRef} className="relative w-[196px] shrink-0">
      <button
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        title={value || "По умолчанию"}
        disabled={disabled}
        onClick={() => setOpen((v) => !v)}
        className="flex h-8 w-full items-center justify-between gap-2 rounded-lg border border-subtle bg-canvas px-2.5 font-mono text-[11px] text-primary transition-colors duration-150 hover:bg-hover/60 focus-visible:border-emerald-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <span className="truncate">{value || "По умолчанию"}</span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-muted transition-transform duration-150 ${
            open ? "rotate-180" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-label={ariaLabel}
          className="absolute right-0 z-40 mt-1 max-h-56 w-max min-w-full max-w-[300px] overflow-y-auto rounded-lg border border-strong bg-elevated py-1 shadow-xl"
        >
          {displayOptions.map((opt) => {
            const active = opt.id === value;
            return (
              <button
                key={opt.id}
                type="button"
                role="option"
                aria-selected={active}
                onClick={() => {
                  setOpen(false);
                  if (!active) onChange(opt.id);
                }}
                className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left font-mono text-[11px] transition-colors duration-150 hover:bg-hover ${
                  active ? "font-medium text-primary" : "text-secondary"
                }`}
              >
                <span className="truncate">{opt.id}</span>
                {active && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface DpiStrategiesListProps {
  info: DpiStrategiesInfo | null | undefined;
  readOnly?: boolean;
  compact?: boolean;
  onUpdated?: (next: DpiStrategiesInfo) => void;
}

export function DpiStrategiesList({
  info,
  readOnly = false,
  compact = false,
  onUpdated,
}: DpiStrategiesListProps) {
  const { pushToast, refreshStatus } = useAppState();
  const [busyFamily, setBusyFamily] = useState<DpiStrategyFamily | null>(null);

  if (!info || info.available.length === 0) {
    return null;
  }

  const handleChange = async (family: DpiStrategyFamily, strategyId: string) => {
    if (!strategyId || info.by_family[family] === strategyId) return;
    setBusyFamily(family);
    try {
      const next = await api.patchDpiStrategy(family, strategyId);
      onUpdated?.(next);
      await refreshStatus();
      const rowLabel = DPI_FAMILY_ROWS.find((r) => r.family === family)?.label ?? family;
      pushToast("info", `${rowLabel}: ${strategyId}`);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сменить стратегию DPI");
    } finally {
      setBusyFamily(null);
    }
  };

  return (
    <div className="divide-y divide-subtle">
      {DPI_FAMILY_ROWS.map(({ family, label, hint }) => {
        const current = info.by_family[family] || info.default_strategy || "";
        const isBusy = busyFamily === family;
        return (
          <div
            key={family}
            className={`grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 ${
              compact ? "px-3.5 py-2" : "px-4 py-2.5"
            }`}
          >
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-primary">{label}</div>
              <div className="truncate text-[11px] text-muted">{hint}</div>
            </div>

            {readOnly ? (
              <span
                title={current || "Авто"}
                className="max-w-[196px] justify-self-end truncate rounded-md bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
              >
                {current || "Авто"}
              </span>
            ) : (
              <div className="flex shrink-0 items-center justify-end gap-2">
                {isBusy && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-muted" />}
                <DpiStrategyListbox
                  value={current}
                  options={info.available}
                  disabled={isBusy || busyFamily !== null}
                  ariaLabel={`Стратегия DPI: ${label}`}
                  onChange={(strategyId) => void handleChange(family, strategyId)}
                />
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

interface DpiStrategiesDropdownProps {
  info: DpiStrategiesInfo | null | undefined;
  onUpdated?: (next: DpiStrategiesInfo) => void;
  defaultOpen?: boolean;
}

export function DpiStrategiesDropdown({
  info,
  onUpdated,
  defaultOpen = false,
}: DpiStrategiesDropdownProps) {
  const [open, setOpen] = useState(defaultOpen);

  if (!info || info.available.length === 0) {
    return null;
  }

  const activeCount = DPI_FAMILY_ROWS.filter((r) => Boolean(info.by_family[r.family])).length;
  const summaryStrategy = info.by_family.general || info.default_strategy || info.by_family.video || "";

  return (
    <section className="rounded-xl border border-subtle bg-surface">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 rounded-xl px-4 py-2.5 text-left transition-colors duration-150 hover:bg-hover/60"
        aria-expanded={open}
      >
        <span className="flex min-w-0 items-center gap-2 text-xs font-medium text-primary">
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-muted" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-muted" />
          )}
          <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span className="truncate">Профили DPI</span>
          <span className="rounded-md border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-secondary tabular-nums">
            {activeCount}/{DPI_FAMILY_ROWS.length}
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
        <div className="border-t border-subtle">
          <DpiStrategiesList info={info} onUpdated={onUpdated} />
        </div>
      )}
    </section>
  );
}
