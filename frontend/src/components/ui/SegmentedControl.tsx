import { useLayoutEffect, useRef, useState } from "react";

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
  activeClass?: string;
  disabled?: boolean;
}

interface SegmentedControlProps<T extends string> {
  value: T;
  options: Array<SegmentOption<T>>;
  onChange: (value: T) => void;
  disabled?: boolean;
  disabledReason?: string;
  size?: "sm" | "md";
  className?: string;
}

function splitActiveClasses(cls: string): { pillClass: string; textClass: string } {
  const tokens = cls.split(/\s+/).filter(Boolean);
  const textTokens: string[] = [];
  const pillTokens: string[] = [];
  for (const tok of tokens) {
    if (tok.startsWith("text-")) {
      textTokens.push(tok);
    } else {
      pillTokens.push(tok);
    }
  }
  return {
    pillClass: pillTokens.join(" ") || "bg-zinc-700/70 shadow-sm",
    textClass: textTokens.join(" ") || "text-zinc-100",
  };
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  disabled = false,
  disabledReason,
  size = "sm",
  className = "",
}: SegmentedControlProps<T>) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [indicator, setIndicator] = useState<{ left: number; width: number; ready: boolean }>({
    left: 0,
    width: 0,
    ready: false,
  });

  const pad = size === "sm" ? "px-2.5 py-1 text-xs" : "px-3 py-1.5 text-xs";
  const activeOpt = options.find((o) => o.value === value);
  const { pillClass, textClass } = splitActiveClasses(
    activeOpt?.activeClass ?? "bg-zinc-700/70 text-zinc-100 shadow-sm"
  );

  useLayoutEffect(() => {
    const measure = () => {
      const btn = btnRefs.current[value];
      if (!btn) {
        setIndicator((prev) => (prev.width === 0 ? prev : { left: 0, width: 0, ready: false }));
        return;
      }
      const nextLeft = btn.offsetLeft;
      const nextWidth = btn.offsetWidth;
      setIndicator((prev) => {
        if (prev.ready && prev.left === nextLeft && prev.width === nextWidth) return prev;
        return { left: nextLeft, width: nextWidth, ready: true };
      });
    };

    measure();
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(container);
    return () => ro.disconnect();
  }, [value, options.length, size]);

  return (
    <div
      ref={containerRef}
      role="group"
      title={disabled && disabledReason ? disabledReason : undefined}
      className={`relative inline-flex items-center gap-0.5 rounded-md border border-[#27272A] bg-[#09090B] p-0.5 ${
        disabled ? "opacity-50 cursor-not-allowed" : ""
      } ${className}`}
    >
      {indicator.width > 0 && (
        <span
          aria-hidden="true"
          style={{
            transform: `translateX(${indicator.left}px)`,
            width: `${indicator.width}px`,
          }}
          className={`pointer-events-none absolute top-0.5 bottom-0.5 left-0 rounded will-change-transform ${
            indicator.ready
              ? "transition-[transform,width] duration-[150ms] ease-[cubic-bezier(0.2,0.9,0.3,1)]"
              : ""
          } ${pillClass}`}
        />
      )}
      {options.map((opt) => {
        const active = opt.value === value;
        const isDisabled = disabled || Boolean(opt.disabled);
        return (
          <button
            key={opt.value}
            ref={(el) => {
              btnRefs.current[opt.value] = el;
            }}
            type="button"
            disabled={isDisabled}
            onClick={() => {
              if (!active) onChange(opt.value);
            }}
            className={`relative z-10 rounded font-medium transition-colors duration-[150ms] ease-[cubic-bezier(0.2,0.9,0.3,1)] disabled:cursor-not-allowed ${pad} ${
              active ? textClass : "text-zinc-400 hover:text-zinc-200"
            } ${!disabled && opt.disabled ? "opacity-50" : ""}`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
