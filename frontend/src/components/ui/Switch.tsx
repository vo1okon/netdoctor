import { useId } from "react";

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  disabledReason?: string;
  label?: string;
  ariaLabel?: string;
  accent?: "emerald" | "purple" | "blue";
  size?: "sm" | "md";
}

const ACCENT_BG: Record<NonNullable<SwitchProps["accent"]>, string> = {
  emerald: "bg-emerald-500/90 border-transparent",
  purple: "bg-violet-500/85 border-transparent",
  blue: "bg-blue-500/90 border-transparent",
};

export function Switch({
  checked,
  onChange,
  disabled = false,
  disabledReason,
  label,
  ariaLabel,
  accent = "emerald",
  size = "md",
}: SwitchProps) {
  const labelId = useId();
  const trackSize = size === "sm" ? "h-4 w-7" : "h-5 w-9";
  const thumbSize = size === "sm" ? "h-3 w-3" : "h-3.5 w-3.5";
  const thumbShift = size === "sm" ? "translate-x-3" : "translate-x-4";

  const button = (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-labelledby={label ? labelId : undefined}
      aria-label={!label ? ariaLabel : undefined}
      disabled={disabled}
      title={disabled && disabledReason ? disabledReason : undefined}
      onClick={(e) => {
        e.stopPropagation();
        if (!disabled) onChange(!checked);
      }}
      className={`relative inline-flex shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/50 disabled:cursor-not-allowed disabled:opacity-50 ${trackSize} ${
        checked ? ACCENT_BG[accent] : "border-strong bg-elevated hover:border-zinc-500/80"
      }`}
    >
      <span
        className={`pointer-events-none inline-block rounded-full bg-white shadow-sm transition-transform duration-150 ease-[cubic-bezier(0.2,0.9,0.3,1)] ${thumbSize} ${
          checked ? thumbShift : "translate-x-0.5"
        }`}
      />
    </button>
  );

  if (!label) return button;

  return (
    <span
      title={disabled && disabledReason ? disabledReason : undefined}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
      className={`inline-flex items-center gap-2 text-xs text-secondary select-none ${
        disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer hover:text-primary transition-colors duration-150"
      }`}
    >
      {button}
      <span id={labelId} className="whitespace-nowrap">{label}</span>
    </span>
  );
}
