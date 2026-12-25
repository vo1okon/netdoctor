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
  size?: "sm" | "md";
  className?: string;
}

export function SegmentedControl<T extends string>({
  value,
  options,
  onChange,
  disabled = false,
  size = "sm",
  className = "",
}: SegmentedControlProps<T>) {
  const pad = size === "sm" ? "px-2.5 py-1 text-xs" : "px-3 py-1.5 text-xs";
  return (
    <div
      role="group"
      className={`inline-flex items-center gap-0.5 rounded-md border border-[#27272A] bg-[#09090B] p-0.5 ${className}`}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        const isDisabled = disabled || Boolean(opt.disabled);
        const activeStyle = opt.activeClass ?? "bg-zinc-700/70 text-zinc-100 shadow-sm";
        return (
          <button
            key={opt.value}
            type="button"
            disabled={isDisabled}
            onClick={() => {
              if (!active) onChange(opt.value);
            }}
            className={`rounded font-medium transition-all duration-150 ease-out active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50 ${pad} ${
              active ? activeStyle : "text-zinc-400 hover:bg-[#18181B] hover:text-zinc-200"
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
