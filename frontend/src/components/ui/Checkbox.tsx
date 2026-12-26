import { Check } from "lucide-react";

interface CheckboxProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  label?: string;
}

export function Checkbox({ checked, onChange, disabled = false, label }: CheckboxProps) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`inline-flex items-center gap-2 text-xs text-secondary select-none transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45 rounded disabled:cursor-not-allowed disabled:opacity-50 ${
        disabled ? "" : "cursor-pointer hover:text-primary"
      }`}
    >
      <span
        className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors duration-150 ${
          checked
            ? "border-emerald-500/70 bg-emerald-500/15 text-emerald-300"
            : "border-strong bg-canvas text-transparent hover:border-zinc-500"
        }`}
      >
        <Check
          className={`h-3 w-3 transition-transform duration-150 ease-out ${
            checked ? "scale-100 opacity-100" : "scale-75 opacity-0"
          }`}
        />
      </span>
      {label && <span>{label}</span>}
    </button>
  );
}
