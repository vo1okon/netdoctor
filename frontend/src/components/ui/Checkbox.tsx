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
      className={`inline-flex items-center gap-2 text-xs text-zinc-300 select-none transition-opacity disabled:cursor-not-allowed disabled:opacity-50 ${
        disabled ? "" : "cursor-pointer hover:text-zinc-100"
      }`}
    >
      <span
        className={`inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-all duration-150 ease-out ${
          checked
            ? "border-[#10B981] bg-[#10B981]/20 text-[#10B981]"
            : "border-[#27272A] bg-[#09090B] text-transparent hover:border-zinc-500"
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
