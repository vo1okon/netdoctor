import { AlertTriangle, CheckCircle2, X, XCircle } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
      {toasts.map((t) => {
        const Icon =
          t.level === "error" ? XCircle : t.level === "warn" ? AlertTriangle : CheckCircle2;
        const accent =
          t.level === "error"
            ? "text-[#EF4444]"
            : t.level === "warn"
              ? "text-amber-400"
              : "text-[#10B981]";
        return (
          <div
            key={t.id}
            className="pointer-events-auto flex items-start gap-2.5 rounded-lg border border-[#27272A] bg-[#111114] px-3.5 py-2.5 text-sm text-zinc-100 shadow-lg"
          >
            <Icon className={`h-4 w-4 shrink-0 mt-0.5 ${accent}`} />
            <span className="flex-1 leading-snug">{t.message}</span>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="text-zinc-500 hover:text-zinc-300 transition-colors"
              aria-label="Закрыть уведомление"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
