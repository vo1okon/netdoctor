import { AlertTriangle, CheckCircle2, X, XCircle } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex max-w-sm flex-col gap-2 pointer-events-none">
      {toasts.map((t) => {
        const Icon =
          t.level === "error" ? XCircle : t.level === "warn" ? AlertTriangle : CheckCircle2;
        const accent =
          t.level === "error"
            ? "text-rose-400"
            : t.level === "warn"
              ? "text-amber-400"
              : "text-emerald-400";
        return (
          <div
            key={t.id}
            className="pointer-events-auto flex items-start gap-2.5 rounded-xl border border-strong bg-elevated px-3.5 py-2.5 text-sm text-primary shadow-xl"
          >
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${accent}`} />
            <span className="flex-1 leading-snug">{t.message}</span>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="rounded-md p-0.5 text-muted transition-colors duration-150 hover:bg-hover hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45"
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
