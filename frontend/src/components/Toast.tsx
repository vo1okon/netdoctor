import { useState } from "react";
import { AlertTriangle, Check, CheckCircle2, Copy, X, XCircle } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

function ToastItem({ t, onDismiss }: { t: ToastMessage; onDismiss: (id: number) => void }) {
  const [copied, setCopied] = useState(false);
  const Icon =
    t.level === "error" ? XCircle : t.level === "warn" ? AlertTriangle : CheckCircle2;
  const accent =
    t.level === "error"
      ? "text-rose-400"
      : t.level === "warn"
        ? "text-amber-400"
        : "text-emerald-400";

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(t.message);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="pointer-events-auto flex items-start gap-2.5 rounded-xl border border-strong bg-elevated px-3.5 py-2.5 text-sm text-primary shadow-xl">
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${accent}`} />
      <div className="min-w-0 flex-1 space-y-1.5">
        <span className="block break-words leading-snug">{t.message}</span>
        {t.level === "error" && (
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1 rounded-md border border-subtle bg-surface px-2 py-0.5 text-[11px] font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
          >
            {copied ? (
              <Check className="h-3 w-3 text-emerald-400" />
            ) : (
              <Copy className="h-3 w-3" />
            )}
            <span>{copied ? "Скопировано" : "Копировать"}</span>
          </button>
        )}
      </div>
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
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex max-w-sm flex-col gap-2 pointer-events-none">
      {toasts.map((t) => (
        <ToastItem key={t.id} t={t} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
