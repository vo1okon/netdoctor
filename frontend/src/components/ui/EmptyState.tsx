import type { ComponentType, ReactNode } from "react";

interface EmptyStateProps {
  icon: ComponentType<{ className?: string }>;
  title: string;
  description: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  className = "",
}: EmptyStateProps) {
  return (
    <div
      className={`flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-strong bg-surface/60 px-5 py-8 text-center ${className}`}
    >
      <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-subtle bg-elevated text-muted">
        <Icon className="h-4 w-4" />
      </div>
      <div className="space-y-0.5">
        <div className="text-xs font-medium text-primary">{title}</div>
        <p className="max-w-md text-xs text-muted">{description}</p>
      </div>
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}
