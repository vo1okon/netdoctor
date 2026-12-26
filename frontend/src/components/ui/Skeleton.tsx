export function SkeletonRows({
  count = 5,
  heightClass = "h-14",
  roundedClass = "rounded-xl",
}: {
  count?: number;
  heightClass?: string;
  roundedClass?: string;
}) {
  return (
    <div className="space-y-2" aria-busy="true" aria-live="polite">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className={`${heightClass} w-full ${roundedClass} border border-subtle bg-surface animate-pulse`}
        />
      ))}
    </div>
  );
}

const LINE_WIDTHS = ["w-4/5", "w-11/12", "w-2/3", "w-5/6", "w-3/4", "w-full", "w-3/5", "w-4/6"];

export function SkeletonLines({ count = 10 }: { count?: number }) {
  return (
    <div className="space-y-2.5 py-1" aria-busy="true" aria-live="polite">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className={`h-3.5 ${LINE_WIDTHS[i % LINE_WIDTHS.length]} rounded bg-elevated animate-pulse`}
        />
      ))}
    </div>
  );
}
