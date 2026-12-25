export function SkeletonRows({ count = 5, heightClass = "h-14" }: { count?: number; heightClass?: string }) {
  return (
    <div className="space-y-2">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className={`${heightClass} w-full rounded-lg border border-[#27272A]/70 bg-[#111114] animate-pulse`}
        />
      ))}
    </div>
  );
}
