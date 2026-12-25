interface ProgressBarProps {
  active: boolean;
  color?: "emerald" | "blue" | "purple";
  className?: string;
}

const BAR_COLORS: Record<NonNullable<ProgressBarProps["color"]>, string> = {
  emerald: "bg-[#10B981]",
  blue: "bg-[#3B82F6]",
  purple: "bg-[#A855F7]",
};

export function ProgressBar({ active, color = "blue", className = "" }: ProgressBarProps) {
  if (!active) return null;
  return (
    <div className={`h-0.5 w-full overflow-hidden rounded-full bg-[#27272A]/80 ${className}`}>
      <div className={`h-full w-1/3 rounded-full animate-indeterminate ${BAR_COLORS[color]}`} />
    </div>
  );
}
