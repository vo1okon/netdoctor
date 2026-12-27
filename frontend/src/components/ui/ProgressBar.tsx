interface ProgressBarProps {
  active: boolean;
  color?: "emerald" | "blue" | "purple";
  className?: string;
}

const BAR_COLORS: Record<NonNullable<ProgressBarProps["color"]>, string> = {
  emerald: "bg-emerald-400/90",
  blue: "bg-blue-400/90",
  purple: "bg-violet-400/90",
};

export function ProgressBar({ active, color = "blue", className = "" }: ProgressBarProps) {
  if (!active) return null;
  return (
    <div className={`h-0.5 w-full overflow-hidden rounded-full bg-elevated ${className}`}>
      <div className={`h-full w-1/3 rounded-full animate-indeterminate ${BAR_COLORS[color]}`} />
    </div>
  );
}
