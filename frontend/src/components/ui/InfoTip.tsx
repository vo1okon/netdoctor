import { HelpCircle } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

interface InfoTipProps {
  text: string;
  label?: string;
  className?: string;
}

const VIEWPORT_PAD = 12;
const TIP_GAP = 8;

export function InfoTip({ text, label = "Подсказка", className = "" }: InfoTipProps) {
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);
  const [open, setOpen] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number } | null>(null);

  const updatePos = useCallback(() => {
    const btn = btnRef.current;
    if (!btn) return;
    const rect = btn.getBoundingClientRect();
    const tipEl = tipRef.current;
    const tipW = tipEl?.offsetWidth ?? 240;
    const tipH = tipEl?.offsetHeight ?? 64;

    let left = rect.left + rect.width / 2 - tipW / 2;
    left = Math.max(VIEWPORT_PAD, Math.min(left, window.innerWidth - tipW - VIEWPORT_PAD));

    let top = rect.top - tipH - TIP_GAP;
    if (top < VIEWPORT_PAD) {
      top = rect.bottom + TIP_GAP;
    }
    if (top + tipH > window.innerHeight - VIEWPORT_PAD) {
      top = Math.max(VIEWPORT_PAD, window.innerHeight - tipH - VIEWPORT_PAD);
    }
    setCoords({ top, left });
  }, []);

  useEffect(() => {
    if (!open) return;
    updatePos();
    const id = requestAnimationFrame(updatePos);
    const onResize = () => updatePos();
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onResize, true);
    return () => {
      cancelAnimationFrame(id);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onResize, true);
    };
  }, [open, updatePos]);

  useEffect(() => {
    if (!pinned) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (btnRef.current?.contains(t) || tipRef.current?.contains(t)) return;
      setPinned(false);
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPinned(false);
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [pinned]);

  return (
    <span className={`inline-flex shrink-0 items-center align-middle ${className}`}>
      <button
        ref={btnRef}
        type="button"
        aria-label={label}
        onClick={(e) => {
          e.stopPropagation();
          setPinned((prev) => {
            const next = !prev;
            setOpen(next);
            return next;
          });
        }}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => {
          if (!pinned) setOpen(false);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => {
          if (!pinned) setOpen(false);
        }}
        className="inline-flex h-4 w-4 items-center justify-center rounded-full text-muted transition-colors duration-150 hover:text-primary focus-visible:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45"
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>
      {open &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={tipRef}
            role="tooltip"
            style={{
              top: coords ? `${coords.top}px` : "-9999px",
              left: coords ? `${coords.left}px` : "-9999px",
              visibility: coords ? "visible" : "hidden",
            }}
            className="pointer-events-none fixed z-[100] max-w-[260px] rounded-lg border border-strong bg-elevated px-2.5 py-2 text-[11px] leading-relaxed text-primary shadow-xl"
          >
            {text}
          </div>,
          document.body
        )}
    </span>
  );
}
