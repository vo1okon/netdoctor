import { useEffect } from "react";
import { Globe, Layers, Lock, ShieldCheck, Wrench, X } from "lucide-react";

interface HelpGuideModalProps {
  open: boolean;
  onClose: () => void;
}

const CARDS = [
  {
    icon: Layers,
    accent: "text-blue-300 border-blue-500/25 bg-blue-500/10",
    title: "4 канала маршрутизации",
    text: "Direct пускает российские сайты и игры напрямую. DPI обходит замедление YouTube, Discord и соцсетей. SmartDNS открывает часть геосервисов в режиме «Без VPN». VPN нужен для сайтов с блокировкой по IP и нейросетей.",
  },
  {
    icon: Wrench,
    accent: "text-emerald-300 border-emerald-500/25 bg-emerald-500/10",
    title: "Если сайт не открывается",
    text: "Запустите проверку связи на Главной или введите домен в поле «Не открывается сайт?». В режиме «Эксперт» можно открыть «Монитор сети» и вручную закрепить нужный слой для любого домена.",
  },
  {
    icon: Lock,
    accent: "text-amber-300 border-amber-500/25 bg-amber-500/10",
    title: "Sticky IP и Fail-Closed",
    text: "Sticky IP удерживает текущий сервер, чтобы ИИ-сервисы и банки не видели смену страны. При сбое узла переключение всё равно сработает. Если в гибриде нет рабочих VPN-серверов, ИИ-сервисы блокируются (Fail-Closed), чтобы не светить ваш IP.",
  },
  {
    icon: ShieldCheck,
    accent: "text-cyan-300 border-cyan-500/25 bg-cyan-500/10",
    title: "Режим «Без VPN»",
    text: "Его хватает для YouTube, Discord и сайтов под фильтрацией ТСПУ. Если сервис блокирует доступ по IP или региону (ChatGPT, Claude, Gemini), переключитесь в «Гибрид» и добавьте подписку.",
  },
] as const;

export function HelpGuideModal({ open, onClose }: HelpGuideModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="help-guide-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl space-y-4 rounded-xl border border-strong bg-surface p-5 shadow-2xl animate-fade-slide-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary">
              <Globe className="h-4 w-4" />
            </span>
            <div>
              <h2 id="help-guide-title" className="text-base font-semibold text-primary">
                Короткая справка
              </h2>
              <p className="text-xs text-muted">Как работают режимы и маршрутизация в Tako</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-muted transition-colors duration-150 hover:bg-hover hover:text-primary"
            aria-label="Закрыть справку"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {CARDS.map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.title}
                className="space-y-2 rounded-xl border border-subtle bg-canvas p-4"
              >
                <div className="flex items-center gap-2">
                  <span
                    className={`inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border ${card.accent}`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                  </span>
                  <h3 className="text-xs font-semibold text-primary">{card.title}</h3>
                </div>
                <p className="text-xs leading-relaxed text-secondary">{card.text}</p>
              </div>
            );
          })}
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="h-8 rounded-lg border border-subtle bg-elevated px-3.5 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
          >
            Понятно
          </button>
        </div>
      </div>
    </div>
  );
}
