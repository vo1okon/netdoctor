import { useEffect, useState } from "react";
import { Check, Copy, ExternalLink, FolderOpen, Loader2, X } from "lucide-react";
import { api } from "../api/client";
import { useAppState } from "../context/AppStateContext";
import type { DiagnosticBundleResponse } from "../types";

const CATEGORIES = [
  "Сайт не открывается",
  "VPN и подписки",
  "Ошибка запуска",
  "Другое",
] as const;

type BugCategory = (typeof CATEGORIES)[number];

interface BugReportModalProps {
  open: boolean;
  onClose: () => void;
}

export function BugReportModal({ open, onClose }: BugReportModalProps) {
  const { status, pushToast } = useAppState();
  const [category, setCategory] = useState<BugCategory>("Сайт не открывается");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DiagnosticBundleResponse | null>(null);
  const [copiedSummary, setCopiedSummary] = useState(false);

  useEffect(() => {
    if (!open) return;
    setCategory("Сайт не открывается");
    setDescription("");
    setBusy(false);
    setResult(null);
    setCopiedSummary(false);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onClose]);

  if (!open) return null;

  const version = status?.version ?? "0.7.11";
  const modeLabel = status?.stack_mode === "dpi_only" ? "Без VPN (DPI + SmartDNS)" : "Гибрид (DPI + VPN)";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      const comment = description.trim()
        ? `[${category}] ${description.trim()}`
        : `[${category}]`;
      const res = await api.createDiagnosticsBundle(comment);
      setResult(res);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось собрать баг-репорт");
    } finally {
      setBusy(false);
    }
  };

  const handleOpenFolder = async () => {
    if (!result?.path) return;
    try {
      const opened = await api.openDiagnosticsFolder(result.path);
      if (opened.ok) return;
      throw new Error(opened.message || "Не удалось открыть папку");
    } catch (err) {
      const reveal = window.pywebview?.api?.reveal_path;
      if (reveal) {
        const ok = await reveal(result.path);
        if (ok) return;
      }
      pushToast("error", err instanceof Error ? err.message : "Не удалось открыть папку");
    }
  };

  const buildSummaryText = () => {
    const filename = result?.filename || "tako_report.zip";
    const lines = [
      `Tako v${version} (${modeLabel})`,
      `Категория: ${category}`,
      `Windows: ${navigator.userAgent}`,
      description.trim() ? `Описание: ${description.trim()}` : "",
      `Архив: ${filename}`,
    ].filter(Boolean);
    return lines.join("\n");
  };

  const handleOpenGitHubIssue = () => {
    const filename = result?.filename || "tako_report.zip";
    const title = `[Bug] ${category}`;
    const body = [
      `**Версия Tako:** v${version}`,
      `**Режим:** ${modeLabel}`,
      `**ОС:** Windows (${navigator.userAgent})`,
      `**Категория:** ${category}`,
      "",
      "### Описание",
      description.trim() || "(опишите проблему здесь)",
      "",
      "### Архив диагностики",
      `Перетащите файл \`${filename}\` в это окно.`,
    ].join("\n");
    const url = `https://github.com/vo1okon/netdoctor/issues/new?title=${encodeURIComponent(
      title
    )}&body=${encodeURIComponent(body)}`;
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const handleCopySummary = async () => {
    try {
      await navigator.clipboard.writeText(buildSummaryText());
      setCopiedSummary(true);
      pushToast("info", "Сводка скопирована");
      window.setTimeout(() => setCopiedSummary(false), 2000);
    } catch {
      pushToast("error", "Не удалось скопировать сводку");
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="bug-report-title"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        className="w-full max-w-lg space-y-4 rounded-xl border border-strong bg-surface p-5 shadow-2xl animate-fade-slide-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <h3 id="bug-report-title" className="text-base font-medium text-primary">
            Собрать баг-репорт
          </h3>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="rounded-md p-1 text-muted transition-colors duration-150 hover:bg-hover hover:text-primary"
            aria-label="Закрыть"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {result ? (
          <div className="space-y-4">
            <div className="space-y-1 rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs text-primary">
              <div className="font-medium text-emerald-300">Архив готов</div>
              <div className="break-all font-mono text-secondary">{result.path}</div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleOpenFolder()}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500"
              >
                <FolderOpen className="h-3.5 w-3.5" />
                <span>Открыть папку</span>
              </button>
              <button
                type="button"
                onClick={handleOpenGitHubIssue}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3.5 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                <span>Создать GitHub Issue</span>
              </button>
              <button
                type="button"
                onClick={() => void handleCopySummary()}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3.5 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              >
                {copiedSummary ? (
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>{copiedSummary ? "Скопировано" : "Скопировать сводку"}</span>
              </button>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={onClose}
                className="h-8 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              >
                Закрыть
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <div className="text-xs font-medium text-secondary">Категория</div>
              <div className="flex flex-wrap gap-1.5">
                {CATEGORIES.map((cat) => {
                  const active = category === cat;
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setCategory(cat)}
                      className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors duration-150 ${
                        active
                          ? "border-blue-500/45 bg-blue-500/15 text-blue-300"
                          : "border-subtle bg-canvas text-secondary hover:bg-hover hover:text-primary"
                      }`}
                    >
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="bug-report-desc" className="text-xs font-medium text-secondary">
                Что случилось
              </label>
              <textarea
                id="bug-report-desc"
                rows={4}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Опишите, что сломалось и на каких сайтах"
                className="w-full rounded-lg border border-subtle bg-canvas px-3 py-2 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
              />
            </div>

            <p className="text-[11px] leading-relaxed text-muted">
              Ссылки подписок, ключи, токены и имя пользователя Windows вырезаются автоматически.
            </p>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={onClose}
                className="h-8 rounded-lg border border-subtle bg-elevated px-3 text-xs font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
              >
                Отмена
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
              >
                {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>Собрать отчёт</span>
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
