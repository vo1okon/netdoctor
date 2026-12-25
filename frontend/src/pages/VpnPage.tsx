import { useCallback, useEffect, useState } from "react";
import { Check, Loader2, Plus, RefreshCw, Trash2, Zap } from "lucide-react";
import { api } from "../api/client";
import type { ToastMessage, VpnOverviewResponse } from "../types";

interface VpnPageProps {
  onRefreshStatus: () => Promise<void>;
  onToast: (level: ToastMessage["level"], message: string) => void;
}

const REGION_FLAGS: Record<string, string> = {
  de: "🇩🇪",
  nl: "🇳🇱",
  fi: "🇫🇮",
  se: "🇸🇪",
  us: "🇺🇸",
  gb: "🇬🇧",
  fr: "🇫🇷",
  pl: "🇵🇱",
  lt: "🇱🇹",
  lv: "🇱🇻",
  ee: "🇪🇪",
  kz: "🇰🇿",
  tr: "🇹🇷",
  ru: "🇷🇺",
  jp: "🇯🇵",
  sg: "🇸🇬",
};

export function VpnPage({ onRefreshStatus, onToast }: VpnPageProps) {
  const [data, setData] = useState<VpnOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [subUrl, setSubUrl] = useState("");
  const [subName, setSubName] = useState("");
  const [adding, setAdding] = useState(false);
  const [testing, setTesting] = useState(false);
  const [busySubId, setBusySubId] = useState<string | null>(null);
  const [selectingTag, setSelectingTag] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const ov = await api.getVpnOverview();
      setData(ov);
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Не удалось загрузить VPN");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const handleAddSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subUrl.trim()) return;
    setAdding(true);
    try {
      await api.addVpnSubscription(subUrl.trim(), subName.trim());
      setSubUrl("");
      setSubName("");
      await loadOverview();
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка добавления подписки");
    } finally {
      setAdding(false);
    }
  };

  const handleRefreshSub = async (subId: string) => {
    setBusySubId(subId);
    try {
      await api.refreshVpnSubscription(subId);
      await loadOverview();
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка обновления подписки");
    } finally {
      setBusySubId(null);
    }
  };

  const handleDeleteSub = async (subId: string) => {
    setBusySubId(subId);
    try {
      await api.deleteVpnSubscription(subId);
      await loadOverview();
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка удаления подписки");
    } finally {
      setBusySubId(null);
    }
  };

  const handleSelect = async (tag: string | null) => {
    const key = tag ?? "auto";
    setSelectingTag(key);
    try {
      await api.selectVpnNode("main", tag);
      await loadOverview();
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Не удалось выбрать ноду");
    } finally {
      setSelectingTag(null);
    }
  };

  const handleTestAll = async () => {
    setTesting(true);
    try {
      await api.testVpnNodes();
      await loadOverview();
      await onRefreshStatus();
    } catch (err) {
      onToast("error", err instanceof Error ? err.message : "Ошибка проверки серверов");
    } finally {
      setTesting(false);
    }
  };

  const visibleNodes = (data?.nodes ?? []).filter((n) => !n.is_placeholder);

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">VPN</h1>
        <p className="text-sm text-zinc-500">Подписки и выбор сервера для обхода блокировок</p>
      </div>

      {/* Add subscription */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-3">
        <h2 className="text-sm font-medium text-zinc-100">Подписки</h2>
        <form onSubmit={handleAddSub} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={subUrl}
            onChange={(e) => setSubUrl(e.target.value)}
            placeholder="Ссылка на подписку или vless://..."
            className="flex-1 min-w-[240px] rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
          />
          <input
            type="text"
            value={subName}
            onChange={(e) => setSubName(e.target.value)}
            placeholder="Имя (опц.)"
            className="w-40 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
          />
          <button
            type="submit"
            disabled={adding || !subUrl.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50"
          >
            {adding ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
            <span>Добавить</span>
          </button>
        </form>

        {data && data.subscriptions.length > 0 && (
          <div className="space-y-2 pt-2">
            {data.subscriptions.map((sub) => (
              <div
                key={sub.id}
                className="flex items-center justify-between gap-3 rounded-md border border-[#27272A] bg-[#09090B] px-3.5 py-2.5"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-zinc-100 truncate">{sub.name}</div>
                  <div className="text-xs text-zinc-500 tabular-nums">
                    {sub.nodes_count} нод
                    {sub.updated_at ? ` · обновлено ${sub.updated_at}` : ""}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={busySubId === sub.id}
                    onClick={() => handleRefreshSub(sub.id)}
                    className="rounded-md border border-[#27272A] p-1.5 text-zinc-400 hover:bg-[#18181B] hover:text-zinc-100 disabled:opacity-50"
                    title="Обновить подписку"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${busySubId === sub.id ? "animate-spin" : ""}`}
                    />
                  </button>
                  <button
                    type="button"
                    disabled={busySubId === sub.id}
                    onClick={() => handleDeleteSub(sub.id)}
                    className="rounded-md border border-[#27272A] p-1.5 text-zinc-400 hover:border-[#EF4444]/40 hover:bg-[#EF4444]/10 hover:text-[#EF4444] disabled:opacity-50"
                    title="Удалить подписку"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Nodes */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-medium text-zinc-100">
            Серверы ({visibleNodes.length})
          </h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={selectingTag !== null}
              onClick={() => handleSelect(null)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                data?.mode === "auto"
                  ? "border-[#3B82F6]/50 bg-[#3B82F6]/15 text-[#60A5FA]"
                  : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              <Zap className="h-3.5 w-3.5" />
              <span>Автовыбор (быстрейший)</span>
            </button>
            <button
              type="button"
              disabled={testing || visibleNodes.length === 0}
              onClick={handleTestAll}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
            >
              {testing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              <span>Проверить ноды</span>
            </button>
          </div>
        </div>

        {loading ? (
          <div className="flex items-center justify-center py-8 text-zinc-500 text-sm">
            <Loader2 className="h-4 w-4 animate-spin mr-2" />
            Загрузка нод...
          </div>
        ) : visibleNodes.length === 0 ? (
          <div className="rounded-md border border-dashed border-[#27272A] py-8 text-center text-xs text-zinc-500">
            Нет доступных серверов. Добавьте подписку выше.
          </div>
        ) : (
          <div className="space-y-1.5">
            {visibleNodes.map((node) => {
              const flag = REGION_FLAGS[node.region.toLowerCase()] ?? "🌐";
              const isSelected = node.active_main || (data?.mode === "priority" && data?.priority_node === node.tag);
              return (
                <button
                  key={node.tag}
                  type="button"
                  disabled={selectingTag !== null}
                  onClick={() => handleSelect(node.tag)}
                  className={`flex w-full items-center justify-between gap-3 rounded-md border px-3.5 py-2.5 text-left transition-colors ${
                    isSelected
                      ? "border-[#3B82F6]/50 bg-[#3B82F6]/10"
                      : "border-[#27272A] bg-[#09090B] hover:bg-[#18181B]"
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="text-base leading-none">{flag}</span>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium text-zinc-100">
                          {node.display_name || node.tag}
                        </span>
                        {node.active_ai && (
                          <span className="rounded bg-[#A855F7]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#C084FC]">
                            AI
                          </span>
                        )}
                        {node.ru_tainted && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            RU exit
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-[11px] text-zinc-500 uppercase">
                        {node.protocol} · {node.region}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span
                      className={`font-mono text-xs tabular-nums ${
                        node.ping_ms === null
                          ? "text-zinc-600"
                          : node.ping_ms < 120
                            ? "text-[#10B981]"
                            : node.ping_ms < 250
                              ? "text-amber-400"
                              : "text-[#EF4444]"
                      }`}
                    >
                      {node.ping_ms !== null ? `${Math.round(node.ping_ms)} ms` : "—"}
                    </span>
                    {isSelected && <Check className="h-4 w-4 text-[#3B82F6]" />}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
