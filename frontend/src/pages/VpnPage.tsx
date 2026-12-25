import { useEffect, useState } from "react";
import { Loader2, Plus, RefreshCw, Sparkles, Trash2, Zap } from "lucide-react";
import { api } from "../api/client";
import { ProgressBar } from "../components/ui/ProgressBar";
import { SkeletonRows } from "../components/ui/Skeleton";
import { useAppState } from "../context/AppStateContext";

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

function pingColorClass(pingMs: number | null, quarantined: boolean): string {
  if (quarantined) return "text-[#EF4444]";
  if (pingMs === null) return "text-zinc-500";
  if (pingMs < 150) return "text-[#10B981]";
  if (pingMs < 350) return "text-amber-400";
  return "text-[#EF4444]";
}

export function VpnPage() {
  const {
    vpnOverview: data,
    vpnLoading,
    vpnTesting,
    refreshVpnOverview,
    testVpnNodes,
    refreshStatus,
    pushToast,
  } = useAppState();

  const [subUrl, setSubUrl] = useState("");
  const [subName, setSubName] = useState("");
  const [adding, setAdding] = useState(false);
  const [busySubId, setBusySubId] = useState<string | null>(null);
  const [selectingKey, setSelectingKey] = useState<string | null>(null);

  useEffect(() => {
    void refreshVpnOverview({ silent: data !== null });
  }, [data, refreshVpnOverview]);

  const handleAddSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subUrl.trim()) return;
    setAdding(true);
    try {
      await api.addVpnSubscription(subUrl.trim(), subName.trim());
      setSubUrl("");
      setSubName("");
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка добавления подписки");
    } finally {
      setAdding(false);
    }
  };

  const handleRefreshSub = async (subId: string) => {
    setBusySubId(subId);
    try {
      await api.refreshVpnSubscription(subId);
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка обновления подписки");
    } finally {
      setBusySubId(null);
    }
  };

  const handleDeleteSub = async (subId: string) => {
    setBusySubId(subId);
    try {
      await api.deleteVpnSubscription(subId);
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка удаления подписки");
    } finally {
      setBusySubId(null);
    }
  };

  const handleSelect = async (target: "main" | "ai", tag: string | null) => {
    const key = `${target}:${tag ?? "auto"}`;
    setSelectingKey(key);
    try {
      await api.selectVpnNode(target, tag);
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось выбрать ноду");
    } finally {
      setSelectingKey(null);
    }
  };

  const visibleNodes = (data?.nodes ?? []).filter((n) => !n.is_placeholder);
  const mainNodeObj = visibleNodes.find((n) => n.tag === (data?.effective_main_node || data?.active_main));
  const aiNodeObj = visibleNodes.find((n) => n.tag === (data?.effective_ai_node || data?.active_ai));
  const aliveCount = visibleNodes.filter((n) => n.status === "alive").length;

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">VPN</h1>
        <p className="text-sm text-zinc-500">Подписки и выбор сервера для основного трафика и AI</p>
      </div>

      {/* Role status panel */}
      {data && (
        <section className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded-lg border border-[#27272A] bg-[#111114] p-4 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-500">
                <Zap className="h-3.5 w-3.5 text-[#3B82F6]" />
                <span>Основной VPN</span>
                <span className="rounded bg-[#18181B] px-1.5 py-0.5 font-mono text-[9px] text-zinc-400">
                  {data.main_is_auto ? "Авто" : "Вручную"}
                </span>
              </div>
              <div className="mt-1 flex items-center gap-2">
                <span className="truncate text-sm font-medium text-zinc-100">
                  {mainNodeObj?.display_name || data.effective_main_node || "Не выбрана"}
                </span>
                {mainNodeObj?.ping_ms != null && (
                  <span
                    className={`shrink-0 font-mono text-xs tabular-nums ${pingColorClass(
                      mainNodeObj.ping_ms,
                      mainNodeObj.quarantined
                    )}`}
                  >
                    {Math.round(mainNodeObj.ping_ms)} ms
                  </span>
                )}
              </div>
            </div>
            {!data.main_is_auto && (
              <button
                type="button"
                disabled={selectingKey !== null}
                onClick={() => void handleSelect("main", "vpn-auto")}
                className="shrink-0 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-2.5 py-1 text-xs font-medium text-[#60A5FA] transition-all hover:bg-[#3B82F6]/20 active:scale-[0.98] disabled:opacity-50"
              >
                Автовыбор
              </button>
            )}
          </div>

          <div className="rounded-lg border border-[#27272A] bg-[#111114] p-4 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-zinc-500">
                <Sparkles className="h-3.5 w-3.5 text-[#A855F7]" />
                <span>VPN для AI</span>
                <span className="rounded bg-[#18181B] px-1.5 py-0.5 font-mono text-[9px] text-zinc-400">
                  {data.ai_is_auto ? "Авто" : "Вручную"}
                </span>
              </div>
              <div className="mt-1 flex items-center gap-2">
                <span className="truncate text-sm font-medium text-zinc-100">
                  {aiNodeObj?.display_name || data.effective_ai_node || "Как основной"}
                </span>
                {aiNodeObj?.ping_ms != null && (
                  <span
                    className={`shrink-0 font-mono text-xs tabular-nums ${pingColorClass(
                      aiNodeObj.ping_ms,
                      aiNodeObj.quarantined
                    )}`}
                  >
                    {Math.round(aiNodeObj.ping_ms)} ms
                  </span>
                )}
              </div>
            </div>
            {!data.ai_is_auto && (
              <button
                type="button"
                disabled={selectingKey !== null}
                onClick={() => void handleSelect("ai", "vpn-auto")}
                className="shrink-0 rounded-md border border-[#A855F7]/40 bg-[#A855F7]/10 px-2.5 py-1 text-xs font-medium text-[#C084FC] transition-all hover:bg-[#A855F7]/20 active:scale-[0.98] disabled:opacity-50"
              >
                Как основной / Авто
              </button>
            )}
          </div>
        </section>
      )}

      {/* Add subscription */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-5 space-y-3">
        <h2 className="text-sm font-medium text-zinc-100">Подписки</h2>
        <form onSubmit={handleAddSub} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={subUrl}
            onChange={(e) => setSubUrl(e.target.value)}
            placeholder="Ссылка на подписку или vless://..."
            className="flex-1 min-w-[240px] rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
          />
          <input
            type="text"
            value={subName}
            onChange={(e) => setSubName(e.target.value)}
            placeholder="Имя (опц.)"
            className="w-40 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
          />
          <button
            type="submit"
            disabled={adding || !subUrl.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-4 py-2 text-sm font-medium text-white transition-all duration-150 ease-out hover:bg-blue-500 active:scale-[0.98] disabled:opacity-50"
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
                    onClick={() => void handleRefreshSub(sub.id)}
                    className="rounded-md border border-[#27272A] p-1.5 text-zinc-400 transition-colors hover:bg-[#18181B] hover:text-zinc-100 disabled:opacity-50"
                    title="Обновить подписку"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${busySubId === sub.id ? "animate-spin" : ""}`}
                    />
                  </button>
                  <button
                    type="button"
                    disabled={busySubId === sub.id}
                    onClick={() => void handleDeleteSub(sub.id)}
                    className="rounded-md border border-[#27272A] p-1.5 text-zinc-400 transition-colors hover:border-[#EF4444]/40 hover:bg-[#EF4444]/10 hover:text-[#EF4444] disabled:opacity-50"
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
      <section className="overflow-hidden rounded-lg border border-[#27272A] bg-[#111114]">
        <ProgressBar active={vpnTesting} color="blue" />
        <div className="p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-medium text-zinc-100">
                Серверы ({visibleNodes.length})
              </h2>
              {visibleNodes.length > 0 && (
                <span className="rounded bg-[#18181B] border border-[#27272A] px-1.5 py-0.5 font-mono text-[10px] text-[#10B981] tabular-nums">
                  {aliveCount} живых
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={vpnTesting || visibleNodes.length === 0}
              onClick={() => void testVpnNodes()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-all duration-150 ease-out hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
            >
              {vpnTesting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              <span>Проверить ноды</span>
            </button>
          </div>

          {vpnLoading && !data ? (
            <SkeletonRows count={5} heightClass="h-14" />
          ) : visibleNodes.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#27272A] py-8 text-center text-xs text-zinc-500">
              Нет доступных серверов. Добавьте подписку выше.
            </div>
          ) : (
            <div className="space-y-1.5">
              {visibleNodes.map((node) => {
                const flag = REGION_FLAGS[node.region.toLowerCase()] ?? "🌐";
                const isMainPinned = !data?.main_is_auto && data?.priority_node === node.tag;
                const isAiPinned = !data?.ai_is_auto && data?.ai_node === node.tag;
                const isMainActive = node.active_main || isMainPinned;
                const isAiActive = node.active_ai || isAiPinned;
                const isBad = node.quarantined || node.status === "dead";

                return (
                  <div
                    key={node.tag}
                    className={`flex flex-wrap items-center justify-between gap-3 rounded-md border px-3.5 py-2.5 transition-colors duration-150 ${
                      isMainActive
                        ? "border-[#3B82F6]/50 bg-[#3B82F6]/10"
                        : isBad
                          ? "border-[#27272A]/80 bg-[#09090B]/70 opacity-80"
                          : "border-[#27272A] bg-[#09090B] hover:border-zinc-700"
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <span className="text-base leading-none">{flag}</span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                              node.status === "alive"
                                ? "bg-[#10B981]"
                                : isBad
                                  ? "bg-[#EF4444]"
                                  : "bg-zinc-600"
                            }`}
                          />
                          <span className="truncate text-sm font-medium text-zinc-100">
                            {node.display_name || node.tag}
                          </span>
                          {isMainActive && (
                            <span className="rounded bg-[#3B82F6]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#60A5FA]">
                              Основной
                            </span>
                          )}
                          {isAiActive && (
                            <span className="rounded bg-[#A855F7]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#C084FC]">
                              AI
                            </span>
                          )}
                          {node.quarantined && (
                            <span className="rounded bg-[#EF4444]/15 px-1.5 py-0.5 font-mono text-[10px] text-[#F87171]">
                              Карантин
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
                          {node.last_error ? ` · ${node.last_error}` : ""}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span
                        className={`min-w-[54px] text-right font-mono text-xs tabular-nums ${pingColorClass(
                          node.ping_ms,
                          node.quarantined
                        )}`}
                      >
                        {node.ping_ms !== null ? `${Math.round(node.ping_ms)} ms` : "—"}
                      </span>

                      {isBad && (
                        <button
                          type="button"
                          disabled={vpnTesting}
                          onClick={() =>
                            void testVpnNodes({ node_tag: node.tag, reset_quarantine: true })
                          }
                          className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-300 transition-all hover:bg-amber-500/20 active:scale-[0.98] disabled:opacity-50"
                          title="Сбросить карантин и перепроверить"
                        >
                          Перепроверить
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={selectingKey !== null}
                        onClick={() =>
                          void handleSelect("ai", isAiPinned ? "vpn-auto" : node.tag)
                        }
                        className={`rounded border px-2 py-1 text-[11px] font-medium transition-all active:scale-[0.98] disabled:opacity-50 ${
                          isAiPinned
                            ? "border-[#A855F7]/50 bg-[#A855F7]/20 text-[#C084FC]"
                            : "border-[#27272A] bg-[#18181B] text-zinc-400 hover:text-zinc-100 hover:border-zinc-600"
                        }`}
                      >
                        {isAiPinned ? "AI ✓" : "Для AI"}
                      </button>

                      {isMainPinned ? (
                        <button
                          type="button"
                          disabled={selectingKey !== null}
                          onClick={() => void handleSelect("main", "vpn-auto")}
                          className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-2.5 py-1 text-[11px] font-medium text-[#60A5FA] transition-all hover:bg-[#3B82F6]/25 active:scale-[0.98] disabled:opacity-50"
                        >
                          На авто
                        </button>
                      ) : isMainActive ? (
                        <span className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-2.5 py-1 text-[11px] font-medium text-[#60A5FA]">
                          Активен
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={selectingKey !== null}
                          onClick={() => void handleSelect("main", node.tag)}
                          className="rounded border border-[#27272A] bg-[#18181B] px-2.5 py-1 text-[11px] font-medium text-zinc-200 transition-all hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
                        >
                          Выбрать
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
