import { useEffect, useMemo, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Trash2,
  Wand2,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { ProgressBar } from "../components/ui/ProgressBar";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { useAppState } from "../context/AppStateContext";
import { cleanNodeName, extractCountryCode } from "../utils/vpnFormat";

type NodeFilter = "alive" | "all" | "ai";

const FILTER_OPTIONS: Array<{ value: NodeFilter; label: string; activeClass: string }> = [
  { value: "alive", label: "Живые", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "ai", label: "AI", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
];

function pingColorClass(pingMs: number | null, quarantined: boolean): string {
  if (quarantined) return "text-[#EF4444]";
  if (pingMs === null) return "text-zinc-500";
  if (pingMs < 150) return "text-[#10B981]";
  if (pingMs < 350) return "text-amber-400";
  return "text-[#EF4444]";
}

function CountryBadge({ code, muted = false }: { code: string; muted?: boolean }) {
  return (
    <span
      className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border font-mono text-[10px] font-semibold tracking-tight select-none ${
        muted
          ? "border-[#27272A]/70 bg-[#18181B]/60 text-zinc-500"
          : "border-[#27272A] bg-[#18181B] text-zinc-300"
      }`}
    >
      {code}
    </span>
  );
}

export function VpnPage() {
  const {
    status,
    vpnOverview: data,
    setVpnOverview,
    vpnLoading,
    vpnTesting,
    refreshVpnOverview,
    testVpnNodes,
    refreshStatus,
    pushToast,
    lockField,
    releaseLock,
    clearLock,
    runCoalescedMutation,
  } = useAppState();

  const [subUrl, setSubUrl] = useState("");
  const [subName, setSubName] = useState("");
  const [adding, setAdding] = useState(false);
  const [busySubId, setBusySubId] = useState<string | null>(null);
  const [autoPickBusy, setAutoPickBusy] = useState<"main" | "ai" | null>(null);
  const [resettingQuarantine, setResettingQuarantine] = useState(false);

  const [subsOpen, setSubsOpen] = useState(false);
  const [filter, setFilter] = useState<NodeFilter>("alive");
  const [query, setQuery] = useState("");

  useEffect(() => {
    void refreshVpnOverview({ silent: data !== null });
  }, [data, refreshVpnOverview]);

  const subsCount = data?.subscriptions.length ?? 0;
  const effectiveSubsOpen = subsCount === 0 || subsOpen;
  const hybridRunning = Boolean(status?.running && status.stack_mode === "hybrid");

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
    if (hybridRunning) return;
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

  const handleSelect = (target: "main" | "ai", tag: string | null) => {
    if (!data) return;
    const cleanTag = tag ?? "vpn-auto";
    const isAuto = !cleanTag || cleanTag === "auto" || cleanTag === "vpn-auto";
    const lockKey = target === "main" ? "vpn_select:main" : "vpn_select:ai";

    const baseline =
      target === "main"
        ? {
            main_is_auto: data.main_is_auto,
            priority_node: data.priority_node,
            active_main: data.active_main,
            effective_main_node: data.effective_main_node,
          }
        : {
            ai_is_auto: data.ai_is_auto,
            ai_node: data.ai_node,
            active_ai: data.active_ai,
            effective_ai_node: data.effective_ai_node,
          };

    const nextVal =
      target === "main"
        ? {
            main_is_auto: isAuto,
            priority_node: isAuto ? "" : cleanTag,
            active_main: isAuto ? data.active_main : cleanTag,
            effective_main_node: isAuto ? data.effective_main_node : cleanTag,
          }
        : {
            ai_is_auto: isAuto,
            ai_node: isAuto ? "" : cleanTag,
            active_ai: isAuto ? data.active_ai : cleanTag,
            effective_ai_node: isAuto ? data.effective_ai_node : cleanTag,
          };

    runCoalescedMutation({
      key: lockKey,
      value: nextVal,
      baseline,
      applyLocal: (val) => {
        setVpnOverview((prev) => (prev ? { ...prev, ...val } : prev));
      },
      commit: () => api.selectVpnNode(target, cleanTag),
      onSuccess: () => {
        void Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
      },
      errorMessage: "Не удалось выбрать ноду",
    });
  };

  const handleAutoPick = async (target: "main" | "ai") => {
    const lockKey = target === "main" ? "vpn_select:main" : "vpn_select:ai";
    setAutoPickBusy(target);
    try {
      const res = await api.autoPickVpnNode(target);
      const selected = typeof res.data?.selected_node === "string" ? res.data.selected_node : "";
      if (selected) {
        lockField(
          lockKey,
          target === "main"
            ? { main_is_auto: true, priority_node: "", active_main: selected }
            : { ai_is_auto: true, ai_node: "", active_ai: selected }
        );
        releaseLock(lockKey, 1200);
      }
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      clearLock(lockKey);
      pushToast("error", err instanceof Error ? err.message : "Не удалось подобрать сервер");
    } finally {
      setAutoPickBusy(null);
    }
  };

  const handleResetQuarantine = async () => {
    setResettingQuarantine(true);
    try {
      await api.resetVpnQuarantine();
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сбросить карантин");
    } finally {
      setResettingQuarantine(false);
    }
  };

  const visibleNodes = useMemo(
    () => (data?.nodes ?? []).filter((n) => !n.is_placeholder),
    [data?.nodes]
  );
  const aliveCount = useMemo(
    () => visibleNodes.filter((n) => n.status === "alive").length,
    [visibleNodes]
  );
  const quarantinedCount = useMemo(
    () => visibleNodes.filter((n) => n.quarantined).length,
    [visibleNodes]
  );

  const mainNodeObj = useMemo(
    () => visibleNodes.find((n) => n.tag === (data?.effective_main_node || data?.active_main)),
    [visibleNodes, data?.effective_main_node, data?.active_main]
  );
  const aiNodeObj = useMemo(
    () => visibleNodes.find((n) => n.tag === (data?.effective_ai_node || data?.active_ai)),
    [visibleNodes, data?.effective_ai_node, data?.active_ai]
  );

  const filteredNodes = useMemo(() => {
    const q = query.trim().toLowerCase();
    return visibleNodes.filter((node) => {
      if (filter === "alive" && node.status !== "alive") return false;
      if (filter === "ai" && (node.ru_tainted || !node.clean_egress)) return false;
      if (!q) return true;
      const cleanName = cleanNodeName(node.display_name, node.tag).toLowerCase();
      const cc = extractCountryCode(node.display_name, node.region).toLowerCase();
      return (
        cleanName.includes(q) ||
        node.tag.toLowerCase().includes(q) ||
        node.region.toLowerCase().includes(q) ||
        cc.includes(q) ||
        node.protocol.toLowerCase().includes(q)
      );
    });
  }, [visibleNodes, filter, query]);

  const isAiSameAsMain = Boolean(
    data &&
      data.ai_is_auto &&
      (!data.effective_ai_node || data.effective_ai_node === data.effective_main_node)
  );

  const busyAny = autoPickBusy !== null;

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1600px] space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">VPN</h1>
        <p className="text-sm text-zinc-500">Выбор серверов для основного трафика и AI-сервисов</p>
      </div>

      {/* Top 2 symmetrical role cards */}
      {data && (
        <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {/* Card 1: Main VPN */}
          <div className="flex flex-col justify-between gap-3 rounded-lg border border-[#27272A] bg-[#111114] p-4">
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-300">
                  <Zap className="h-3.5 w-3.5 text-[#3B82F6]" />
                  <span>Основной VPN</span>
                </div>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                    data.main_is_auto
                      ? "border-[#10B981]/30 bg-[#10B981]/10 text-[#34D399]"
                      : "border-[#3B82F6]/30 bg-[#3B82F6]/10 text-[#60A5FA]"
                  }`}
                >
                  {data.main_is_auto ? "Автовыбор" : "Выбран вручную"}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  {mainNodeObj ? (
                    <CountryBadge
                      code={extractCountryCode(mainNodeObj.display_name, mainNodeObj.region)}
                    />
                  ) : (
                    <CountryBadge code="—" muted />
                  )}
                  <span className="truncate text-sm font-medium text-zinc-100">
                    {mainNodeObj
                      ? cleanNodeName(mainNodeObj.display_name, mainNodeObj.tag)
                      : data.effective_main_node
                        ? cleanNodeName(data.effective_main_node, data.effective_main_node)
                        : "Не выбран"}
                  </span>
                </div>
                <span
                  className={`shrink-0 font-mono text-xs tabular-nums ${pingColorClass(
                    mainNodeObj?.ping_ms ?? null,
                    Boolean(mainNodeObj?.quarantined)
                  )}`}
                >
                  {mainNodeObj?.ping_ms != null ? `${Math.round(mainNodeObj.ping_ms)} ms` : "—"}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-[#27272A] pt-3">
              <button
                type="button"
                disabled={busyAny || visibleNodes.length === 0}
                onClick={() => void handleAutoPick("main")}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-3 py-1.5 text-xs font-medium text-[#60A5FA] transition-all hover:bg-[#3B82F6]/20 active:scale-[0.98] disabled:opacity-50"
              >
                {autoPickBusy === "main" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Wand2 className="h-3.5 w-3.5" />
                )}
                <span>Подобрать автоматически</span>
              </button>
              {!data.main_is_auto && (
                <button
                  type="button"
                  onClick={() => handleSelect("main", "vpn-auto")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  Включить автовыбор
                </button>
              )}
            </div>
          </div>

          {/* Card 2: AI VPN */}
          <div className="flex flex-col justify-between gap-3 rounded-lg border border-[#27272A] bg-[#111114] p-4">
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-300">
                    <Sparkles className="h-3.5 w-3.5 text-[#A855F7]" />
                    <span>VPN для AI</span>
                  </div>
                  <div className="text-[11px] text-zinc-500">ChatGPT, Claude, Gemini</div>
                </div>
                <span
                  className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                    !data.ai_is_auto
                      ? "border-[#A855F7]/30 bg-[#A855F7]/10 text-[#C084FC]"
                      : isAiSameAsMain
                        ? "border-[#27272A] bg-[#18181B] text-zinc-400"
                        : "border-[#10B981]/30 bg-[#10B981]/10 text-[#34D399]"
                  }`}
                >
                  {!data.ai_is_auto ? "Вручную" : isAiSameAsMain ? "Как основной" : "Авто"}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  {aiNodeObj ? (
                    <CountryBadge
                      code={extractCountryCode(aiNodeObj.display_name, aiNodeObj.region)}
                    />
                  ) : (
                    <CountryBadge code="AI" muted />
                  )}
                  <span className="truncate text-sm font-medium text-zinc-100">
                    {aiNodeObj
                      ? cleanNodeName(aiNodeObj.display_name, aiNodeObj.tag)
                      : data.effective_ai_node
                        ? cleanNodeName(data.effective_ai_node, data.effective_ai_node)
                        : "Как основной"}
                  </span>
                </div>
                <span
                  className={`shrink-0 font-mono text-xs tabular-nums ${pingColorClass(
                    aiNodeObj?.ping_ms ?? null,
                    Boolean(aiNodeObj?.quarantined)
                  )}`}
                >
                  {aiNodeObj?.ping_ms != null ? `${Math.round(aiNodeObj.ping_ms)} ms` : "—"}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-[#27272A] pt-3">
              <button
                type="button"
                disabled={busyAny || visibleNodes.length === 0}
                onClick={() => void handleAutoPick("ai")}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#A855F7]/40 bg-[#A855F7]/10 px-3 py-1.5 text-xs font-medium text-[#C084FC] transition-all hover:bg-[#A855F7]/20 active:scale-[0.98] disabled:opacity-50"
              >
                {autoPickBusy === "ai" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Sparkles className="h-3.5 w-3.5" />
                )}
                <span>Подобрать AI автоматически</span>
              </button>
              {!data.ai_is_auto && (
                <button
                  type="button"
                  onClick={() => handleSelect("ai", "vpn-auto")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  Как основной
                </button>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Compact collapsible subscriptions */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114]">
        <button
          type="button"
          onClick={() => setSubsOpen((prev) => !prev)}
          className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-[#18181B]/60"
        >
          <div className="flex items-center gap-2">
            {effectiveSubsOpen ? (
              <ChevronDown className="h-4 w-4 text-zinc-500" />
            ) : (
              <ChevronRight className="h-4 w-4 text-zinc-500" />
            )}
            <span className="text-sm font-medium text-zinc-100">Подписки</span>
            <span className="rounded bg-[#18181B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
              {subsCount}
            </span>
          </div>
          {!effectiveSubsOpen && subsCount > 0 && (
            <span className="truncate text-xs text-zinc-500">
              {data?.subscriptions.map((s) => s.name).join(", ")}
            </span>
          )}
        </button>

        {effectiveSubsOpen && (
          <div className="space-y-3 border-t border-[#27272A] px-4 py-3">
            <form onSubmit={handleAddSub} className="flex flex-wrap gap-2">
              <input
                type="text"
                value={subUrl}
                onChange={(e) => setSubUrl(e.target.value)}
                placeholder="Ссылка на подписку или vless://..."
                className="min-w-[220px] flex-1 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
              />
              <input
                type="text"
                value={subName}
                onChange={(e) => setSubName(e.target.value)}
                placeholder="Имя (опц.)"
                className="w-36 rounded-md border border-[#27272A] bg-[#09090B] px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
              />
              <button
                type="submit"
                disabled={adding || !subUrl.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-3 py-1.5 text-xs font-medium text-white transition-all hover:bg-blue-500 active:scale-[0.98] disabled:opacity-50"
              >
                {adding ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Plus className="h-3.5 w-3.5" />
                )}
                <span>Добавить</span>
              </button>
            </form>

            {data && data.subscriptions.length > 0 && (
              <div className="divide-y divide-[#27272A] rounded-md border border-[#27272A] bg-[#09090B]">
                {data.subscriptions.map((sub) => (
                  <div
                    key={sub.id}
                    className="flex items-center justify-between gap-3 px-3 py-2"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span className="truncate text-xs font-medium text-zinc-100">{sub.name}</span>
                      <span className="shrink-0 font-mono text-[11px] text-zinc-500 tabular-nums">
                        {sub.nodes_count} нод
                        {sub.updated_at ? ` · ${sub.updated_at}` : ""}
                      </span>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={busySubId === sub.id}
                        onClick={() => void handleRefreshSub(sub.id)}
                        className="rounded p-1.5 text-zinc-400 transition-colors hover:bg-[#18181B] hover:text-zinc-100 disabled:opacity-50"
                        title="Обновить подписку"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${busySubId === sub.id ? "animate-spin" : ""}`}
                        />
                      </button>
                      <button
                        type="button"
                        disabled={busySubId === sub.id || hybridRunning}
                        onClick={() => void handleDeleteSub(sub.id)}
                        className="rounded p-1.5 text-zinc-400 transition-colors hover:bg-[#EF4444]/10 hover:text-[#EF4444] disabled:cursor-not-allowed disabled:opacity-40"
                        title={
                          hybridRunning
                            ? "Остановите защиту, чтобы удалить подписку"
                            : "Удалить подписку"
                        }
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Clean server list */}
      <section className="overflow-hidden rounded-lg border border-[#27272A] bg-[#111114] xl:min-h-[360px]">
        <ProgressBar active={vpnTesting || resettingQuarantine} color="blue" />
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <h2 className="text-sm font-medium text-zinc-100 tabular-nums">
              Серверы · {aliveCount} живых из {visibleNodes.length}
            </h2>
            <div className="flex items-center gap-2">
              {quarantinedCount > 0 && (
                <button
                  type="button"
                  disabled={resettingQuarantine || vpnTesting}
                  onClick={() => void handleResetQuarantine()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-300 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
                >
                  {resettingQuarantine ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RotateCcw className="h-3.5 w-3.5" />
                  )}
                  <span>Сбросить карантин ({quarantinedCount})</span>
                </button>
              )}
              <button
                type="button"
                disabled={vpnTesting || visibleNodes.length === 0}
                onClick={() => void testVpnNodes()}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-all hover:bg-zinc-800 active:scale-[0.98] disabled:opacity-50"
              >
                {vpnTesting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5" />
                )}
                <span>Проверить ноды</span>
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Поиск по названию или стране..."
                className="w-full rounded-md border border-[#27272A] bg-[#09090B] py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-[#3B82F6] focus:outline-none"
              />
            </div>
            <SegmentedControl value={filter} options={FILTER_OPTIONS} onChange={setFilter} />
          </div>

          {vpnLoading && !data ? (
            <SkeletonRows count={6} heightClass="h-12" />
          ) : filteredNodes.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#27272A] py-8 text-center text-xs text-zinc-500">
              {visibleNodes.length === 0
                ? "Нет доступных серверов. Добавьте подписку выше."
                : "По текущему фильтру серверы не найдены."}
            </div>
          ) : (
            <div className="space-y-1">
              {filteredNodes.map((node) => {
                const cc = extractCountryCode(node.display_name, node.region);
                const cleanName = cleanNodeName(node.display_name, node.tag);
                const isMainPinned = !data?.main_is_auto && data?.priority_node === node.tag;
                const isAiPinned = !data?.ai_is_auto && data?.ai_node === node.tag;
                const isMainActive = node.active_main || isMainPinned;
                const isAiActive = node.active_ai || isAiPinned;
                const isBad = node.quarantined || node.status === "dead";

                return (
                  <div
                    key={node.tag}
                    className={`group flex items-center justify-between gap-3 rounded-md border px-3 py-2 text-left transition-colors duration-150 ${
                      isMainActive
                        ? "border-[#3B82F6]/50 bg-[#3B82F6]/10"
                        : isBad
                          ? "border-[#27272A]/60 bg-[#09090B]/60 opacity-75 hover:border-zinc-700"
                          : "border-transparent bg-[#09090B]/70 hover:border-[#27272A] hover:bg-[#18181B]/70"
                    }`}
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <CountryBadge code={cc} muted={isBad} />
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          node.status === "alive"
                            ? "bg-[#10B981]"
                            : isBad
                              ? "bg-[#EF4444]"
                              : "bg-zinc-600"
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="truncate text-sm font-medium text-zinc-100">
                            {cleanName}
                          </span>
                          {node.protocol && (
                            <span className="hidden shrink-0 font-mono text-[10px] uppercase text-zinc-600 sm:inline">
                              {node.protocol}
                            </span>
                          )}
                        </div>
                        {node.last_error && isBad && (
                          <div className="truncate font-mono text-[10px] text-zinc-500">
                            {node.last_error}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {/* Hover-only explicit symmetrical actions */}
                      <div className="flex items-center gap-1.5 opacity-0 transition-opacity duration-150 group-hover:opacity-100 focus-within:opacity-100">
                        {isBad ? (
                          <button
                            type="button"
                            disabled={vpnTesting}
                            onClick={() =>
                              void testVpnNodes({ node_tag: node.tag, reset_quarantine: true })
                            }
                            className="rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-medium text-amber-300 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
                          >
                            Повторить
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                handleSelect("main", isMainPinned ? "vpn-auto" : node.tag)
                              }
                              className={`inline-flex items-center gap-1 rounded border px-2.5 py-0.5 text-[11px] font-medium transition-colors ${
                                isMainPinned
                                  ? "border-[#3B82F6]/50 bg-[#3B82F6]/20 text-[#60A5FA] hover:bg-[#3B82F6]/30"
                                  : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:border-[#3B82F6]/40 hover:text-zinc-100"
                              }`}
                            >
                              {isMainPinned && <Check className="h-3 w-3" />}
                              <span>Основной</span>
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                handleSelect("ai", isAiPinned ? "vpn-auto" : node.tag)
                              }
                              className={`inline-flex items-center gap-1 rounded border px-2.5 py-0.5 text-[11px] font-medium transition-colors ${
                                isAiPinned
                                  ? "border-[#A855F7]/50 bg-[#A855F7]/20 text-[#C084FC] hover:bg-[#A855F7]/30"
                                  : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:border-[#A855F7]/40 hover:text-zinc-100"
                              }`}
                            >
                              {isAiPinned && <Check className="h-3 w-3" />}
                              <span>{isAiPinned ? "AI" : "Для AI"}</span>
                            </button>
                          </>
                        )}
                      </div>

                      {/* Always-visible quiet role badges */}
                      {isMainActive && (
                        <span className="inline-flex items-center gap-1 rounded bg-[#3B82F6]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#60A5FA]">
                          <Check className="h-3 w-3" />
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

                      <span
                        className={`min-w-[52px] text-right font-mono text-xs tabular-nums ${pingColorClass(
                          node.ping_ms,
                          node.quarantined
                        )}`}
                      >
                        {node.ping_ms !== null ? `${Math.round(node.ping_ms)} ms` : "—"}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
      </div>
    </div>
  );
}
