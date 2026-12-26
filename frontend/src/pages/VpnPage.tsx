import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Wand2,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { ProgressBar } from "../components/ui/ProgressBar";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import { cleanNodeName, extractCountryCode } from "../utils/vpnFormat";

type NodeFilter = "alive" | "all";

const FILTER_OPTIONS: Array<{ value: NodeFilter; label: string; activeClass: string }> = [
  { value: "alive", label: "Живые", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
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
  const [autoPickBusy, setAutoPickBusy] = useState<boolean>(false);
  const [stickyBusy, setStickyBusy] = useState<boolean>(false);

  const [subsOpen, setSubsOpen] = useState(false);
  const [filter, setFilter] = useState<NodeFilter>("alive");
  const [query, setQuery] = useState("");

  const hasDataRef = useRef(data !== null);
  hasDataRef.current = data !== null;

  useEffect(() => {
    void refreshVpnOverview({ silent: hasDataRef.current });
  }, [refreshVpnOverview]);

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
      setFilter("all");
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

  const handleSelect = (tag: string | null) => {
    if (!data) return;
    const cleanTag = tag ?? "vpn-auto";
    const isAuto = !cleanTag || cleanTag === "auto" || cleanTag === "vpn-auto";
    const lockKey = "vpn_select:main";

    const baseline = {
      main_is_auto: data.main_is_auto,
      priority_node: data.priority_node,
      active_main: data.active_main,
      effective_main_node: data.effective_main_node,
    };

    const nextVal = {
      main_is_auto: isAuto,
      priority_node: isAuto ? "" : cleanTag,
      active_main: isAuto ? data.active_main : cleanTag,
      effective_main_node: isAuto ? data.effective_main_node : cleanTag,
    };

    runCoalescedMutation({
      key: lockKey,
      value: nextVal,
      baseline,
      applyLocal: (val) => {
        setVpnOverview((prev) => (prev ? { ...prev, ...val } : prev));
      },
      commit: () => api.selectVpnNode("main", cleanTag),
      onSuccess: () => {
        void Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
      },
      errorMessage: "Не удалось выбрать ноду",
    });
  };

  const handleAutoPick = async () => {
    const lockKey = "vpn_select:main";
    setAutoPickBusy(true);
    try {
      const res = await api.autoPickVpnNode("main");
      const selected = typeof res.data?.selected_node === "string" ? res.data.selected_node : "";
      if (selected) {
        lockField(lockKey, { main_is_auto: true, priority_node: "", active_main: selected });
        releaseLock(lockKey, 1200);
      }
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      clearLock(lockKey);
      pushToast("error", err instanceof Error ? err.message : "Не удалось подобрать сервер");
    } finally {
      setAutoPickBusy(false);
    }
  };

  const handleToggleStickyIp = async (next: boolean) => {
    if (!data || stickyBusy) return;
    const prevVal = data.sticky_ip ?? true;
    setStickyBusy(true);
    setVpnOverview((prev) => (prev ? { ...prev, sticky_ip: next } : prev));
    try {
      await api.setVpnStickyIp(next);
      await Promise.all([refreshVpnOverview({ silent: true }), refreshStatus()]);
    } catch (err) {
      setVpnOverview((prev) => (prev ? { ...prev, sticky_ip: prevVal } : prev));
      pushToast("error", err instanceof Error ? err.message : "Не удалось обновить настройку Sticky IP");
    } finally {
      setStickyBusy(false);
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

  useEffect(() => {
    if (
      visibleNodes.length > 0 &&
      aliveCount === 0 &&
      visibleNodes.every((n) => n.status === "unknown")
    ) {
      setFilter("all");
    }
  }, [visibleNodes, aliveCount]);

  const mainNodeObj = useMemo(
    () => visibleNodes.find((n) => n.tag === (data?.effective_main_node || data?.active_main)),
    [visibleNodes, data?.effective_main_node, data?.active_main]
  );

  const filteredNodes = useMemo(() => {
    const q = query.trim().toLowerCase();
    return visibleNodes.filter((node) => {
      const isLiveNode = Boolean(node.alive && !node.quarantined && node.status === "alive");
      if (filter === "alive" && !isLiveNode) return false;
      if (!q) return true;
      const cleanName = cleanNodeName(node.display_name, node.tag).toLowerCase();
      const cc = (node.verified_country || extractCountryCode(node.display_name, node.region)).toLowerCase();
      return (
        cleanName.includes(q) ||
        node.tag.toLowerCase().includes(q) ||
        node.region.toLowerCase().includes(q) ||
        cc.includes(q) ||
        node.protocol.toLowerCase().includes(q)
      );
    });
  }, [visibleNodes, filter, query]);

  const stickyIpEnabled = data?.sticky_ip ?? true;
  const busyAny = autoPickBusy;

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1600px] space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">VPN</h1>
        <p className="text-sm text-zinc-500">Единый защищённый туннель для геоблоков и нейросетей</p>
      </div>

      {/* Unified Active VPN Card + Sticky IP switch */}
      {data && (
        <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 space-y-4">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div className="space-y-2 min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-300">
                  <Zap className="h-3.5 w-3.5 text-[#3B82F6]" />
                  <span>Активный VPN</span>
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
                {mainNodeObj?.https_verified && !mainNodeObj.ru_egress && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[#10B981]/30 bg-[#10B981]/10 px-2 py-0.5 font-mono text-[10px] text-[#34D399]">
                    <ShieldCheck className="h-3 w-3" />
                    Проверен
                  </span>
                )}
                {mainNodeObj?.ru_egress && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                    <AlertTriangle className="h-3 w-3" />
                    Выход: RU
                  </span>
                )}
              </div>

              <div className="flex items-center gap-2.5 min-w-0">
                {mainNodeObj ? (
                  <CountryBadge
                    code={
                      mainNodeObj.verified_country ||
                      extractCountryCode(mainNodeObj.display_name, mainNodeObj.region)
                    }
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

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={busyAny || visibleNodes.length === 0}
                onClick={() => void handleAutoPick()}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-3 py-1.5 text-xs font-medium text-[#60A5FA] transition-all hover:bg-[#3B82F6]/20 active:scale-[0.98] disabled:opacity-50"
              >
                {autoPickBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Wand2 className="h-3.5 w-3.5" />
                )}
                <span>Подобрать автоматически</span>
              </button>
              {!data.main_is_auto && (
                <button
                  type="button"
                  onClick={() => handleSelect("vpn-auto")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-2.5 py-1.5 text-xs text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
                >
                  Включить автовыбор
                </button>
              )}
            </div>
          </div>

          <div className="flex items-start justify-between gap-4 border-t border-[#27272A] pt-3">
            <div className="space-y-0.5">
              <div className="text-xs font-medium text-zinc-200">
                Фиксированный сервер (Sticky IP)
              </div>
              <p className="text-[11px] leading-relaxed text-zinc-500">
                Держит один сервер и не прыгает между странами — защищает от проверок и банов в
                Claude, ChatGPT и банках. Переключится только при обрыве.
              </p>
            </div>
            <Switch
              checked={stickyIpEnabled}
              disabled={stickyBusy}
              onChange={(val) => void handleToggleStickyIp(val)}
            />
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
        <ProgressBar active={vpnTesting} color="blue" />
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <h2 className="text-sm font-medium text-zinc-100 tabular-nums">
              Серверы · {aliveCount} живых из {visibleNodes.length}
            </h2>
            <div className="flex items-center gap-2">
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
                const cc =
                  node.verified_country || extractCountryCode(node.display_name, node.region);
                const cleanName = cleanNodeName(node.display_name, node.tag);
                const isMainPinned = !data?.main_is_auto && data?.priority_node === node.tag;
                const isMainActive = node.active_main || isMainPinned;
                const isBad = node.quarantined || node.status === "dead";
                const isVerifiedOk = Boolean(node.https_verified && !node.ru_egress);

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
                      {/* Hover-only explicit action */}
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
                          <button
                            type="button"
                            onClick={() =>
                              handleSelect(isMainPinned ? "vpn-auto" : node.tag)
                            }
                            className={`inline-flex items-center gap-1 rounded border px-2.5 py-0.5 text-[11px] font-medium transition-colors ${
                              isMainPinned
                                ? "border-[#3B82F6]/50 bg-[#3B82F6]/20 text-[#60A5FA] hover:bg-[#3B82F6]/30"
                                : "border-[#27272A] bg-[#18181B] text-zinc-300 hover:border-[#3B82F6]/40 hover:text-zinc-100"
                            }`}
                          >
                            {isMainPinned && <Check className="h-3 w-3" />}
                            <span>{isMainPinned ? "Выбран" : "Выбрать"}</span>
                          </button>
                        )}
                      </div>

                      {/* Always-visible quiet status badges */}
                      {isMainActive && (
                        <span className="inline-flex items-center gap-1 rounded bg-[#3B82F6]/20 px-1.5 py-0.5 font-mono text-[10px] text-[#60A5FA]">
                          <Check className="h-3 w-3" />
                          Активен
                        </span>
                      )}
                      {isVerifiedOk && (
                        <span className="inline-flex items-center gap-1 rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399]">
                          <Check className="h-3 w-3" />
                          Проверен
                        </span>
                      )}
                      {node.ru_egress && (
                        <span className="rounded border border-amber-500/30 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                          Выход: RU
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
