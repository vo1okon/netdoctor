import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Globe,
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
import { EmptyState } from "../components/ui/EmptyState";
import { ProgressBar } from "../components/ui/ProgressBar";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import { cleanNodeName, extractCountryCode } from "../utils/vpnFormat";

type NodeFilter = "alive" | "all";

const FILTER_OPTIONS: Array<{ value: NodeFilter; label: string; activeClass: string }> = [
  { value: "alive", label: "Живые", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
];

function isNodeAlive(node: {
  alive: boolean;
  quarantined: boolean;
  status: string;
  ping_ms: number | null;
}): boolean {
  return Boolean(node.alive && !node.quarantined && node.status === "alive" && node.ping_ms !== null);
}

function pingColorClass(pingMs: number | null, quarantined: boolean): string {
  if (quarantined) return "text-rose-400";
  if (pingMs === null) return "text-muted";
  if (pingMs < 150) return "text-emerald-400";
  if (pingMs < 350) return "text-amber-400";
  return "text-rose-400";
}

function CountryBadge({ code, muted = false }: { code: string; muted?: boolean }) {
  return (
    <span
      className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border font-mono text-[10px] font-semibold tracking-tight select-none ${
        muted
          ? "border-subtle bg-canvas text-muted"
          : "border-subtle bg-elevated text-secondary"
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
      void testVpnNodes();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось добавить подписку");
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
      pushToast("error", err instanceof Error ? err.message : "Не удалось обновить подписку");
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
      pushToast("error", err instanceof Error ? err.message : "Не удалось удалить подписку");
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
    () => visibleNodes.filter((n) => isNodeAlive(n)).length,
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
      const isLiveNode = isNodeAlive(node);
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
  const expertMode = Boolean(status?.expert_mode);
  const top5Count = data?.top5_pool?.length ?? 0;
  const busyAny = autoPickBusy;

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1600px] space-y-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-primary">VPN</h1>
          <p className="text-sm text-muted">Единый туннель для сайтов с геоблоком и нейросетей</p>
        </div>

        {/* Unified Active VPN Card + Sticky IP switch */}
        {data && (
          <section className="space-y-4 rounded-xl border border-subtle bg-surface p-5">
            <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <div className="min-w-0 flex-1 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-secondary">
                    <Zap className="h-3.5 w-3.5 text-blue-400" />
                    <span>Активный VPN</span>
                  </div>
                  <span
                    className={`rounded-md border px-2 py-0.5 font-mono text-[10px] leading-none ${
                      data.main_is_auto
                        ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                        : "border-blue-500/25 bg-blue-500/10 text-blue-300"
                    }`}
                  >
                    {data.main_is_auto ? "Автовыбор" : "Выбран вручную"}
                  </span>
                  {mainNodeObj?.https_verified && !mainNodeObj.ru_egress && (
                    <span
                      title="HTTPS-доступ подтверждён, выходной IP за пределами РФ"
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] leading-none text-emerald-300"
                    >
                      <ShieldCheck className="h-3 w-3" />
                      Проверен
                    </span>
                  )}
                  {mainNodeObj?.ru_egress && (
                    <span
                      title="Выходной IP находится в РФ, зарубежные сервисы и ИИ могут не открыться"
                      className="inline-flex items-center gap-1 rounded-md border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] leading-none text-amber-300"
                    >
                      <AlertTriangle className="h-3 w-3" />
                      Выход: RU
                    </span>
                  )}
                </div>

                <div className="flex min-w-0 items-center gap-2.5">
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
                  <span className="truncate text-sm font-medium text-primary">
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

              <div className="flex shrink-0 flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busyAny || visibleNodes.length === 0}
                  onClick={() => void handleAutoPick()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-blue-500/35 bg-blue-500/10 px-3 text-xs font-medium text-blue-300 transition-colors duration-150 hover:bg-blue-500/20 disabled:opacity-50"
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
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-subtle bg-elevated px-3 text-xs text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  >
                    Включить автовыбор
                  </button>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between gap-4 rounded-lg border border-subtle bg-canvas/70 px-3.5 py-2.5">
              <div className="space-y-0.5">
                <div className="text-xs font-medium text-primary">
                  Не менять сервер без сбоя (Sticky IP)
                </div>
                <p className="text-[11px] leading-relaxed text-muted">
                  Удерживает текущий сервер и не прыгает между странами из-за мелкой разницы в пинге. Если сервер упадёт, автопереключение сработает в любом случае.
                </p>
              </div>
              <Switch
                checked={stickyIpEnabled}
                disabled={stickyBusy}
                accent="emerald"
                label={stickyIpEnabled ? "Вкл" : "Выкл"}
                onChange={(val) => void handleToggleStickyIp(val)}
              />
            </div>
          </section>
        )}

        {/* Compact collapsible subscriptions */}
        <section className="overflow-hidden rounded-xl border border-subtle bg-surface">
          <button
            type="button"
            onClick={() => setSubsOpen((prev) => !prev)}
            className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors duration-150 hover:bg-hover/60"
          >
            <div className="flex items-center gap-2">
              {effectiveSubsOpen ? (
                <ChevronDown className="h-4 w-4 text-muted" />
              ) : (
                <ChevronRight className="h-4 w-4 text-muted" />
              )}
              <span className="text-sm font-medium text-primary">Подписки</span>
              <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary tabular-nums">
                {subsCount}
              </span>
            </div>
            {!effectiveSubsOpen && subsCount > 0 && (
              <span className="truncate text-xs text-muted">
                {data?.subscriptions.map((s) => s.name).join(", ")}
              </span>
            )}
          </button>

          {effectiveSubsOpen && (
            <div className="space-y-3 border-t border-subtle px-4 py-3.5">
              <form onSubmit={handleAddSub} className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={subUrl}
                  onChange={(e) => setSubUrl(e.target.value)}
                  placeholder="Ссылка на подписку или vless://..."
                  className="h-8 min-w-[220px] flex-1 rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                />
                <input
                  type="text"
                  value={subName}
                  onChange={(e) => setSubName(e.target.value)}
                  placeholder="Название (необязательно)"
                  className="h-8 w-36 rounded-lg border border-subtle bg-canvas px-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                />
                <button
                  type="submit"
                  disabled={adding || !subUrl.trim()}
                  className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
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
                <div className="divide-y divide-subtle rounded-lg border border-subtle bg-canvas">
                  {data.subscriptions.map((sub) => (
                    <div
                      key={sub.id}
                      className="flex items-center justify-between gap-3 px-3 py-2"
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span className="truncate text-xs font-medium text-primary">{sub.name}</span>
                        <span className="shrink-0 font-mono text-[11px] text-muted tabular-nums">
                          {sub.nodes_count} нод
                          {sub.updated_at ? ` · ${sub.updated_at}` : ""}
                        </span>
                      </div>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          disabled={busySubId === sub.id}
                          onClick={() => void handleRefreshSub(sub.id)}
                          className="inline-flex h-7 w-7 items-center justify-center rounded-md text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary disabled:opacity-50"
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
                          className="inline-flex h-7 w-7 items-center justify-center rounded-md text-secondary transition-colors duration-150 hover:bg-rose-500/15 hover:text-rose-400 disabled:cursor-not-allowed disabled:opacity-40"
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
        <section className="overflow-hidden rounded-xl border border-subtle bg-surface xl:min-h-[360px]">
          <ProgressBar active={vpnTesting} color="blue" />
          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-medium text-primary tabular-nums">
                  Серверы · {aliveCount} живых из {visibleNodes.length}
                </h2>
                {expertMode && (
                  <span
                    title="Проверенные серверы в автопуле быстрого переключения"
                    className="rounded-md border border-indigo-500/25 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] leading-none text-indigo-300 tabular-nums"
                  >
                    Top-5 пул: {top5Count}/5
                  </span>
                )}
              </div>
              <button
                type="button"
                disabled={vpnTesting || visibleNodes.length === 0}
                onClick={() => void testVpnNodes()}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
              >
                {vpnTesting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5" />
                )}
                <span>Проверить ноды</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Поиск по названию или стране..."
                  className="h-8 w-full rounded-lg border border-subtle bg-canvas pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                />
              </div>
              <SegmentedControl value={filter} options={FILTER_OPTIONS} onChange={setFilter} />
            </div>

            {vpnLoading && !data ? (
              <SkeletonRows count={6} heightClass="h-12" roundedClass="rounded-lg" />
            ) : filteredNodes.length === 0 ? (
              <EmptyState
                icon={Globe}
                title={
                  visibleNodes.length === 0 ? "Серверов пока нет" : "Ничего не найдено"
                }
                description={
                  visibleNodes.length === 0
                    ? "Вставьте ссылку на подписку или ключ выше, чтобы загрузить список серверов."
                    : "Измените запрос или переключите фильтр на «Все»."
                }
              />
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
                      className={`group flex items-center justify-between gap-3 rounded-lg border px-3 py-2 text-left transition-colors duration-150 ${
                        isMainActive
                          ? "border-blue-500/35 bg-blue-500/10"
                          : isBad
                            ? "border-subtle bg-canvas/50 opacity-75 hover:border-strong"
                            : "border-transparent bg-canvas/70 hover:border-subtle hover:bg-hover/70"
                      }`}
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        <CountryBadge code={cc} muted={isBad} />
                        <span
                          className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                            isNodeAlive(node)
                              ? "bg-emerald-400"
                              : isBad
                                ? "bg-rose-400"
                                : "bg-zinc-600"
                          }`}
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="truncate text-sm font-medium text-primary">
                              {cleanName}
                            </span>
                            {node.protocol && (
                              <span className="hidden shrink-0 font-mono text-[10px] uppercase text-muted sm:inline">
                                {node.protocol}
                              </span>
                            )}
                          </div>
                          {node.last_error && isBad && (
                            <div className="truncate font-mono text-[10px] text-muted">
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
                              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-medium text-amber-300 transition-colors duration-150 hover:bg-amber-500/20 disabled:opacity-50"
                            >
                              Повторить
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() =>
                                handleSelect(isMainPinned ? "vpn-auto" : node.tag)
                              }
                              className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-0.5 text-[11px] font-medium transition-colors duration-150 ${
                                isMainPinned
                                  ? "border-blue-500/40 bg-blue-500/20 text-blue-300 hover:bg-blue-500/30"
                                  : "border-subtle bg-elevated text-secondary hover:border-blue-500/35 hover:text-primary"
                              }`}
                            >
                              {isMainPinned && <Check className="h-3 w-3" />}
                              <span>{isMainPinned ? "Выбран" : "Выбрать"}</span>
                            </button>
                          )}
                        </div>

                        {/* Always-visible quiet status badges */}
                        {expertMode && node.top5_rank != null && (
                          <span
                            title={`Входит в активный пул Top-5 (позиция ${node.top5_rank})`}
                            className="rounded-md border border-indigo-500/25 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-indigo-300 tabular-nums"
                          >
                            Top-5 #{node.top5_rank}
                          </span>
                        )}
                        {isMainActive && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-blue-500/25 bg-blue-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-blue-300">
                            <Check className="h-3 w-3" />
                            Активен
                          </span>
                        )}
                        {isVerifiedOk && (
                          <span
                            title="HTTPS-доступ подтверждён, выходной IP за пределами РФ"
                            className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-emerald-300"
                          >
                            <Check className="h-3 w-3" />
                            Проверен
                          </span>
                        )}
                        {node.ru_egress && (
                          <span
                            title="Выходной IP находится в РФ, зарубежные сервисы и ИИ могут не открыться"
                            className="rounded-md border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-amber-300"
                          >
                            Выход: RU
                          </span>
                        )}
                        {node.quarantined && (
                          <span className="rounded-md border border-rose-500/25 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-rose-300">
                            Карантин
                          </span>
                        )}

                        <span
                          className={`min-w-[54px] text-right font-mono text-xs tabular-nums ${pingColorClass(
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
