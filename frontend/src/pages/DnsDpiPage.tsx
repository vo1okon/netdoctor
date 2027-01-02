import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Gauge,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import { EmptyState } from "../components/ui/EmptyState";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { useAppState } from "../context/AppStateContext";
import type { DnsOverviewResponse, DnsSelectionMode, DpiStatsResponse } from "../types";

type FamilyFilter = "all" | "general" | "video" | "cloudflare";
type DnsTagFilter = "all" | "fast" | "adblock" | "private" | "antivirus";

const DNS_TAG_FILTER_OPTS: Array<{ value: DnsTagFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
  { value: "fast", label: "Быстрые", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "adblock", label: "Без рекламы", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "private", label: "Приватные", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "antivirus", label: "Антивирус", activeClass: "bg-amber-500/15 text-amber-300" },
];

const DNS_MODE_OPTS: Array<{ value: DnsSelectionMode; label: string; activeClass: string }> = [
  { value: "auto_fast", label: "Авто (быстрый)", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "auto_adblock", label: "Авто (без рекламы)", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "manual", label: "Вручную", activeClass: "bg-blue-500/15 text-blue-300" },
];

const FAMILY_OPTS: Array<{ value: FamilyFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
  { value: "general", label: "general", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "video", label: "video", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "cloudflare", label: "cloudflare", activeClass: "bg-violet-500/15 text-violet-300" },
];

function formatCooldown(sec: number): string {
  if (sec <= 0) return "";
  if (sec < 60) return `${sec}s`;
  return `${Math.ceil(sec / 60)}m`;
}

function formatPing(ping: number | null | undefined): string {
  return typeof ping === "number" && Number.isFinite(ping) ? `${Math.round(ping)} ms` : "—";
}

function dnsPingColorClass(ping: number | null | undefined): string {
  if (typeof ping !== "number" || !Number.isFinite(ping)) return "text-muted";
  if (ping < 80) return "text-emerald-400";
  if (ping < 200) return "text-amber-400";
  return "text-rose-400";
}

export function DnsDpiPage() {
  const { pushToast, runCoalescedMutation, overlayLocks, refreshStatus } = useAppState();

  const [dns, setDns] = useState<DnsOverviewResponse | null>(null);
  const [dnsLoading, setDnsLoading] = useState(true);
  const [benchmarking, setBenchmarking] = useState(false);
  const [autoPicking, setAutoPicking] = useState(false);
  const [flushingDns, setFlushingDns] = useState(false);
  const [moreDnsOpen, setMoreDnsOpen] = useState(false);
  const [dnsQuery, setDnsQuery] = useState("");
  const [dnsTagFilter, setDnsTagFilter] = useState<DnsTagFilter>("all");
  const [customDoh, setCustomDoh] = useState("");
  const [savingCustom, setSavingCustom] = useState(false);

  const [dpi, setDpi] = useState<DpiStatsResponse | null>(null);
  const [dpiLoading, setDpiLoading] = useState(true);
  const [familyFilter, setFamilyFilter] = useState<FamilyFilter>("all");
  const [confirmReset, setConfirmReset] = useState(false);
  const [resettingDpi, setResettingDpi] = useState(false);

  const applyDnsResponse = useCallback(
    (ov: DnsOverviewResponse) => {
      setDns(
        overlayLocks("dns:", ov as unknown as Record<string, unknown>) as unknown as DnsOverviewResponse
      );
      void refreshStatus();
    },
    [overlayLocks, refreshStatus]
  );

  const loadDns = useCallback(
    async (silent = false) => {
      if (!silent) setDnsLoading(true);
      try {
        const ov = await api.getDnsOverview();
        applyDnsResponse(ov);
        setCustomDoh((prev) => prev || ov.custom_doh_url || "");
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить DNS");
        }
      } finally {
        setDnsLoading(false);
      }
    },
    [applyDnsResponse, pushToast]
  );

  const loadDpi = useCallback(
    async (silent = false) => {
      if (!silent) setDpiLoading(true);
      try {
        const stats = await api.getDpiStats();
        setDpi(stats);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить статистику DPI");
        }
      } finally {
        setDpiLoading(false);
      }
    },
    [pushToast]
  );

  useEffect(() => {
    void loadDns();
    void loadDpi();
  }, [loadDns, loadDpi]);

  const handleFlushDns = async () => {
    setFlushingDns(true);
    try {
      await api.flushDns();
      pushToast("info", "DNS-кэш Windows очищен");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось очистить DNS-кэш");
    } finally {
      setFlushingDns(false);
    }
  };

  const handleAutoPick = async () => {
    if (!dns) return;
    setAutoPicking(true);
    try {
      const profile: "fast" | "adblock" =
        dns.mode === "auto_adblock" ? "adblock" : "fast";
      const res = await api.autoPickDns(profile);
      applyDnsResponse(res.overview);
      pushToast(
        "info",
        `Выбран ${res.selected_dns_name}${res.selected_ping_ms !== null ? ` (${res.selected_ping_ms} ms)` : ""}`
      );
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось подобрать DNS");
    } finally {
      setAutoPicking(false);
    }
  };

  const handleBenchmarkAll = async () => {
    setBenchmarking(true);
    try {
      const next = await api.benchmarkDns();
      applyDnsResponse(next);
      pushToast("info", "Замер задержек DNS завершён");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось замерить DNS");
    } finally {
      setBenchmarking(false);
    }
  };

  const handleModeChange = (mode: DnsSelectionMode) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:mode",
      value: mode,
      baseline: dns.mode,
      applyLocal: (val) => setDns((prev) => (prev ? { ...prev, mode: val } : prev)),
      commit: (val) => api.patchDnsConfig({ mode: val }),
      onSuccess: (next) => applyDnsResponse(next),
      errorMessage: "Не удалось сменить режим DNS",
    });
  };

  const handleSelectDns = (dnsId: string) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:active_dns_id",
      value: dnsId,
      baseline: dns.mode === "manual" ? dns.active_dns_id : "",
      applyLocal: (val) => {
        setDns((prev) => {
          if (!prev) return prev;
          const all = [...prev.top_providers, ...prev.other_providers];
          const found = all.find((p) => p.id === val);
          return {
            ...prev,
            mode: "manual",
            active_dns_id: val,
            active_dns_name: found?.name ?? val,
            active_dns_ping_ms: found?.ping_ms ?? null,
            adblock_enabled: Boolean(found?.is_adblock ?? found?.filtered),
          };
        });
      },
      commit: (val) => api.patchDnsConfig({ dns_id: val, mode: "manual" }),
      onSuccess: (next) => applyDnsResponse(next),
      errorMessage: "Не удалось выбрать DNS-провайдер",
    });
  };

  const handleSaveCustomDoh = async (e: React.FormEvent) => {
    e.preventDefault();
    const url = customDoh.trim();
    if (!url) return;
    setSavingCustom(true);
    try {
      const next = await api.patchDnsConfig({ custom_doh_url: url, mode: "manual" });
      applyDnsResponse(next);
      pushToast("info", "Свой DoH-сервер применён");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сохранить DoH URL");
    } finally {
      setSavingCustom(false);
    }
  };

  const handleSelectSmartDns = (smartId: string) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:active_smartdns_id",
      value: smartId,
      baseline: dns.active_smartdns_id,
      applyLocal: (val) => setDns((prev) => (prev ? { ...prev, active_smartdns_id: val } : prev)),
      commit: (val) => api.patchDnsConfig({ smartdns_id: val }),
      onSuccess: (next) => applyDnsResponse(next),
      errorMessage: "Не удалось выбрать SmartDNS",
    });
  };

  const handleResetDpiStats = async () => {
    setResettingDpi(true);
    try {
      await api.resetDpiStats(dpi?.network_key || undefined);
      setConfirmReset(false);
      await loadDpi(true);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось сбросить статистику");
    } finally {
      setResettingDpi(false);
    }
  };

  const filteredStats = useMemo(() => {
    const items = dpi?.items ?? [];
    if (familyFilter === "all") return items;
    return items.filter((it) => it.strategy_family.toLowerCase() === familyFilter);
  }, [dpi, familyFilter]);

  const filterDnsList = useCallback(
    (list: DnsOverviewResponse["top_providers"]) => {
      const q = dnsQuery.trim().toLowerCase();
      return list.filter((p) => {
        if (q) {
          const hay = `${p.name} ${p.doh_url} ${p.ip} ${p.description} ${p.id}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        const tagsLow = (p.tags ?? []).map((t) => t.toLowerCase());
        if (dnsTagFilter === "fast") return tagsLow.some((t) => t.includes("быстр"));
        if (dnsTagFilter === "adblock") return Boolean(p.is_adblock || p.filtered || tagsLow.some((t) => t.includes("реклам")));
        if (dnsTagFilter === "private") return tagsLow.some((t) => t.includes("приват"));
        if (dnsTagFilter === "antivirus") return tagsLow.some((t) => t.includes("антивирус"));
        return true;
      });
    },
    [dnsQuery, dnsTagFilter]
  );

  const visibleTopProviders = useMemo(
    () => filterDnsList(dns?.top_providers ?? []),
    [dns?.top_providers, filterDnsList]
  );
  const visibleOtherProviders = useMemo(
    () => filterDnsList(dns?.other_providers ?? []),
    [dns?.other_providers, filterDnsList]
  );

  const tcpRunning = Boolean(dpi?.processes?.["winws2-tcp"]?.running);
  const udpRunning = Boolean(dpi?.processes?.["winws2-udp"]?.running);

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-primary">DNS и DPI</h1>
          <p className="text-sm text-muted">DoH-серверы, SmartDNS и рейтинг DPI-стратегий</p>
        </div>

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
          {/* Block 1: Protected DNS */}
          <section className="space-y-4 rounded-xl border border-subtle bg-surface p-5 xl:col-span-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-medium text-primary">Защищённый DNS</h2>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={autoPicking || !dns}
                  onClick={() => void handleAutoPick()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 text-xs font-medium text-emerald-300 transition-colors duration-150 hover:bg-emerald-500/20 disabled:opacity-50"
                >
                  <Sparkles className={`h-3.5 w-3.5 ${autoPicking ? "animate-pulse" : ""}`} />
                  <span>{autoPicking ? "Подбор..." : "Подобрать лучший"}</span>
                </button>
                <button
                  type="button"
                  disabled={flushingDns}
                  onClick={() => void handleFlushDns()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5 text-secondary" />
                  <span>Сбросить DNS-кэш</span>
                </button>
              </div>
            </div>

            {dnsLoading && !dns ? (
              <SkeletonRows count={3} heightClass="h-12" roundedClass="rounded-lg" />
            ) : (
              dns && (
                <>
                  {/* Status banner */}
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-subtle bg-canvas px-3.5 py-2.5 text-xs">
                    <div className="flex flex-wrap items-center gap-3">
                      <span className="font-medium text-primary">
                        {dns.active_dns_name || dns.active_dns_id}
                      </span>
                      <span
                        className={`font-mono tabular-nums ${dnsPingColorClass(
                          dns.active_dns_ping_ms
                        )}`}
                      >
                        {formatPing(dns.active_dns_ping_ms)}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 font-mono text-[10px]">
                      <span
                        className={`rounded-md border px-1.5 py-0.5 leading-none ${
                          dns.dns_vpn_status === "ok"
                            ? "border-blue-500/25 bg-blue-500/10 text-blue-300"
                            : "border-subtle bg-elevated text-muted"
                        }`}
                      >
                        dns-vpn: {dns.dns_vpn_status === "ok" ? "active" : "idle"}
                      </span>
                      <span
                        className={`rounded-md border px-1.5 py-0.5 leading-none ${
                          dns.dns_local_status === "ok"
                            ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                            : "border-subtle bg-elevated text-muted"
                        }`}
                      >
                        dns-local: {dns.dns_local_status === "ok" ? "active" : "idle"}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <SegmentedControl value={dns.mode} options={DNS_MODE_OPTS} onChange={handleModeChange} />
                    <button
                      type="button"
                      disabled={benchmarking}
                      onClick={() => void handleBenchmarkAll()}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:bg-hover disabled:opacity-50"
                    >
                      <Gauge className={`h-3.5 w-3.5 text-secondary ${benchmarking ? "animate-pulse" : ""}`} />
                      <span>{benchmarking ? "Замер..." : "Замерить все"}</span>
                    </button>
                  </div>

                  <div className="space-y-2.5">
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                      <input
                        type="text"
                        value={dnsQuery}
                        onChange={(e) => setDnsQuery(e.target.value)}
                        placeholder="Поиск DNS по названию или домену..."
                        className="h-8 w-full rounded-lg border border-subtle bg-canvas pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                      />
                    </div>
                    <SegmentedControl
                      value={dnsTagFilter}
                      options={DNS_TAG_FILTER_OPTS}
                      onChange={setDnsTagFilter}
                    />
                  </div>

                  {/* Top DoH providers (even 6-card grid) */}
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                    {visibleTopProviders.map((prov) => {
                      const active = dns.active_dns_id === prov.id;
                      const shortTag = prov.tags?.[0] ?? (prov.is_adblock ? "Без рекламы" : "");
                      return (
                        <button
                          key={prov.id}
                          type="button"
                          onClick={() => handleSelectDns(prov.id)}
                          className={`flex min-h-[68px] flex-col justify-between gap-1.5 rounded-lg border px-3 py-2.5 text-left transition-colors duration-150 ${
                            active
                              ? "border-blue-500/40 bg-blue-500/10"
                              : "border-subtle bg-canvas hover:border-strong hover:bg-hover/60"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate text-xs font-medium text-primary">
                              {prov.name}
                            </span>
                            <span
                              className={`shrink-0 font-mono text-[10px] tabular-nums ${dnsPingColorClass(
                                prov.ping_ms
                              )}`}
                            >
                              {formatPing(prov.ping_ms)}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2">
                            {shortTag ? (
                              <span
                                className={`rounded-md border px-1.5 py-0.5 text-[10px] leading-none ${
                                  prov.is_adblock
                                    ? "border-violet-500/25 bg-violet-500/10 text-violet-300"
                                    : "border-subtle bg-elevated text-secondary"
                                }`}
                              >
                                {shortTag}
                              </span>
                            ) : (
                              <span />
                            )}
                            {active && dns.mode !== "manual" && (
                              <span className="text-[10px] font-medium text-emerald-400">авто</span>
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  {/* Custom DoH URL + optional extra DNS */}
                  {visibleOtherProviders.length === 0 ? (
                    <div className="rounded-lg border border-subtle bg-canvas p-3">
                      <div className="mb-2 text-xs font-medium text-secondary">Свой DoH URL</div>
                      <form onSubmit={handleSaveCustomDoh} className="flex flex-wrap gap-2">
                        <input
                          type="url"
                          value={customDoh}
                          onChange={(e) => setCustomDoh(e.target.value)}
                          placeholder="https://dns.example.com/dns-query"
                          className="h-8 min-w-[220px] flex-1 rounded-lg border border-subtle bg-surface px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                        />
                        <button
                          type="submit"
                          disabled={savingCustom || !customDoh.trim()}
                          className="inline-flex h-8 shrink-0 items-center rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                        >
                          Применить
                        </button>
                      </form>
                    </div>
                  ) : (
                    <div className="overflow-hidden rounded-lg border border-subtle bg-canvas">
                      <button
                        type="button"
                        onClick={() => setMoreDnsOpen((v) => !v)}
                        className="flex h-9 w-full items-center justify-between px-3 text-xs text-secondary transition-colors duration-150 hover:bg-hover/60 hover:text-primary"
                      >
                        <span className="flex items-center gap-1.5 font-medium">
                          {moreDnsOpen ? (
                            <ChevronDown className="h-3.5 w-3.5 text-muted" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-muted" />
                          )}
                          Ещё DNS / Свой DoH URL
                        </span>
                        <span className="font-mono text-[10px] text-muted tabular-nums">
                          {visibleOtherProviders.length}
                        </span>
                      </button>

                      {moreDnsOpen && (
                        <div className="space-y-3 border-t border-subtle p-3">
                          <form onSubmit={handleSaveCustomDoh} className="flex flex-wrap gap-2">
                            <input
                              type="url"
                              value={customDoh}
                              onChange={(e) => setCustomDoh(e.target.value)}
                              placeholder="https://dns.example.com/dns-query"
                              className="h-8 min-w-[220px] flex-1 rounded-lg border border-subtle bg-surface px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                            />
                            <button
                              type="submit"
                              disabled={savingCustom || !customDoh.trim()}
                              className="inline-flex h-8 shrink-0 items-center rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                            >
                              Применить
                            </button>
                          </form>

                          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                            {visibleOtherProviders.map((prov) => {
                              const active = dns.active_dns_id === prov.id;
                              return (
                                <button
                                  key={prov.id}
                                  type="button"
                                  onClick={() => handleSelectDns(prov.id)}
                                  className={`flex h-9 items-center justify-between gap-2 rounded-lg border px-2.5 text-left text-xs transition-colors duration-150 ${
                                    active
                                      ? "border-blue-500/40 bg-blue-500/10 text-primary"
                                      : "border-subtle bg-surface text-secondary hover:border-strong hover:bg-hover/60 hover:text-primary"
                                  }`}
                                >
                                  <span className="truncate">{prov.name}</span>
                                  <span
                                    className={`shrink-0 font-mono text-[10px] tabular-nums ${dnsPingColorClass(
                                      prov.ping_ms
                                    )}`}
                                  >
                                    {formatPing(prov.ping_ms)}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Separate SmartDNS card (even 3-column grid) */}
                  <div
                    className={`space-y-3 rounded-lg border p-3.5 transition-opacity duration-150 ${
                      dns.smartdns_active_in_routing
                        ? "border-violet-500/25 bg-violet-500/[0.06]"
                        : "border-subtle bg-canvas/70 opacity-80"
                    }`}
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-primary">
                          <span>SmartDNS</span>
                          <InfoTip text="Возвращает адреса через SmartDNS для сервисов с геоблоком. Используется в режиме «Без VPN» или если в маршрутизации для нейросетей выбран SmartDNS." />
                        </span>
                        {dns.smartdns_active_in_routing ? (
                          <span className="rounded-md border border-violet-500/25 bg-violet-500/10 px-1.5 py-0.5 text-[10px] font-medium leading-none text-violet-300">
                            Активен в маршрутизации
                          </span>
                        ) : (
                          <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 text-[10px] leading-none text-muted">
                            Не используется · AI идёт через VPN
                          </span>
                        )}
                      </div>
                      <div className="mt-1 text-[11px] text-muted">
                        Работает в режиме «Без VPN» или при выборе SmartDNS для нейросетей в маршрутизации
                      </div>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      {dns.smartdns_providers.map((prov) => {
                        const active = dns.active_smartdns_id === prov.id;
                        return (
                          <button
                            key={prov.id}
                            type="button"
                            onClick={() => handleSelectSmartDns(prov.id)}
                            className={`flex h-9 items-center justify-between gap-2 rounded-lg border px-2.5 text-xs transition-colors duration-150 ${
                              active && dns.smartdns_active_in_routing
                                ? "border-violet-500/40 bg-violet-500/15 text-violet-200"
                                : active
                                  ? "border-strong bg-elevated text-primary"
                                  : "border-subtle bg-canvas text-secondary hover:border-strong hover:text-primary"
                            }`}
                          >
                            <span className="truncate font-medium">{prov.name}</span>
                            <span
                              className={`shrink-0 font-mono text-[10px] tabular-nums ${dnsPingColorClass(
                                prov.ping_ms
                              )}`}
                            >
                              {formatPing(prov.ping_ms)}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </>
              )
            )}
          </section>

          {/* Block 2: DPI Engine (StrategyRanker) */}
          <section className="space-y-3.5 rounded-xl border border-subtle bg-surface p-5 xl:col-span-6">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1.5">
                <h2 className="text-sm font-medium text-primary">Движок DPI (StrategyRanker)</h2>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                  <span className="rounded-md border border-subtle bg-canvas px-1.5 py-0.5 leading-none text-secondary">
                    {dpi?.network_key || "—"}
                  </span>
                  <span
                    className={`rounded-md border px-1.5 py-0.5 leading-none ${
                      tcpRunning
                        ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                        : "border-subtle bg-elevated text-muted"
                    }`}
                  >
                    winws2-tcp: {tcpRunning ? "on" : "off"}
                  </span>
                  <span
                    className={`rounded-md border px-1.5 py-0.5 leading-none ${
                      udpRunning
                        ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                        : "border-subtle bg-elevated text-muted"
                    }`}
                  >
                    winws2-udp: {udpRunning ? "on" : "off"}
                  </span>
                  {(dpi?.tcp_pool_size || dpi?.total_pool_size) ? (
                    <span className="rounded-md border border-blue-500/25 bg-blue-500/10 px-1.5 py-0.5 leading-none text-blue-300 tabular-nums">
                      Проверено {dpi?.tested_count ?? dpi?.items.length ?? 0} из{" "}
                      {dpi?.tcp_pool_size || dpi?.total_pool_size} в пуле
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void loadDpi()}
                  className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-subtle bg-elevated text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary"
                  title="Обновить статистику"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${dpiLoading ? "animate-spin" : ""}`} />
                </button>
                {confirmReset ? (
                  <div className="inline-flex h-8 items-center gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 text-xs">
                    <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                    <button
                      type="button"
                      disabled={resettingDpi}
                      onClick={() => void handleResetDpiStats()}
                      className="font-medium text-rose-300 hover:underline disabled:opacity-50"
                    >
                      Подтвердить
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmReset(false)}
                      className="text-secondary transition-colors duration-150 hover:text-primary"
                    >
                      Отмена
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmReset(true)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-strong bg-elevated px-3 text-xs font-medium text-primary transition-colors duration-150 hover:border-rose-500/35 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>Сбросить статистику сети</span>
                  </button>
                )}
              </div>
            </div>

            <SegmentedControl value={familyFilter} options={FAMILY_OPTS} onChange={setFamilyFilter} />

            {dpiLoading && !dpi ? (
              <SkeletonRows count={5} heightClass="h-10" roundedClass="rounded-lg" />
            ) : filteredStats.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="Статистика пока не накоплена"
                description="Рейтинг стратегий появится после первых проверок обхода в текущей сети."
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-subtle bg-canvas">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-subtle bg-table-head text-[11px] uppercase tracking-wider text-muted">
                    <tr>
                      <th className="px-3 py-2.5 font-medium">Стратегия</th>
                      <th className="px-3 py-2.5 font-medium">Семейство</th>
                      <th className="px-3 py-2.5 font-medium">
                        <span className="inline-flex items-center gap-1">
                          <span>EWMA Win-rate</span>
                          <InfoTip text="Скользящая оценка стратегии на вашем провайдере: свежие проверки весят больше старых." />
                        </span>
                      </th>
                      <th className="px-3 py-2.5 text-right font-medium">W / F</th>
                      <th className="px-3 py-2.5 text-right font-medium">TTFB</th>
                      <th className="px-3 py-2.5 text-right font-medium">Статус</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-subtle">
                    {filteredStats.map((row) => {
                      const pct = Math.max(0, Math.min(100, row.win_rate));
                      const barColor =
                        pct >= 70
                          ? "bg-emerald-400/85"
                          : pct >= 40
                            ? "bg-amber-400/85"
                            : "bg-rose-400/85";
                      return (
                        <tr
                          key={`${row.network_key}:${row.strategy_family}:${row.strategy_id}`}
                          className="transition-colors duration-150 hover:bg-hover/55"
                        >
                          <td className="px-3 py-2 font-mono text-primary">{row.strategy_id}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-secondary">
                            {row.strategy_family}
                          </td>
                          <td className="px-3 py-2">
                            <div className="flex min-w-[140px] items-center gap-2">
                              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-elevated">
                                <div
                                  className={`h-full rounded-full ${barColor}`}
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <span className="w-10 text-right font-mono text-[11px] text-secondary tabular-nums">
                                {row.win_rate.toFixed(0)}%
                              </span>
                            </div>
                          </td>
                          <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums">
                            {row.ewma_wins.toFixed(1)} / {row.ewma_fails.toFixed(1)}
                          </td>
                          <td className="px-3 py-2 text-right font-mono text-[11px] text-secondary tabular-nums">
                            {row.ewma_ttfb_ms !== null ? `${Math.round(row.ewma_ttfb_ms)} ms` : "—"}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {row.in_cooldown ? (
                              <span className="rounded-md border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-amber-300 tabular-nums">
                                Cooldown {formatCooldown(row.cooldown_remaining_sec)}
                              </span>
                            ) : (
                              <span className="rounded-md border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] leading-none text-emerald-300">
                                Активна
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
