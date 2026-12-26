import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Gauge, RefreshCw, Search, ShieldAlert, Sparkles, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { useAppState } from "../context/AppStateContext";
import type { DnsOverviewResponse, DnsSelectionMode, DpiStatsResponse } from "../types";

type FamilyFilter = "all" | "general" | "video" | "cloudflare";
type DnsTagFilter = "all" | "fast" | "adblock" | "private" | "antivirus";

const DNS_TAG_FILTER_OPTS: Array<{ value: DnsTagFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "fast", label: "Быстрые", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "adblock", label: "Без рекламы", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "private", label: "Приватные", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "antivirus", label: "Антивирус", activeClass: "bg-amber-500/20 text-amber-300" },
];

const DNS_MODE_OPTS: Array<{ value: DnsSelectionMode; label: string; activeClass: string }> = [
  { value: "auto_fast", label: "Авто (быстрый)", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "auto_adblock", label: "Авто (без рекламы)", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
  { value: "manual", label: "Вручную", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
];

const FAMILY_OPTS: Array<{ value: FamilyFilter; label: string; activeClass: string }> = [
  { value: "all", label: "Все", activeClass: "bg-zinc-700/70 text-zinc-100" },
  { value: "general", label: "general", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
  { value: "video", label: "video", activeClass: "bg-[#3B82F6]/20 text-[#60A5FA]" },
  { value: "cloudflare", label: "cloudflare", activeClass: "bg-[#A855F7]/20 text-[#C084FC]" },
];

function formatCooldown(sec: number): string {
  if (sec <= 0) return "";
  if (sec < 60) return `${sec}s`;
  return `${Math.ceil(sec / 60)}m`;
}

function formatPing(ping: number | null | undefined): string {
  return typeof ping === "number" && Number.isFinite(ping) ? `${Math.round(ping)} ms` : "—";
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
      pushToast("error", err instanceof Error ? err.message : "Ошибка автоподбора DNS");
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
      errorMessage: "Ошибка смены режима DNS",
    });
  };

  const handleSelectDns = (dnsId: string) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:active_dns_id",
      value: dnsId,
      baseline: dns.active_dns_id,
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
      pushToast("error", err instanceof Error ? err.message : "Ошибка сохранения DoH URL");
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
      <div className="mx-auto w-full max-w-[1520px] space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">DNS и DPI</h1>
        <p className="text-sm text-zinc-500">DoH-серверы, SmartDNS и стратегии</p>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12 items-start">
      {/* Block 1: Protected DNS */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 space-y-4 xl:col-span-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-medium text-zinc-100">Защищённый DNS</h2>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={autoPicking || !dns}
              onClick={() => void handleAutoPick()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-3 py-1.5 text-xs font-medium text-[#34D399] transition-colors hover:bg-[#10B981]/20 disabled:opacity-50"
            >
              <Sparkles className={`h-3.5 w-3.5 ${autoPicking ? "animate-pulse" : ""}`} />
              <span>{autoPicking ? "Подбор..." : "Подобрать лучший"}</span>
            </button>
            <button
              type="button"
              disabled={flushingDns}
              onClick={() => void handleFlushDns()}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Сбросить DNS-кэш</span>
            </button>
          </div>
        </div>

        {dnsLoading && !dns ? (
          <SkeletonRows count={3} heightClass="h-12" />
        ) : (
          dns && (
            <>
              {/* Status banner */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#27272A] bg-[#09090B] px-3.5 py-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-medium text-zinc-100">{dns.active_dns_name || dns.active_dns_id}</span>
                  <span className="font-mono text-zinc-400 tabular-nums">
                    {formatPing(dns.active_dns_ping_ms)}
                  </span>
                </div>
                <div className="flex items-center gap-2 font-mono text-[10px]">
                  <span
                    className={`rounded border px-1.5 py-0.5 ${
                      dns.dns_vpn_status === "ok"
                        ? "border-[#3B82F6]/30 bg-[#3B82F6]/15 text-[#60A5FA]"
                        : "border-[#27272A] bg-[#18181B] text-zinc-500"
                    }`}
                  >
                    dns-vpn: {dns.dns_vpn_status === "ok" ? "active" : "idle"}
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 ${
                      dns.dns_local_status === "ok"
                        ? "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]"
                        : "border-[#27272A] bg-[#18181B] text-zinc-500"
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
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                >
                  <Gauge className={`h-3.5 w-3.5 ${benchmarking ? "animate-pulse" : ""}`} />
                  <span>{benchmarking ? "Замер..." : "Замерить все"}</span>
                </button>
              </div>

              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative min-w-[180px] flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                    <input
                      type="text"
                      value={dnsQuery}
                      onChange={(e) => setDnsQuery(e.target.value)}
                      placeholder="Поиск DNS по названию или домену..."
                      className="w-full rounded-md border border-[#27272A] bg-[#09090B] py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
                    />
                  </div>
                </div>
                <SegmentedControl
                  value={dnsTagFilter}
                  options={DNS_TAG_FILTER_OPTS}
                  onChange={setDnsTagFilter}
                />
              </div>

              {/* Top-5 providers */}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {visibleTopProviders.map((prov) => {
                  const active = dns.active_dns_id === prov.id;
                  const shortTag = prov.tags?.[0] ?? (prov.is_adblock ? "Без рекламы" : "");
                  return (
                    <button
                      key={prov.id}
                      type="button"
                      onClick={() => handleSelectDns(prov.id)}
                      className={`flex flex-col justify-between gap-1.5 rounded-md border px-3 py-2.5 text-left transition-colors ${
                        active
                          ? "border-[#3B82F6]/50 bg-[#3B82F6]/10"
                          : "border-[#27272A] bg-[#09090B] hover:border-zinc-700 hover:bg-[#18181B]/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-medium text-zinc-100">{prov.name}</span>
                        <span className="shrink-0 font-mono text-[10px] text-zinc-400 tabular-nums">
                          {formatPing(prov.ping_ms)}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        {shortTag ? (
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] ${
                              prov.is_adblock
                                ? "border-[#A855F7]/30 bg-[#A855F7]/10 text-[#C084FC]"
                                : "border-[#27272A] bg-[#18181B] text-zinc-400"
                            }`}
                          >
                            {shortTag}
                          </span>
                        ) : (
                          <span />
                        )}
                        {active && dns.mode !== "manual" && (
                          <span className="text-[10px] text-[#34D399]">авто</span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Custom DoH URL + optional extra DNS (only show accordion when extras exist) */}
              {visibleOtherProviders.length === 0 ? (
                <div className="rounded-md border border-[#27272A] bg-[#09090B] p-3">
                  <div className="mb-2 text-xs font-medium text-zinc-300">Свой DoH URL</div>
                  <form onSubmit={handleSaveCustomDoh} className="flex flex-wrap gap-2">
                    <input
                      type="url"
                      value={customDoh}
                      onChange={(e) => setCustomDoh(e.target.value)}
                      placeholder="https://dns.example.com/dns-query"
                      className="min-w-[220px] flex-1 rounded-md border border-[#27272A] bg-[#111114] px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={savingCustom || !customDoh.trim()}
                      className="rounded-md bg-[#3B82F6] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                    >
                      Применить
                    </button>
                  </form>
                </div>
              ) : (
                <div className="rounded-md border border-[#27272A] bg-[#09090B]">
                  <button
                    type="button"
                    onClick={() => setMoreDnsOpen((v) => !v)}
                    className="flex w-full items-center justify-between px-3 py-2 text-xs text-zinc-300 transition-colors hover:bg-[#18181B]/60"
                  >
                    <span className="flex items-center gap-1.5 font-medium">
                      {moreDnsOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                      Ещё DNS / Свой DoH URL
                    </span>
                    <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
                      {visibleOtherProviders.length}
                    </span>
                  </button>

                  {moreDnsOpen && (
                    <div className="space-y-3 border-t border-[#27272A] p-3">
                      <form onSubmit={handleSaveCustomDoh} className="flex flex-wrap gap-2">
                        <input
                          type="url"
                          value={customDoh}
                          onChange={(e) => setCustomDoh(e.target.value)}
                          placeholder="https://dns.example.com/dns-query"
                          className="min-w-[220px] flex-1 rounded-md border border-[#27272A] bg-[#111114] px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#3B82F6] focus:outline-none"
                        />
                        <button
                          type="submit"
                          disabled={savingCustom || !customDoh.trim()}
                          className="rounded-md bg-[#3B82F6] px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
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
                              className={`flex items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-left text-xs transition-colors ${
                                active
                                  ? "border-[#3B82F6]/50 bg-[#3B82F6]/10 text-zinc-100"
                                  : "border-[#27272A] bg-[#111114] text-zinc-300 hover:bg-[#18181B]"
                              }`}
                            >
                              <span className="truncate">{prov.name}</span>
                              <span className="shrink-0 font-mono text-[10px] text-zinc-500 tabular-nums">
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

              {/* Separate SmartDNS card */}
              <div
                className={`rounded-md border p-3.5 space-y-2.5 transition-opacity ${
                  dns.smartdns_active_in_routing
                    ? "border-[#A855F7]/35 bg-[#A855F7]/8"
                    : "border-[#27272A] bg-[#09090B]/70 opacity-70"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-100">
                        <span>SmartDNS</span>
                        <InfoTip text="Подменяет DNS для сервисов с гео-блоком (AI). Нужен в режиме «Без VPN» или если выбран SmartDNS для нейросетей." />
                      </span>
                      {dns.smartdns_active_in_routing ? (
                        <span className="rounded border border-[#A855F7]/30 bg-[#A855F7]/15 px-1.5 py-0.5 text-[10px] font-medium text-[#C084FC]">
                          Активен в маршрутизации
                        </span>
                      ) : (
                        <span className="rounded border border-[#27272A] bg-[#18181B] px-1.5 py-0.5 text-[10px] text-zinc-400">
                          Не используется · AI идёт через VPN
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] text-zinc-500">
                      Нужен только если выбран SmartDNS для нейросетей или в режиме «Без VPN»
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {dns.smartdns_providers.map((prov) => {
                    const active = dns.active_smartdns_id === prov.id;
                    return (
                      <button
                        key={prov.id}
                        type="button"
                        onClick={() => handleSelectSmartDns(prov.id)}
                        className={`inline-flex items-center gap-2 rounded-md border px-2.5 py-1 text-xs transition-colors ${
                          active && dns.smartdns_active_in_routing
                            ? "border-[#A855F7]/50 bg-[#A855F7]/20 text-[#C084FC]"
                            : active
                            ? "border-zinc-600 bg-zinc-800 text-zinc-200"
                            : "border-[#27272A] bg-[#09090B] text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                        }`}
                      >
                        <span>{prov.name}</span>
                        <span className="font-mono text-[10px] opacity-75 tabular-nums">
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
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 space-y-3 xl:col-span-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <h2 className="text-sm font-medium text-zinc-100">Движок DPI (StrategyRanker)</h2>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
              <span className="rounded border border-[#27272A] bg-[#09090B] px-1.5 py-0.5 text-zinc-400">
                {dpi?.network_key || "—"}
              </span>
              <span
                className={`rounded border px-1.5 py-0.5 ${
                  tcpRunning
                    ? "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]"
                    : "border-[#27272A] bg-[#18181B] text-zinc-500"
                }`}
              >
                winws2-tcp: {tcpRunning ? "on" : "off"}
              </span>
              <span
                className={`rounded border px-1.5 py-0.5 ${
                  udpRunning
                    ? "border-[#10B981]/30 bg-[#10B981]/15 text-[#34D399]"
                    : "border-[#27272A] bg-[#18181B] text-zinc-500"
                }`}
              >
                winws2-udp: {udpRunning ? "on" : "off"}
              </span>
              {(dpi?.tcp_pool_size || dpi?.total_pool_size) ? (
                <span className="rounded border border-[#3B82F6]/30 bg-[#3B82F6]/10 px-1.5 py-0.5 text-[#60A5FA] tabular-nums">
                  Проверено {dpi?.tested_count ?? dpi?.items.length ?? 0} из {dpi?.tcp_pool_size || dpi?.total_pool_size} в пуле
                </span>
              ) : null}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadDpi()}
              className="rounded-md border border-[#27272A] bg-[#18181B] p-1.5 text-zinc-300 transition-colors hover:bg-zinc-800 hover:text-zinc-100"
              title="Обновить статистику"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${dpiLoading ? "animate-spin" : ""}`} />
            </button>
            {confirmReset ? (
              <div className="inline-flex items-center gap-1.5 rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-2.5 py-1 text-xs">
                <ShieldAlert className="h-3.5 w-3.5 text-[#F87171]" />
                <button
                  type="button"
                  disabled={resettingDpi}
                  onClick={() => void handleResetDpiStats()}
                  className="font-medium text-[#F87171] hover:underline disabled:opacity-50"
                >
                  Подтвердить
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmReset(false)}
                  className="text-zinc-400 hover:text-zinc-200"
                >
                  Отмена
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmReset(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-[#EF4444]/40 hover:text-[#F87171]"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Сбросить статистику сети</span>
              </button>
            )}
          </div>
        </div>

        <SegmentedControl value={familyFilter} options={FAMILY_OPTS} onChange={setFamilyFilter} />

        {dpiLoading && !dpi ? (
          <SkeletonRows count={5} heightClass="h-10" />
        ) : filteredStats.length === 0 ? (
          <div className="rounded-md border border-dashed border-[#27272A] bg-[#09090B] py-8 text-center text-xs text-zinc-500">
            Статистика стратегий для этой сети пока не накоплена
          </div>
        ) : (
          <div className="overflow-x-auto rounded-md border border-[#27272A] bg-[#09090B]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#27272A] bg-[#111114] text-[11px] uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-3 py-2 font-medium">Стратегия</th>
                  <th className="px-3 py-2 font-medium">Семейство</th>
                  <th className="px-3 py-2 font-medium">
                    <span className="inline-flex items-center gap-1">
                      <span>EWMA Win-rate</span>
                      <InfoTip text="Скользящая оценка успешности стратегии на твоём провайдере: свежие результаты весят больше старых." />
                    </span>
                  </th>
                  <th className="px-3 py-2 text-right font-medium">W / F</th>
                  <th className="px-3 py-2 text-right font-medium">TTFB</th>
                  <th className="px-3 py-2 text-right font-medium">Статус</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#27272A]">
                {filteredStats.map((row) => {
                  const pct = Math.max(0, Math.min(100, row.win_rate));
                  const barColor =
                    pct >= 70 ? "bg-[#10B981]" : pct >= 40 ? "bg-amber-400" : "bg-[#EF4444]";
                  return (
                    <tr
                      key={`${row.network_key}:${row.strategy_family}:${row.strategy_id}`}
                      className="transition-colors hover:bg-[#18181B]/60"
                    >
                      <td className="px-3 py-2 font-mono text-zinc-100">{row.strategy_id}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-zinc-400">
                        {row.strategy_family}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2 min-w-[140px]">
                          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#18181B]">
                            <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                          </div>
                          <span className="w-10 text-right font-mono text-[11px] text-zinc-300 tabular-nums">
                            {row.win_rate.toFixed(0)}%
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums">
                        {row.ewma_wins.toFixed(1)} / {row.ewma_fails.toFixed(1)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[11px] text-zinc-400 tabular-nums">
                        {row.ewma_ttfb_ms !== null ? `${Math.round(row.ewma_ttfb_ms)} ms` : "—"}
                      </td>
                      <td className="px-3 py-2 text-right">
                        {row.in_cooldown ? (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300 tabular-nums">
                            Cooldown {formatCooldown(row.cooldown_remaining_sec)}
                          </span>
                        ) : (
                          <span className="rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399]">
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
