import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type { DnsOverviewResponse, DpiStatsResponse } from "../types";

type DnsMode = "auto" | "manual";
type FamilyFilter = "all" | "general" | "video" | "cloudflare";

const DNS_MODE_OPTS: Array<{ value: DnsMode; label: string; activeClass: string }> = [
  { value: "auto", label: "Авто (быстрейший живой)", activeClass: "bg-[#10B981]/20 text-[#34D399]" },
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

export function DnsDpiPage() {
  const { pushToast, runCoalescedMutation } = useAppState();

  const [dns, setDns] = useState<DnsOverviewResponse | null>(null);
  const [dnsLoading, setDnsLoading] = useState(true);
  const [flushingDns, setFlushingDns] = useState(false);
  const [moreDnsOpen, setMoreDnsOpen] = useState(false);
  const [customDoh, setCustomDoh] = useState("");
  const [savingCustom, setSavingCustom] = useState(false);

  const [dpi, setDpi] = useState<DpiStatsResponse | null>(null);
  const [dpiLoading, setDpiLoading] = useState(true);
  const [familyFilter, setFamilyFilter] = useState<FamilyFilter>("all");
  const [confirmReset, setConfirmReset] = useState(false);
  const [resettingDpi, setResettingDpi] = useState(false);

  const loadDns = useCallback(async (silent = false) => {
    if (!silent) setDnsLoading(true);
    try {
      const ov = await api.getDnsOverview();
      setDns(ov);
      setCustomDoh((prev) => prev || ov.custom_doh_url || "");
    } catch (err) {
      if (!silent) {
        pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить DNS");
      }
    } finally {
      setDnsLoading(false);
    }
  }, [pushToast]);

  const loadDpi = useCallback(async (silent = false) => {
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
  }, [pushToast]);

  useEffect(() => {
    void loadDns();
    void loadDpi();
  }, [loadDns, loadDpi]);

  const handleFlushDns = async () => {
    setFlushingDns(true);
    try {
      await api.flushDns();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось очистить DNS-кэш");
    } finally {
      setFlushingDns(false);
    }
  };

  const handleModeChange = (mode: DnsMode) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:mode",
      value: mode,
      baseline: dns.mode,
      skipLock: true,
      applyLocal: (val) => setDns((prev) => (prev ? { ...prev, mode: val } : prev)),
      commit: (val) => api.patchDnsConfig({ mode: val }),
      onSuccess: (next) => setDns(next),
      errorMessage: "Ошибка смены режима DNS",
    });
  };

  const handleSelectDns = (dnsId: string) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:active",
      value: dnsId,
      baseline: dns.active_dns_id,
      skipLock: true,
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
            active_dns_ping_ms: found?.ping_ms ?? prev.active_dns_ping_ms,
            adblock_enabled: Boolean(found?.filtered),
          };
        });
      },
      commit: (val) => api.patchDnsConfig({ dns_id: val, mode: "manual" }),
      onSuccess: (next) => setDns(next),
      errorMessage: "Не удалось выбрать DNS-провайдер",
    });
  };

  const handleToggleAdblock = (checked: boolean) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:adblock",
      value: checked,
      baseline: dns.adblock_enabled,
      skipLock: true,
      applyLocal: (val) => setDns((prev) => (prev ? { ...prev, adblock_enabled: val, mode: "manual" } : prev)),
      commit: (val) => api.patchDnsConfig({ adblock: val }),
      onSuccess: (next) => setDns(next),
      errorMessage: "Не удалось переключить блокировку рекламы",
    });
  };

  const handleSaveCustomDoh = async (e: React.FormEvent) => {
    e.preventDefault();
    const url = customDoh.trim();
    if (!url) return;
    setSavingCustom(true);
    try {
      const next = await api.patchDnsConfig({ custom_doh_url: url, mode: "manual" });
      setDns(next);
      pushToast("info", "Кастомный DoH применён");
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Ошибка сохранения DoH URL");
    } finally {
      setSavingCustom(false);
    }
  };

  const handleSelectSmartDns = (smartId: string) => {
    if (!dns) return;
    runCoalescedMutation({
      key: "dns:smartdns_id",
      value: smartId,
      baseline: dns.active_smartdns_id,
      skipLock: true,
      applyLocal: (val) => setDns((prev) => (prev ? { ...prev, active_smartdns_id: val } : prev)),
      commit: (val) => api.patchDnsConfig({ smartdns_id: val }),
      onSuccess: (next) => setDns(next),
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

  const tcpRunning = Boolean(dpi?.processes?.["winws2-tcp"]?.running);
  const udpRunning = Boolean(dpi?.processes?.["winws2-udp"]?.running);

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-100">DNS и DPI</h1>
        <p className="text-sm text-zinc-500">
          Защищённые DoH-резолверы, SmartDNS и живая EWMA-статистика стратегий
        </p>
      </div>

      {/* Block 1: Protected DNS */}
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-medium text-zinc-100">Защищённый DNS</h2>
          <button
            type="button"
            disabled={flushingDns}
            onClick={() => void handleFlushDns()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#27272A] bg-[#18181B] px-3 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50"
          >
            <Trash2 className="h-3.5 w-3.5" />
            <span>Сбросить DNS-кэш Windows</span>
          </button>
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
                    {dns.active_dns_ping_ms !== null ? `${Math.round(dns.active_dns_ping_ms)} ms` : "—"}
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
                <Switch
                  checked={dns.adblock_enabled}
                  onChange={handleToggleAdblock}
                  label="Блокировка рекламы"
                  accent="emerald"
                  size="sm"
                />
              </div>

              {/* Top-5 providers */}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {dns.top_providers.map((prov) => {
                  const active = dns.active_dns_id === prov.id;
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
                          {prov.ping_ms !== null ? `${Math.round(prov.ping_ms)} ms` : prov.ip}
                        </span>
                      </div>
                      <div className="truncate text-[11px] text-zinc-500">{prov.description}</div>
                    </button>
                  );
                })}
              </div>

              {/* Collapsible other DNS / Custom DoH URL */}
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
                    {dns.other_providers.length}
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
                        Применить DoH
                      </button>
                    </form>

                    <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                      {dns.other_providers.map((prov) => {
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
                              {prov.ping_ms !== null ? `${Math.round(prov.ping_ms)}ms` : prov.ip}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {/* Separate SmartDNS card */}
              <div className="rounded-md border border-[#A855F7]/25 bg-[#A855F7]/5 p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-medium text-zinc-100">SmartDNS</div>
                    <div className="text-[11px] text-zinc-400">
                      Нужен только для обхода гео-блоков AI в режиме Без VPN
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
                        className={`rounded-md border px-2.5 py-1 text-xs transition-colors ${
                          active
                            ? "border-[#A855F7]/50 bg-[#A855F7]/20 text-[#C084FC]"
                            : "border-[#27272A] bg-[#09090B] text-zinc-300 hover:border-[#A855F7]/30"
                        }`}
                      >
                        {prov.name}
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
      <section className="rounded-lg border border-[#27272A] bg-[#111114] p-4 space-y-3">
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
                  <th className="px-3 py-2 font-medium">EWMA Win-rate</th>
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
  );
}
