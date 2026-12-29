import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Lock, Plus, Route, Search, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { DpiStrategiesDropdown } from "../components/DpiStrategiesDropdown";
import { EmptyState } from "../components/ui/EmptyState";
import { InfoTip } from "../components/ui/InfoTip";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SkeletonRows } from "../components/ui/Skeleton";
import { Switch } from "../components/ui/Switch";
import { useAppState } from "../context/AppStateContext";
import type {
  AiRouteMode,
  AutoEscalateMode,
  DefaultRoute,
  GeoServicesMode,
  PolicyItem,
  QuicPolicyMode,
  RoutingConfigPatch,
  RoutingConfigResponse,
  TelegramRouteMode,
} from "../types";

const DEFAULT_ROUTE_HYBRID_OPTS: Array<{ value: DefaultRoute; label: string; activeClass: string }> = [
  { value: "vpn", label: "Сначала VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "dpi", label: "Сначала DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "direct", label: "Сначала напрямую", activeClass: "bg-elevated text-primary" },
];

const DEFAULT_ROUTE_DPI_ONLY_OPTS: Array<{ value: DefaultRoute; label: string; activeClass: string }> = [
  { value: "dpi", label: "Сначала DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "direct", label: "Сначала напрямую", activeClass: "bg-elevated text-primary" },
];

const AUTO_ESCALATE_OPTS: Array<{ value: AutoEscalateMode; label: string; activeClass: string }> = [
  { value: "full", label: "DPI → VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "dpi_only", label: "Только DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "off", label: "Выкл", activeClass: "bg-elevated text-primary" },
];

const AUTO_ESCALATE_DPI_ONLY_OPTS: Array<{ value: AutoEscalateMode; label: string; activeClass: string }> = [
  { value: "dpi_only", label: "Только DPI", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "off", label: "Выкл", activeClass: "bg-elevated text-primary" },
];

const AI_ROUTE_OPTS: Array<{ value: AiRouteMode; label: string; activeClass: string }> = [
  { value: "vpn_main", label: "Единый VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "smartdns", label: "SmartDNS", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
];

const COUNTRY_OPTS = [
  { value: "auto", label: "Авто", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "ru", label: "RU", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "kz", label: "KZ", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "by", label: "BY", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "off", label: "Выкл", activeClass: "bg-elevated text-primary" },
];

const GEO_SERVICES_OPTS: Array<{ value: GeoServicesMode; label: string; activeClass: string }> = [
  { value: "auto_region", label: "Авто по стране", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "always_vpn", label: "Всегда VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
];

const TELEGRAM_OPTS: Array<{ value: TelegramRouteMode; label: string; activeClass: string }> = [
  { value: "ws_proxy", label: "WS-прокси", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "vpn", label: "VPN", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "direct", label: "Напрямую", activeClass: "bg-elevated text-primary" },
];

const QUIC_OPTS: Array<{ value: QuicPolicyMode; label: string; activeClass: string }> = [
  { value: "reject", label: "Блокировать (стабильный DPI)", activeClass: "bg-amber-500/15 text-amber-300" },
  { value: "allow", label: "Пропускать", activeClass: "bg-emerald-500/15 text-emerald-300" },
];

const SCOPE_FILTER_OPTS = [
  { value: "all", label: "Все", activeClass: "bg-elevated text-primary" },
  { value: "domain", label: "Сайт", activeClass: "bg-blue-500/15 text-blue-300" },
  { value: "app", label: "Программа", activeClass: "bg-violet-500/15 text-violet-300" },
  { value: "service", label: "Сервис", activeClass: "bg-emerald-500/15 text-emerald-300" },
  { value: "country", label: "Страна", activeClass: "bg-amber-500/15 text-amber-300" },
];

const SCOPE_LABELS: Record<string, string> = {
  domain: "Сайт",
  app: "Программа",
  service: "Сервис",
  country: "Страна",
  default: "По умолчанию",
};

const ACTION_LABELS: Record<string, string> = {
  direct: "Напрямую",
  dpi: "DPI",
  vpn: "VPN",
  ai: "VPN",
  tcp_vpn: "TCP → VPN",
  block: "Блок",
};

const SOURCE_LABELS: Record<string, string> = {
  user: "Вручную",
  auto: "Авто",
  system: "Авто",
  catalog: "Авто",
};

const ACTION_BADGES: Record<string, string> = {
  dpi: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
  vpn: "border-blue-500/25 bg-blue-500/10 text-blue-300",
  tcp_vpn: "border-blue-500/25 bg-blue-500/10 text-blue-300",
  ai: "border-violet-500/25 bg-violet-500/10 text-violet-300",
  direct: "border-subtle bg-elevated text-secondary",
  block: "border-rose-500/25 bg-rose-500/10 text-rose-300",
};

export function RoutingPage() {
  const { status, pushToast, runCoalescedMutation, overlayLocks, refreshStatus } = useAppState();
  const isRunning = Boolean(status?.running);

  const [config, setConfig] = useState<RoutingConfigResponse | null>(null);
  const [loadingConfig, setLoadingConfig] = useState(true);

  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [loadingPolicies, setLoadingPolicies] = useState(true);
  const [rulesOpen, setRulesOpen] = useState(true);
  const [scopeFilter, setScopeFilter] = useState("all");
  const [search, setSearch] = useState("");

  const [newScope, setNewScope] = useState("domain");
  const [newTarget, setNewTarget] = useState("");
  const [newAction, setNewAction] = useState("vpn");
  const [addingPolicy, setAddingPolicy] = useState(false);

  const loadConfig = useCallback(
    async (silent = false) => {
      if (!silent) setLoadingConfig(true);
      try {
        const cfg = await api.getRoutingConfig();
        setConfig(
          overlayLocks("routing:", cfg as unknown as Record<string, unknown>) as unknown as RoutingConfigResponse
        );
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить маршрутизацию");
        }
      } finally {
        setLoadingConfig(false);
      }
    },
    [overlayLocks, pushToast]
  );

  const loadPolicies = useCallback(
    async (silent = false) => {
      if (!silent) setLoadingPolicies(true);
      try {
        const list = await api.getPolicies({ enabled_only: false });
        setPolicies(list);
      } catch (err) {
        if (!silent) {
          pushToast("error", err instanceof Error ? err.message : "Не удалось загрузить правила");
        }
      } finally {
        setLoadingPolicies(false);
      }
    },
    [pushToast]
  );

  useEffect(() => {
    void loadConfig();
    void loadPolicies();
  }, [loadConfig, loadPolicies]);

  const patchField = <K extends keyof RoutingConfigPatch>(
    key: K,
    value: NonNullable<RoutingConfigPatch[K]>
  ) => {
    if (!config) return;
    const baseline = config[key as keyof RoutingConfigResponse];
    runCoalescedMutation({
      key: `routing:${String(key)}`,
      value,
      baseline,
      applyLocal: (val) => {
        setConfig((prev) => (prev ? { ...prev, [key]: val } : prev));
      },
      commit: (val) => api.patchRoutingConfig({ [key]: val } as RoutingConfigPatch),
      onSuccess: (next) => {
        setConfig(
          overlayLocks("routing:", next as unknown as Record<string, unknown>) as unknown as RoutingConfigResponse
        );
        void loadPolicies(true);
        void refreshStatus();
      },
      errorMessage: "Не удалось сохранить настройку маршрутизации",
    });
  };

  const handleAddPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTarget = newTarget.trim();
    if (!cleanTarget) return;
    setAddingPolicy(true);
    try {
      await api.upsertPolicy({ scope: newScope, target: cleanTarget, action: newAction, source: "user" });
      setNewTarget("");
      await loadPolicies(true);
      await refreshStatus();
      pushToast(
        "info",
        `Исключение добавлено: ${SCOPE_LABELS[newScope] ?? newScope} ${cleanTarget} → ${ACTION_LABELS[newAction] ?? newAction}`
      );
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось добавить исключение");
    } finally {
      setAddingPolicy(false);
    }
  };

  const handleDeletePolicy = async (item: PolicyItem) => {
    const prev = policies;
    setPolicies((list) =>
      list.filter((p) => !(p.scope === item.scope && p.target === item.target && p.source === item.source))
    );
    try {
      await api.deletePolicy(item.scope, item.target, item.source);
      await refreshStatus();
    } catch (err) {
      setPolicies(prev);
      pushToast("error", err instanceof Error ? err.message : "Не удалось удалить исключение");
    }
  };

  const visiblePolicies = useMemo(
    () => policies.filter((p) => !(p.scope === "default" && p.target === "*")),
    [policies]
  );

  const filteredPolicies = useMemo(() => {
    const q = search.trim().toLowerCase();
    return visiblePolicies.filter((p) => {
      if (scopeFilter !== "all" && p.scope !== scopeFilter) return false;
      if (!q) return true;
      return (
        p.target.toLowerCase().includes(q) ||
        p.action.toLowerCase().includes(q) ||
        p.scope.toLowerCase().includes(q) ||
        (SCOPE_LABELS[p.scope] ?? "").toLowerCase().includes(q) ||
        (ACTION_LABELS[p.action] ?? "").toLowerCase().includes(q)
      );
    });
  }, [visiblePolicies, scopeFilter, search]);

  const isDpiOnly = config?.stack_mode === "dpi_only";

  useEffect(() => {
    if (isDpiOnly && (newAction === "vpn" || newAction === "tcp_vpn")) {
      setNewAction("dpi");
    }
  }, [isDpiOnly, newAction]);

  const aiRouteOptions = useMemo(
    () =>
      AI_ROUTE_OPTS.map((opt) =>
        isDpiOnly && opt.value === "vpn_main"
          ? { ...opt, disabled: true, title: "Доступно только в режиме с VPN" }
          : opt
      ),
    [isDpiOnly]
  );

  const geoServicesOptions = useMemo(
    () =>
      GEO_SERVICES_OPTS.map((opt) =>
        isDpiOnly && opt.value === "always_vpn"
          ? { ...opt, disabled: true, title: "Доступно только в режиме с VPN" }
          : opt
      ),
    [isDpiOnly]
  );

  const telegramOptions = useMemo(
    () =>
      TELEGRAM_OPTS.map((opt) =>
        isDpiOnly && opt.value === "vpn"
          ? { ...opt, disabled: true, title: "Доступно только в режиме с VPN" }
          : opt
      ),
    [isDpiOnly]
  );

  return (
    <div className="h-full overflow-y-auto px-6 py-5">
      <div className="mx-auto w-full max-w-[1440px] space-y-5">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-primary">Маршрутизация</h1>
          <p className="text-sm text-muted">Правила трафика по категориям</p>
        </div>

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
          <div className="space-y-4 xl:col-span-7">
            {loadingConfig && !config ? (
              <SkeletonRows count={5} heightClass="h-14" roundedClass="rounded-xl" />
            ) : (
              config && (
                <div className="space-y-4">
                  {/* Block 1: Basic logic */}
                  <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
                    <div className="px-4 py-2.5">
                      <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                        Базовая логика
                      </h2>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Первая проверка</div>
                        <div className="text-xs text-muted">
                          Куда отправлять незнакомые сайты по умолчанию
                        </div>
                      </div>
                      <SegmentedControl
                        value={isDpiOnly && config.default_route === "vpn" ? "dpi" : config.default_route}
                        options={isDpiOnly ? DEFAULT_ROUTE_DPI_ONLY_OPTS : DEFAULT_ROUTE_HYBRID_OPTS}
                        onChange={(v) => patchField("default_route", v)}
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Автоподбор при сбое</div>
                        <div className="text-xs text-muted">
                          Куда переключать сайт, если текущий маршрут не сработал
                        </div>
                        {isDpiOnly && config.auto_escalate === "full" && (
                          <div className="mt-1 text-[11px] text-amber-300/90">
                            Эскалация в VPN недоступна без VPN — работает «Только DPI»
                          </div>
                        )}
                      </div>
                      <SegmentedControl
                        value={isDpiOnly && config.auto_escalate === "full" ? "dpi_only" : config.auto_escalate}
                        options={isDpiOnly ? AUTO_ESCALATE_DPI_ONLY_OPTS : AUTO_ESCALATE_OPTS}
                        onChange={(v) => patchField("auto_escalate", v)}
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 p-4">
                      <div>
                        <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                          <span>Разгрузка VPN</span>
                          <InfoTip text="Частые и тяжёлые сайты (от 5 МБ или 3 визитов) проверяются в фоне и переводятся с VPN на прямой канал или DPI. При сбое сайт сразу возвращается в VPN." />
                        </div>
                        <div className="text-xs text-muted">
                          Переводит частые сайты с VPN на прямой канал или DPI
                        </div>
                        {isDpiOnly && (
                          <div className="mt-1 text-[11px] text-muted">
                            Работает только в режиме с VPN
                          </div>
                        )}
                      </div>
                      <Switch
                        checked={isDpiOnly ? false : config.offload_enabled}
                        onChange={(checked) => patchField("offload_enabled", checked)}
                        disabled={isDpiOnly}
                        disabledReason="Работает только в режиме с VPN"
                        label={isDpiOnly ? "Недоступно" : config.offload_enabled ? "Вкл" : "Выкл"}
                        accent="emerald"
                      />
                    </div>
                  </section>

                  {/* Block 2: Categories & Geo */}
                  <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
                    <div className="px-4 py-2.5">
                      <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                        Категории и гео
                      </h2>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Нейросети (AI)</div>
                        <div className="text-xs text-muted">
                          Маршрут для ChatGPT, Claude, Gemini и API нейросетей
                        </div>
                        {isDpiOnly && (config.ai_route === "vpn_main" || config.ai_route === "vpn_ai") && (
                          <div className="mt-1 text-[11px] text-amber-300/90">
                            Без VPN используется SmartDNS (настройка VPN сохранена)
                          </div>
                        )}
                      </div>
                      <SegmentedControl
                        value={
                          isDpiOnly && (config.ai_route === "vpn_main" || config.ai_route === "vpn_ai")
                            ? "smartdns"
                            : config.ai_route === "vpn_ai"
                              ? "vpn_main"
                              : config.ai_route
                        }
                        options={aiRouteOptions}
                        onChange={(v) => patchField("ai_route", v)}
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-medium text-primary">Сайты моей страны (GeoIP)</span>
                          <span className="rounded-md border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary">
                            Определено: {config.detected_country ?? "—"}
                          </span>
                        </div>
                        <div className="text-xs text-muted">
                          Локальные ресурсы региона идут напрямую мимо VPN
                        </div>
                        {isRunning && (
                          <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-300/90">
                            <Lock className="h-3 w-3 shrink-0" />
                            <span>Остановите защиту, чтобы сменить регион</span>
                          </div>
                        )}
                      </div>
                      <SegmentedControl
                        value={config.local_country}
                        options={COUNTRY_OPTS}
                        onChange={(v) => {
                          if (!isRunning) patchField("local_country", v);
                        }}
                        disabled={isRunning}
                        disabledReason="Остановите защиту, чтобы сменить регион"
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Игры и тяжёлые CDN</div>
                        <div className="text-xs text-muted">
                          Steam, Epic Games и Windows Update идут напрямую в обход VPN
                        </div>
                      </div>
                      <Switch
                        checked={config.cdn_games_direct}
                        onChange={(checked) => patchField("cdn_games_direct", checked)}
                        label={config.cdn_games_direct ? "Напрямую" : "По общим правилам"}
                        accent="emerald"
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Геосервисы</div>
                        <div className="text-xs text-muted">
                          Spotify, Netflix и сервисы с региональными ограничениями
                        </div>
                        {isDpiOnly && config.geo_services_mode === "always_vpn" && (
                          <div className="mt-1 text-[11px] text-amber-300/90">
                            Без VPN используется SmartDNS / напрямую (настройка VPN сохранена)
                          </div>
                        )}
                      </div>
                      <SegmentedControl
                        value={isDpiOnly && config.geo_services_mode === "always_vpn" ? "auto_region" : config.geo_services_mode}
                        options={geoServicesOptions}
                        onChange={(v) => patchField("geo_services_mode", v)}
                      />
                    </div>
                  </section>

                  {/* Block 3: Transport */}
                  <section className="divide-y divide-subtle rounded-xl border border-subtle bg-surface">
                    <div className="px-4 py-2.5">
                      <h2 className="text-[11px] font-medium uppercase tracking-wider text-muted">
                        Транспорт
                      </h2>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="text-sm font-medium text-primary">Telegram</div>
                        <div className="text-xs text-muted">
                          Встроенный WS-прокси (MTProto), VPN или напрямую
                        </div>
                        {isDpiOnly && config.telegram_route === "vpn" && (
                          <div className="mt-1 text-[11px] text-amber-300/90">
                            Без VPN используется WS-прокси (настройка VPN сохранена)
                          </div>
                        )}
                      </div>
                      <SegmentedControl
                        value={isDpiOnly && config.telegram_route === "vpn" ? "ws_proxy" : config.telegram_route}
                        options={telegramOptions}
                        onChange={(v) => patchField("telegram_route", v)}
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-4 p-4">
                      <div>
                        <div className="flex items-center gap-1.5 text-sm font-medium text-primary">
                          <span>QUIC (UDP/443)</span>
                          <InfoTip text="Блокировка QUIC заставляет браузер сразу открывать TCP вместо ожидания таймаута UDP на ТСПУ." />
                        </div>
                        <div className="text-xs text-muted">
                          Переводит браузеры на TCP/TLS, чтобы сайты не подвисали на UDP
                        </div>
                      </div>
                      <SegmentedControl
                        value={config.quic_policy}
                        options={QUIC_OPTS}
                        onChange={(v) => patchField("quic_policy", v)}
                      />
                    </div>
                  </section>

                  <DpiStrategiesDropdown
                    info={config.dpi_strategies}
                    onUpdated={(next) =>
                      setConfig((prev) => (prev ? { ...prev, dpi_strategies: next } : prev))
                    }
                  />
                </div>
              )
            )}
          </div>

          {/* Rules and exceptions */}
          <section className="overflow-hidden rounded-xl border border-subtle bg-surface xl:col-span-5">
            <button
              type="button"
              onClick={() => setRulesOpen((v) => !v)}
              className="flex w-full items-center justify-between px-4 py-3 text-left transition-colors duration-150 hover:bg-hover/60"
            >
              <span className="flex items-center gap-2 text-sm font-medium text-primary tabular-nums">
                {rulesOpen ? (
                  <ChevronDown className="h-4 w-4 text-muted" />
                ) : (
                  <ChevronRight className="h-4 w-4 text-muted" />
                )}
                Правила и исключения ({visiblePolicies.length})
              </span>
              <span className="text-xs text-muted">
                {rulesOpen ? "Свернуть" : "Развернуть"}
              </span>
            </button>

            {rulesOpen && (
              <div className="space-y-3 border-t border-subtle p-4">
                <form onSubmit={handleAddPolicy} className="flex flex-wrap gap-2">
                  <select
                    value={newScope}
                    onChange={(e) => setNewScope(e.target.value)}
                    aria-label="Тип исключения"
                    className="h-8 rounded-lg border border-subtle bg-canvas px-2.5 text-xs text-primary transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                  >
                    <option value="domain">Сайт</option>
                    <option value="app">Программа</option>
                    <option value="service">Сервис</option>
                    <option value="country">Страна</option>
                  </select>
                  <input
                    type="text"
                    value={newTarget}
                    onChange={(e) => setNewTarget(e.target.value)}
                    placeholder={newScope === "app" ? "discord.exe" : "example.com"}
                    className="h-8 min-w-[160px] flex-1 rounded-lg border border-subtle bg-canvas px-3 font-mono text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                  />
                  <select
                    value={newAction}
                    onChange={(e) => setNewAction(e.target.value)}
                    aria-label="Маршрут исключения"
                    className="h-8 rounded-lg border border-subtle bg-canvas px-2.5 text-xs text-primary transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                  >
                    <option value="direct">Напрямую</option>
                    <option value="dpi">DPI</option>
                    {!isDpiOnly && <option value="vpn">VPN</option>}
                    {!isDpiOnly && <option value="tcp_vpn">TCP → VPN</option>}
                  </select>
                  <button
                    type="submit"
                    disabled={addingPolicy || !newTarget.trim()}
                    className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg bg-blue-600 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-50"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>Добавить</span>
                  </button>
                </form>

                <div className="flex flex-wrap items-center gap-2.5">
                  <div className="relative min-w-[180px] flex-1">
                    <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                    <input
                      type="text"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Поиск по сайту, программе или маршруту..."
                      className="h-8 w-full rounded-lg border border-subtle bg-canvas pl-8 pr-3 text-xs text-primary placeholder:text-muted transition-colors duration-150 focus-visible:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/30"
                    />
                  </div>
                  <SegmentedControl
                    value={scopeFilter}
                    options={SCOPE_FILTER_OPTS}
                    onChange={setScopeFilter}
                  />
                </div>

                {loadingPolicies && policies.length === 0 ? (
                  <SkeletonRows count={4} heightClass="h-10" roundedClass="rounded-lg" />
                ) : filteredPolicies.length === 0 ? (
                  <EmptyState
                    icon={Route}
                    title="Исключений пока нет"
                    description="Добавьте правило выше, чтобы вручную закрепить маршрут для сайта или программы."
                    className="py-6"
                  />
                ) : (
                  <div className="overflow-x-auto rounded-xl border border-subtle bg-canvas">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-subtle bg-table-head text-[11px] uppercase tracking-wider text-muted">
                        <tr>
                          <th className="px-3 py-2 font-medium">Тип</th>
                          <th className="px-3 py-2 font-medium">Цель</th>
                          <th className="px-3 py-2 font-medium">Маршрут</th>
                          <th className="px-3 py-2 font-medium">Источник</th>
                          <th className="w-10 px-3 py-2 text-right font-medium"></th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-subtle">
                        {filteredPolicies.map((p) => {
                          const badgeCls =
                            ACTION_BADGES[p.action] ?? "border-subtle bg-elevated text-secondary";
                          const inactiveInDpiOnly =
                            isDpiOnly && (p.action === "vpn" || p.action === "tcp_vpn" || p.action === "ai");
                          return (
                            <tr
                              key={`${p.source}:${p.scope}:${p.target}`}
                              className={`group transition-colors duration-150 hover:bg-hover/55 ${
                                inactiveInDpiOnly ? "opacity-55" : ""
                              }`}
                            >
                              <td className="px-3 py-2 text-[11px] text-secondary">
                                {SCOPE_LABELS[p.scope] ?? p.scope}
                              </td>
                              <td className="px-3 py-2 font-mono text-primary">{p.target}</td>
                              <td className="px-3 py-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span
                                    className={`inline-block rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none ${badgeCls}`}
                                  >
                                    {ACTION_LABELS[p.action] ?? p.action}
                                  </span>
                                  {inactiveInDpiOnly && (
                                    <span className="text-[10px] text-muted">неактивно без VPN</span>
                                  )}
                                </div>
                              </td>
                              <td className="px-3 py-2 text-[11px] text-muted">
                                {SOURCE_LABELS[p.source] ?? "Авто"}
                              </td>
                              <td className="px-3 py-2 text-right">
                                <button
                                  type="button"
                                  onClick={() => void handleDeletePolicy(p)}
                                  title="Удалить исключение"
                                  aria-label={`Удалить исключение ${p.target}`}
                                  className="rounded-md p-1 text-muted opacity-60 transition-colors duration-150 hover:bg-rose-500/15 hover:text-rose-400 group-hover:opacity-100"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
