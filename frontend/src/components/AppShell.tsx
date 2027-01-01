import { useEffect, useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  AppWindow,
  Globe,
  HelpCircle,
  Home,
  Loader2,
  RotateCw,
  Route,
  Settings,
  SlidersHorizontal,
} from "lucide-react";
import { api } from "../api/client";
import { useAppState } from "../context/AppStateContext";
import type { NavTab, StatusResponse } from "../types";
import { formatNodeDisplayName } from "../utils/vpnFormat";
import { BrandMark } from "./BrandMark";
import { HelpGuideModal } from "./HelpGuideModal";

interface AppShellProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  status: StatusResponse | null;
  children: ReactNode;
}

const BASIC_ITEMS: Array<{ id: NavTab; label: string; icon: typeof Home }> = [
  { id: "home", label: "Главная", icon: Home },
  { id: "apps", label: "Программы", icon: AppWindow },
  { id: "vpn", label: "VPN", icon: Globe },
  { id: "settings", label: "Настройки", icon: Settings },
];

const EXPERT_ITEMS: Array<{ id: NavTab; label: string; icon: typeof Route }> = [
  { id: "routing", label: "Маршрутизация", icon: Route },
  { id: "monitor", label: "Монитор сети", icon: Activity },
  { id: "dns_dpi", label: "DNS и DPI", icon: SlidersHorizontal },
];

export function AppShell({ activeTab, onSelectTab, status, children }: AppShellProps) {
  const { pushToast, refreshStatus } = useAppState();
  const [restarting, setRestarting] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [isWebView, setIsWebView] = useState(
    () =>
      typeof window !== "undefined" &&
      Boolean(
        window.pywebview ||
          (window as unknown as { chrome?: { webview?: unknown } }).chrome?.webview
      )
  );
  const isRunning = Boolean(status?.running);

  useEffect(() => {
    const onReady = () => setIsWebView(true);
    window.addEventListener("pywebviewready", onReady);
    return () => window.removeEventListener("pywebviewready", onReady);
  }, []);

  useEffect(() => {
    // Prevent WebView2 initial auto-focus ring on the first nav button before Tab is pressed.
    const el = document.activeElement;
    if (el instanceof HTMLElement && el.closest("aside nav")) {
      el.blur();
    }
  }, []);
  const expertMode = Boolean(status?.expert_mode);
  const activeNode = status?.active_main_node;
  const showRestartBanner = Boolean(status?.running && status?.restart_required);
  const formattedNode = activeNode
    ? formatNodeDisplayName(activeNode.display_name, activeNode.tag, activeNode.region)
    : null;

  const handleRestartStack = async () => {
    if (restarting) return;
    setRestarting(true);
    try {
      const res = await api.restartStack();
      if (res.ok) {
        pushToast("info", res.message || "Защита перезапущена");
      } else {
        pushToast("error", res.message || "Не удалось перезапустить защиту");
      }
      await refreshStatus();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Не удалось перезапустить защиту");
    } finally {
      setRestarting(false);
    }
  };

  return (
    <div className="flex h-screen w-full overflow-hidden bg-canvas text-primary select-none">
      <aside className="flex w-[224px] shrink-0 flex-col border-r border-subtle bg-sidebar">
        {!isWebView && (
          <div className="flex items-center gap-2.5 border-b border-subtle px-4 py-3.5">
            <BrandMark size={24} />
            <span className="text-sm font-semibold tracking-tight text-primary">Tako</span>
          </div>
        )}
        <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 pt-3 pb-3">
          {BASIC_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSelectTab(item.id)}
                className={`flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-sm transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45 ${
                  active
                    ? "bg-elevated font-medium text-primary"
                    : "text-secondary hover:bg-hover/60 hover:text-primary"
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? "text-primary" : "text-muted"}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}

          {expertMode && (
            <div className="pt-3">
              <div className="mx-1.5 mb-2 border-t border-subtle pt-3">
                <span className="text-[10px] font-medium uppercase tracking-wider text-muted">
                  Эксперт
                </span>
              </div>
              <div className="space-y-1">
                {EXPERT_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={active ? "page" : undefined}
                      onClick={() => onSelectTab(item.id)}
                      className={`flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-sm transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45 ${
                        active
                          ? "bg-elevated font-medium text-primary"
                          : "text-secondary hover:bg-hover/60 hover:text-primary"
                      }`}
                    >
                      <Icon className={`h-4 w-4 shrink-0 ${active ? "text-violet-300" : "text-muted"}`} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </nav>

        <div className="space-y-1.5 border-t border-subtle p-3.5">
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`h-2 w-2 shrink-0 rounded-full transition-colors duration-150 ${
                isRunning ? "bg-emerald-400" : "bg-zinc-500"
              }`}
            />
            <span className="font-medium text-primary">
              {isRunning ? "Защита активна" : "Остановлена"}
            </span>
          </div>
          {status?.stack_mode === "hybrid" && activeNode && formattedNode ? (
            <div className="flex items-center justify-between gap-2 text-[11px] text-secondary">
              <div className="flex min-w-0 items-center gap-1.5">
                <span className="shrink-0 rounded-md border border-blue-500/25 bg-blue-500/10 px-1 py-0.5 font-mono text-[9px] font-semibold uppercase leading-none text-blue-300">
                  {formattedNode.code}
                </span>
                <span className="truncate font-mono text-blue-300" title={formattedNode.name}>
                  {formattedNode.name}
                </span>
              </div>
              {activeNode.ping_ms !== null && (
                <span className="shrink-0 font-mono text-muted tabular-nums">
                  {Math.round(activeNode.ping_ms)} ms
                </span>
              )}
            </div>
          ) : (
            <div className="text-[11px] text-muted">
              {status?.stack_mode === "dpi_only" ? "Режим: без VPN" : "VPN-нода не выбрана"}
            </div>
          )}
          <div className="flex items-center justify-between gap-2 border-t border-subtle pt-2.5">
            <span className="rounded-md border border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] leading-none text-secondary tabular-nums">
              v{status?.version ?? "0.7.13"}
            </span>
            <button
              type="button"
              onClick={() => setHelpOpen(true)}
              className="inline-flex h-7 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-secondary transition-colors duration-150 hover:bg-hover hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/45"
            >
              <HelpCircle className="h-3.5 w-3.5" />
              <span>Справка</span>
            </button>
          </div>
        </div>
      </aside>

      <div className="flex h-screen min-w-0 flex-1 flex-col overflow-hidden">
        {showRestartBanner && (
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-amber-500/25 bg-amber-500/[0.08] px-6 py-2.5 text-xs text-amber-100">
            <div className="flex min-w-0 items-center gap-2.5">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
              <span className="leading-snug">
                Настройки сохранены. Перезапустите защиту, чтобы они заработали.
              </span>
            </div>
            <button
              type="button"
              disabled={restarting}
              onClick={() => void handleRestartStack()}
              className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg bg-amber-500 px-3 text-xs font-medium text-zinc-950 transition-colors duration-150 hover:bg-amber-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400/60 disabled:opacity-60"
            >
              {restarting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCw className="h-3.5 w-3.5" />
              )}
              <span>Перезапустить защиту</span>
            </button>
          </div>
        )}
        <main className="flex min-h-0 flex-1 flex-col overflow-hidden select-text">
          {children}
        </main>
      </div>
      <HelpGuideModal open={helpOpen} onClose={() => setHelpOpen(false)} />
    </div>
  );
}
