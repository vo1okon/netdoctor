import type { ReactNode } from "react";
import {
  Activity,
  AppWindow,
  Globe,
  Home,
  Route,
  Settings,
  Shield,
  SlidersHorizontal,
} from "lucide-react";
import type { NavTab, StatusResponse } from "../types";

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
  const isRunning = Boolean(status?.running);
  const expertMode = Boolean(status?.expert_mode);
  const activeNode = status?.active_main_node;

  return (
    <div className="flex h-full w-full bg-[#09090B] text-zinc-100 select-none">
      <aside className="flex w-[220px] shrink-0 flex-col border-r border-[#27272A] bg-[#0D0D10]">
        <div className="flex items-center gap-2.5 px-4 py-4 border-b border-[#27272A]">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#18181B] border border-[#27272A]">
            <Shield className="h-4 w-4 text-[#10B981]" />
          </div>
          <div className="min-w-0 flex items-center gap-2">
            <span className="text-sm font-semibold tracking-tight text-zinc-100">
              Netdoctor
            </span>
            <span className="rounded bg-[#18181B] border border-[#27272A] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 tabular-nums">
              v{status?.version ?? "0.6.1"}
            </span>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-1">
          {BASIC_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors ${
                  active
                    ? "bg-[#18181B] text-zinc-100 font-medium"
                    : "text-zinc-400 hover:bg-[#18181B]/60 hover:text-zinc-200"
                }`}
              >
                <Icon className={`h-4 w-4 ${active ? "text-zinc-100" : "text-zinc-500"}`} />
                <span>{item.label}</span>
              </button>
            );
          })}

          {expertMode && (
            <div className="pt-3">
              <div className="mx-2 mb-2 border-t border-[#27272A] pt-3">
                <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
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
                      onClick={() => onSelectTab(item.id)}
                      className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-sm transition-colors ${
                        active
                          ? "bg-[#18181B] text-zinc-100 font-medium"
                          : "text-zinc-400 hover:bg-[#18181B]/60 hover:text-zinc-200"
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon className={`h-4 w-4 shrink-0 ${active ? "text-[#A855F7]" : "text-zinc-500"}`} />
                        <span className="truncate">{item.label}</span>
                      </span>
                      <span className="shrink-0 rounded border border-[#27272A] bg-[#111114] px-1.5 py-0.5 font-mono text-[9px] text-zinc-500">
                        B.2
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </nav>

        <div className="border-t border-[#27272A] p-3 space-y-1.5">
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                isRunning ? "bg-[#10B981]" : "bg-[#71717A]"
              }`}
            />
            <span className="text-zinc-200 font-medium">
              {isRunning ? "Защита активна" : "Остановлена"}
            </span>
          </div>
          {status?.stack_mode === "hybrid" && activeNode ? (
            <div className="flex items-center justify-between gap-2 text-[11px] text-zinc-400">
              <span className="truncate font-mono text-[#3B82F6]">
                {activeNode.display_name || activeNode.tag}
              </span>
              {activeNode.ping_ms !== null && (
                <span className="shrink-0 font-mono text-zinc-500 tabular-nums">
                  {Math.round(activeNode.ping_ms)} ms
                </span>
              )}
            </div>
          ) : (
            <div className="text-[11px] text-zinc-500">
              {status?.stack_mode === "dpi_only" ? "Режим: без VPN" : "VPN-нода не выбрана"}
            </div>
          )}
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto px-6 py-5 select-text">{children}</main>
    </div>
  );
}
