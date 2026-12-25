import { useEffect, useState } from "react";
import { AppShell } from "./components/AppShell";
import { ToastStack } from "./components/Toast";
import { AppStateProvider, useAppState } from "./context/AppStateContext";
import { AppsPage } from "./pages/AppsPage";
import { HomePage } from "./pages/HomePage";
import { SettingsPage } from "./pages/SettingsPage";
import { VpnPage } from "./pages/VpnPage";
import type { NavTab } from "./types";

const EXPERT_STUBS: Record<string, { title: string; desc: string }> = {
  routing: {
    title: "Маршрутизация",
    desc: "Редактор политик PolicyEngine (домены, приложения, сервисы, регионы) будет добавлен на Шаге B.2.",
  },
  monitor: {
    title: "Монитор сети",
    desc: "Таблица живых сокетов, фильтры и события автопереключения появятся на Шаге B.2.",
  },
  dns_dpi: {
    title: "DNS и DPI",
    desc: "Каталог DoH/SmartDNS и статистика стратегий StrategyRanker появятся на Шаге B.2.",
  },
};

function AppContent() {
  const [activeTab, setActiveTab] = useState<NavTab>("home");
  const { status, toasts, dismissToast } = useAppState();

  useEffect(() => {
    if (status && !status.expert_mode && activeTab in EXPERT_STUBS) {
      setActiveTab("home");
    }
  }, [status, activeTab]);

  const renderContent = () => {
    if (activeTab === "home") {
      return <HomePage onNavigate={setActiveTab} />;
    }
    if (activeTab === "apps") {
      return <AppsPage />;
    }
    if (activeTab === "vpn") {
      return <VpnPage />;
    }
    if (activeTab === "settings") {
      return <SettingsPage />;
    }
    const stub = EXPERT_STUBS[activeTab];
    return (
      <div className="mx-auto max-w-2xl rounded-lg border border-[#27272A] bg-[#111114] p-8 text-center space-y-2 mt-10">
        <span className="inline-block rounded border border-[#A855F7]/30 bg-[#A855F7]/10 px-2 py-0.5 font-mono text-[11px] text-[#C084FC]">
          Шаг B.2
        </span>
        <h1 className="text-lg font-semibold text-zinc-100">{stub?.title ?? "Эксперт"}</h1>
        <p className="text-sm text-zinc-400">{stub?.desc}</p>
      </div>
    );
  };

  return (
    <>
      <AppShell activeTab={activeTab} onSelectTab={setActiveTab} status={status}>
        <div key={activeTab} className="animate-fade-slide-in">
          {renderContent()}
        </div>
      </AppShell>
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}

export default function App() {
  return (
    <AppStateProvider>
      <AppContent />
    </AppStateProvider>
  );
}
