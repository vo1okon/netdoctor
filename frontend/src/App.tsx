import { useEffect, useState } from "react";
import { AppShell } from "./components/AppShell";
import { ToastStack } from "./components/Toast";
import { AppStateProvider, useAppState } from "./context/AppStateContext";
import { AppsPage } from "./pages/AppsPage";
import { DnsDpiPage } from "./pages/DnsDpiPage";
import { HomePage } from "./pages/HomePage";
import { MonitorPage } from "./pages/MonitorPage";
import { RoutingPage } from "./pages/RoutingPage";
import { SettingsPage } from "./pages/SettingsPage";
import { VpnPage } from "./pages/VpnPage";
import type { NavTab } from "./types";

const EXPERT_TABS: ReadonlySet<NavTab> = new Set(["routing", "monitor", "dns_dpi"]);

function AppContent() {
  const [activeTab, setActiveTab] = useState<NavTab>("home");
  const { status, toasts, dismissToast } = useAppState();

  useEffect(() => {
    if (status && !status.expert_mode && EXPERT_TABS.has(activeTab)) {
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
    if (activeTab === "routing") {
      return <RoutingPage />;
    }
    if (activeTab === "monitor") {
      return <MonitorPage />;
    }
    return <DnsDpiPage />;
  };

  return (
    <>
      <AppShell activeTab={activeTab} onSelectTab={setActiveTab} status={status}>
        <div key={activeTab} className="animate-fade-slide-in flex min-h-0 flex-1 flex-col overflow-hidden">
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
