import { useEffect, useRef, useState } from "react";
import { api } from "./api/client";
import { AppShell } from "./components/AppShell";
import {
  isOnboardingCompleted,
  markOnboardingCompleted,
  OnboardingModal,
} from "./components/OnboardingModal";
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
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const onboardingCheckedRef = useRef(false);
  const { status, setVpnOverview, toasts, dismissToast } = useAppState();

  useEffect(() => {
    if (status && !status.expert_mode && EXPERT_TABS.has(activeTab)) {
      setActiveTab("home");
    }
  }, [status, activeTab]);

  useEffect(() => {
    if (onboardingCheckedRef.current || !status) return;
    if (isOnboardingCompleted()) {
      onboardingCheckedRef.current = true;
      return;
    }

    if (status.running || (status.counts?.subscriptions ?? 0) > 0) {
      onboardingCheckedRef.current = true;
      markOnboardingCompleted();
      return;
    }

    let cancelled = false;
    void (async () => {
      try {
        const overview = await api.getVpnOverview();
        if (cancelled) return;
        onboardingCheckedRef.current = true;
        setVpnOverview((prev) => prev ?? overview);
        const hasSubs = (overview.subscriptions?.length ?? 0) > 0;
        if (hasSubs) {
          markOnboardingCompleted();
        } else {
          setOnboardingOpen(true);
        }
      } catch {
        // Do not nag user if VPN overview failed to load on startup
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [status, setVpnOverview]);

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
      return <SettingsPage onOpenOnboarding={() => setOnboardingOpen(true)} />;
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
      <OnboardingModal open={onboardingOpen} onClose={() => setOnboardingOpen(false)} />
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
