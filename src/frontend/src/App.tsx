import React, { useState } from "react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { Layout, type NavTab } from "./components/Layout";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ExplorerPage } from "./pages/ExplorerPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { SystemHealthPage } from "./pages/SystemHealthPage";

const DashboardShell: React.FC = () => {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [inspectAuditId, setInspectAuditId] = useState<string | null>(null);

  if (!user) {
    return <LoginPage />;
  }

  const handleInspectAudit = (id: string) => {
    setInspectAuditId(id);
    setActiveTab("explorer");
  };

  return (
    <Layout activeTab={activeTab} onSelectTab={setActiveTab}>
      {activeTab === "overview" && <OverviewPage onInspectAudit={handleInspectAudit} />}
      {activeTab === "explorer" && <ExplorerPage initialAuditId={inspectAuditId} />}
      {activeTab === "policies" && <PoliciesPage />}
      {activeTab === "analytics" && <AnalyticsPage />}
      {activeTab === "health" && <SystemHealthPage />}
    </Layout>
  );
};

export function App() {
  return (
    <AuthProvider>
      <DashboardShell />
    </AuthProvider>
  );
}

export default App;
