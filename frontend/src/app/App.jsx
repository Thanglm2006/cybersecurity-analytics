import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "../components/AppShell.jsx";
import { useFilters } from "../hooks/useFilters.js";
import { AttackInsightsPage } from "../pages/AttackInsightsPage.jsx";
import { DetectionPerformancePage } from "../pages/DetectionPerformancePage.jsx";
import { IncidentResponsePage } from "../pages/IncidentResponsePage.jsx";
import { InvestigationPage } from "../pages/InvestigationPage.jsx";
import { MainDashboardPage } from "../pages/MainDashboardPage.jsx";
import { OlapAnalyticsPage } from "../pages/OlapAnalyticsPage.jsx";
import { OverviewPage } from "../pages/OverviewPage.jsx";
import { SourcesTargetsPage } from "../pages/SourcesTargetsPage.jsx";
import { ThreatHuntingPage } from "../pages/ThreatHuntingPage.jsx";

function SubPageLayout({ children }) {
  const { filters, setFilter, resetFilters, searchString } = useFilters();
  return (
    <AppShell
      filters={filters}
      setFilter={setFilter}
      resetFilters={resetFilters}
      searchString={searchString}
    >
      {children({ filters, searchString })}
    </AppShell>
  );
}

export default function App() {
  return (
    <Routes>
      {/* Main single-page dashboard strictly matching docs/DASHBOARD_CHINH.md */}
      <Route path="/" element={<MainDashboardPage />} />

      {/* Supporting SOC sub-pages */}
      <Route path="/overview" element={<SubPageLayout>{({ filters }) => <OverviewPage filters={filters} />}</SubPageLayout>} />
      <Route path="/incident-response" element={<SubPageLayout>{({ filters, searchString }) => <IncidentResponsePage filters={filters} searchString={searchString} />}</SubPageLayout>} />
      <Route path="/attack-insights" element={<SubPageLayout>{({ filters, searchString }) => <AttackInsightsPage filters={filters} searchString={searchString} />}</SubPageLayout>} />
      <Route path="/threat-hunting" element={<SubPageLayout>{({ filters, searchString }) => <ThreatHuntingPage filters={filters} searchString={searchString} />}</SubPageLayout>} />
      <Route path="/olap" element={<SubPageLayout>{() => <OlapAnalyticsPage />}</SubPageLayout>} />
      <Route path="/sources-targets" element={<SubPageLayout>{({ filters, searchString }) => <SourcesTargetsPage filters={filters} searchString={searchString} />}</SubPageLayout>} />
      <Route path="/investigation" element={<SubPageLayout>{({ filters }) => <InvestigationPage filters={filters} />}</SubPageLayout>} />
      <Route path="/detection-performance" element={<SubPageLayout>{({ filters, searchString }) => <DetectionPerformancePage filters={filters} searchString={searchString} />}</SubPageLayout>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
