import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { DashboardShell, useDashboardFilters } from "../components/DashboardShell.jsx";
import { AttackInsightsPage } from "../pages/AttackInsightsPage.jsx";
import { DetectionPerformancePage } from "../pages/DetectionPerformancePage.jsx";
import {
  AttackAnalysisPage,
  BehaviorAnalysisPage,
  HostsAnalysisPage,
  MainOverviewPage,
  NetworkTrafficPage,
  OlapMainPage,
  TemporalAnalysisPage,
} from "../pages/DashboardPages.jsx";
import { IncidentResponsePage } from "../pages/IncidentResponsePage.jsx";
import { InvestigationPage } from "../pages/InvestigationPage.jsx";
import { OlapAnalyticsPage } from "../pages/OlapAnalyticsPage.jsx";
import { OverviewPage } from "../pages/OverviewPage.jsx";
import { SourcesTargetsPage } from "../pages/SourcesTargetsPage.jsx";
import { TemporalTcnPage } from "../pages/TemporalTcnPage.jsx";
import { ThreatHuntingPage } from "../pages/ThreatHuntingPage.jsx";

function mapToLegacyFilters(f) {
  return {
    capture_session: f.capture_session,
    src_ip: f.src_ip,
    dst_ip: f.dst_ip,
    attack_category: f.attack_cat && f.attack_cat !== "Normal" ? f.attack_cat : undefined,
  };
}

export default function App() {
  const { filters, searchString, setFilter, resetFilters } = useDashboardFilters();
  const legacyFilters = mapToLegacyFilters(filters);

  return (
    <DashboardShell
      filters={filters}
      searchString={searchString}
      setFilter={setFilter}
      resetFilters={resetFilters}
    >
      <Routes>
        {/* Main Dashboard pages (A–F per docs/DASHBOARD_CHINH.md) */}
        <Route path="/" element={<MainOverviewPage filters={filters} searchString={searchString} />} />
        <Route path="/attack" element={<AttackAnalysisPage filters={filters} setFilter={setFilter} />} />
        <Route path="/temporal" element={<TemporalAnalysisPage filters={filters} />} />
        <Route path="/network" element={<NetworkTrafficPage filters={filters} setFilter={setFilter} />} />
        <Route path="/hosts" element={<HostsAnalysisPage filters={filters} setFilter={setFilter} searchString={searchString} />} />
        <Route path="/behavior" element={<BehaviorAnalysisPage filters={filters} />} />
        <Route path="/olap-main" element={<OlapMainPage filters={filters} />} />

        {/* Supporting SOC sub-pages */}
        <Route path="/overview" element={<OverviewPage filters={legacyFilters} />} />
        <Route path="/incident-response" element={<IncidentResponsePage filters={legacyFilters} searchString={searchString} />} />
        <Route path="/attack-insights" element={<AttackInsightsPage filters={legacyFilters} searchString={searchString} />} />
        <Route path="/threat-hunting" element={<Navigate to="/" replace />} />
        <Route path="/olap" element={<Navigate to="/olap-main" replace />} />
        <Route path="/sources-targets" element={<SourcesTargetsPage filters={legacyFilters} searchString={searchString} />} />
        <Route path="/investigation" element={<InvestigationPage filters={legacyFilters} />} />
        <Route path="/temporal-tcn" element={<TemporalTcnPage />} />
        <Route path="/detection-performance" element={<DetectionPerformancePage filters={legacyFilters} searchString={searchString} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </DashboardShell>
  );
}
