import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "../components/AppShell.jsx";
import { useFilters } from "../hooks/useFilters.js";
import { AttackInsightsPage } from "../pages/AttackInsightsPage.jsx";
import { DetectionPerformancePage } from "../pages/DetectionPerformancePage.jsx";
import { IncidentResponsePage } from "../pages/IncidentResponsePage.jsx";
import { InvestigationPage } from "../pages/InvestigationPage.jsx";
import { OlapAnalyticsPage } from "../pages/OlapAnalyticsPage.jsx";
import { OverviewPage } from "../pages/OverviewPage.jsx";
import { SourcesTargetsPage } from "../pages/SourcesTargetsPage.jsx";
import { ThreatHuntingPage } from "../pages/ThreatHuntingPage.jsx";

export default function App() {
  const { filters, setFilter, resetFilters, searchString } = useFilters();

  return (
    <AppShell
      filters={filters}
      setFilter={setFilter}
      resetFilters={resetFilters}
      searchString={searchString}
    >
      <Routes>
        <Route path="/" element={<Navigate to={`/overview${searchString}`} replace />} />
        <Route path="/overview" element={<OverviewPage filters={filters} />} />
        <Route
          path="/incident-response"
          element={<IncidentResponsePage filters={filters} searchString={searchString} />}
        />
        <Route
          path="/attack-insights"
          element={<AttackInsightsPage filters={filters} searchString={searchString} />}
        />
        <Route
          path="/threat-hunting"
          element={<ThreatHuntingPage filters={filters} searchString={searchString} />}
        />
        <Route path="/olap" element={<OlapAnalyticsPage />} />
        <Route
          path="/sources-targets"
          element={<SourcesTargetsPage filters={filters} searchString={searchString} />}
        />
        <Route path="/investigation" element={<InvestigationPage filters={filters} />} />
        <Route
          path="/detection-performance"
          element={<DetectionPerformancePage filters={filters} searchString={searchString} />}
        />
        <Route path="*" element={<Navigate to={`/overview${searchString}`} replace />} />
      </Routes>
    </AppShell>
  );
}
