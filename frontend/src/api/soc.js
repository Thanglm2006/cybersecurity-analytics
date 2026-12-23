import { apiClient, buildQueryParams } from "./client.js";
import {
  AlertPageSchema,
  CategoryListSchema,
  IncidentPageSchema,
  InvestigationSchema,
  MitreTacticsSchema,
  ModelPerformanceSchema,
  MultiStageListSchema,
  NetworkPostureSchema,
  OlapAnalyticsSchema,
  OlapDiceSchema,
  OlapDrilldownSchema,
  OlapRollupSchema,
  OlapSliceSchema,
  OverviewSchema,
  PeakHoursSchema,
  PlaybookListSchema,
  PortEvasionSchema,
  ProtocolProfileSchema,
  ResponseIncidentPageSchema,
  SocRulesSchema,
  SourcesTargetsSummarySchema,
  SystemListSchema,
  SystemTimelineSchema,
  TimelineSchema,
} from "./schemas.js";

export async function fetchReady() {
  const { data } = await apiClient.get("/readyz");
  return data;
}

export async function fetchOverview(filters) {
  const { data } = await apiClient.get("/api/v1/overview", { params: buildQueryParams(filters) });
  return OverviewSchema.parse(data);
}

export async function fetchTimeline(filters) {
  const { data } = await apiClient.get("/api/v1/overview/timeline", { params: buildQueryParams(filters) });
  return TimelineSchema.parse(data);
}

export async function fetchThreatsByCategory(filters) {
  const { data } = await apiClient.get("/api/v1/threats/by-category", { params: buildQueryParams(filters) });
  return CategoryListSchema.parse(data);
}

export async function fetchSourcesTargetsSummary(filters) {
  const { data } = await apiClient.get("/api/v1/sources-targets/summary", { params: buildQueryParams(filters) });
  return SourcesTargetsSummarySchema.parse(data);
}

export async function fetchInvestigation(ip, filters, { limit = 50, offset = 0 } = {}) {
  const { data } = await apiClient.get(`/api/v1/investigations/${encodeURIComponent(ip)}`, {
    params: buildQueryParams(filters, { limit, offset }),
  });
  return InvestigationSchema.parse(data);
}

export async function fetchAlerts(filters, { limit = 50, offset = 0 } = {}) {
  const { data } = await apiClient.get("/api/v1/alerts", {
    params: buildQueryParams(filters, { limit, offset }),
  });
  return AlertPageSchema.parse(data);
}

export async function fetchSocRules(filters) {
  const { data } = await apiClient.get("/api/v1/soc-rules", {
    params: buildQueryParams({ capture_session: filters.capture_session }),
  });
  return SocRulesSchema.parse(data);
}

export async function fetchModelPerformance(filters) {
  const { data } = await apiClient.get("/api/v1/model-performance", { params: buildQueryParams(filters) });
  return ModelPerformanceSchema.parse(data);
}

export async function fetchMitreTactics(filters) {
  const { data } = await apiClient.get("/api/v1/security/mitre", { params: buildQueryParams(filters) });
  return MitreTacticsSchema.parse(data);
}

export async function fetchMultiStageAttackers(filters, { limit = 25 } = {}) {
  const { data } = await apiClient.get("/api/v1/security/multi-stage", {
    params: buildQueryParams(filters, { limit }),
  });
  return MultiStageListSchema.parse(data);
}

export async function fetchNetworkPosture(filters) {
  const { data } = await apiClient.get("/api/v1/security/network-posture", {
    params: buildQueryParams({ capture_session: filters.capture_session }),
  });
  return NetworkPostureSchema.parse(data);
}

export async function fetchProtocolProfile(filters, { limit = 40 } = {}) {
  const { data } = await apiClient.get("/api/v1/security/protocol-profile", {
    params: buildQueryParams({ capture_session: filters.capture_session }, { limit }),
  });
  return ProtocolProfileSchema.parse(data);
}

export async function fetchPortEvasion(filters, { limit = 30 } = {}) {
  const { data } = await apiClient.get("/api/v1/security/port-evasion", {
    params: buildQueryParams({ capture_session: filters.capture_session, severity: filters.severity }, { limit }),
  });
  return PortEvasionSchema.parse(data);
}

export async function fetchIncidents(filters, { limit = 30, offset = 0 } = {}) {
  const { data } = await apiClient.get("/api/v1/security/incidents", {
    params: buildQueryParams(filters, { limit, offset }),
  });
  return IncidentPageSchema.parse(data);
}

export async function fetchPeakHours(filters) {
  const { data } = await apiClient.get("/api/v1/security/peak-hours", {
    params: buildQueryParams({
      capture_session: filters.capture_session,
      severity: filters.severity,
      attack_category: filters.attack_category,
    }),
  });
  return PeakHoursSchema.parse(data);
}

export async function fetchSystemProfiles(filters, { limit = 30 } = {}) {
  const { data } = await apiClient.get("/api/v1/security/systems", {
    params: buildQueryParams(
      {
        dst_ip: filters.dst_ip,
        severity: filters.severity,
        attack_category: filters.attack_category,
      },
      { limit }
    ),
  });
  return SystemListSchema.parse(data);
}

export async function fetchSystemTimeline(ip, filters) {
  const { data } = await apiClient.get(`/api/v1/security/systems/${encodeURIComponent(ip)}/timeline`, {
    params: buildQueryParams({
      capture_session: filters.capture_session,
      severity: filters.severity,
      attack_category: filters.attack_category,
    }),
  });
  return SystemTimelineSchema.parse(data);
}

export async function fetchPlaybook() {
  const { data } = await apiClient.get("/api/v1/response/playbook");
  return PlaybookListSchema.parse(data);
}

export async function fetchResponseIncidents(filters, { status = "", assetWeight = 1.0, limit = 25, offset = 0 } = {}) {
  const { data } = await apiClient.get("/api/v1/response/incidents", {
    params: buildQueryParams(filters, {
      status: status || undefined,
      asset_weight: assetWeight,
      limit,
      offset,
    }),
  });
  return ResponseIncidentPageSchema.parse(data);
}

export async function patchIncidentTriage(incidentKey, payload) {
  const { data } = await apiClient.patch(`/api/v1/response/incidents/${encodeURIComponent(incidentKey)}`, payload);
  return data;
}

export async function fetchOlapRollup() {
  const { data } = await apiClient.get("/api/v1/olap/rollup");
  return OlapRollupSchema.parse(data);
}

export async function fetchOlapDrilldown(params) {
  const { data } = await apiClient.get("/api/v1/olap/drilldown", { params: buildQueryParams(params) });
  return OlapDrilldownSchema.parse(data);
}

export async function fetchOlapSlice(params) {
  const { data } = await apiClient.get("/api/v1/olap/slice", { params: buildQueryParams(params) });
  return OlapSliceSchema.parse(data);
}

export async function fetchOlapDice(params) {
  const { data } = await apiClient.get("/api/v1/olap/dice", { params: buildQueryParams(params) });
  return OlapDiceSchema.parse(data);
}

export async function fetchOlapAnalytics() {
  const { data } = await apiClient.get("/api/v1/olap/analytics");
  return OlapAnalyticsSchema.parse(data);
}
