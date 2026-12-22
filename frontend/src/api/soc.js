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
  OverviewSchema,
  PortEvasionSchema,
  ProtocolProfileSchema,
  SocRulesSchema,
  SourcesTargetsSummarySchema,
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
