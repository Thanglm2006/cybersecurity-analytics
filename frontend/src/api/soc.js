import { apiClient, buildQueryParams } from "./client.js";
import {
  AlertPageSchema,
  CategoryListSchema,
  InvestigationSchema,
  ModelPerformanceSchema,
  OverviewSchema,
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
