import { apiClient, buildQueryParams } from "./client.js";

export async function fetchDashboardFilters() {
  const { data } = await apiClient.get("/api/v1/dashboard/filters");
  return data;
}

export async function fetchDashboardOverview(filters) {
  const { data } = await apiClient.get("/api/v1/dashboard/overview", { params: buildQueryParams(filters) });
  return data;
}

export async function fetchDashboardTemporal(filters) {
  const { data } = await apiClient.get("/api/v1/dashboard/temporal", { params: buildQueryParams(filters) });
  return data;
}

export async function fetchDashboardNetwork(filters) {
  const { data } = await apiClient.get("/api/v1/dashboard/network", { params: buildQueryParams(filters) });
  return data;
}

export async function fetchDashboardHosts(filters) {
  const { data } = await apiClient.get("/api/v1/dashboard/hosts", { params: buildQueryParams(filters) });
  return data;
}

export async function fetchDashboardBehavior(filters) {
  const { data } = await apiClient.get("/api/v1/dashboard/behavior", {
    params: buildQueryParams({ capture_session: filters.capture_session }),
  });
  return data;
}

export async function fetchDashboardOlap(params) {
  const { data } = await apiClient.get("/api/v1/dashboard/olap", { params: buildQueryParams(params) });
  return data;
}

export async function fetchDashboardFlows(params) {
  const { data } = await apiClient.get("/api/v1/dashboard/flows", { params: buildQueryParams(params) });
  return data;
}

export async function simulateFuzzyResponse(payload) {
  const { data } = await apiClient.post("/api/v1/response/fuzzy/simulate", payload);
  return data;
}

export async function fetchFuzzyLive(params) {
  const { data } = await apiClient.get("/api/v1/response/fuzzy/live", { params: buildQueryParams(params) });
  return data;
}

export async function fetchTcnStatus() {
  const { data } = await apiClient.get("/api/v1/tcn/status");
  return data;
}

export async function fetchTcnSavedMetrics() {
  const { data } = await apiClient.get("/api/v1/tcn/metrics");
  return data;
}

export async function runTcnSample(payload) {
  const { data } = await apiClient.post("/api/v1/tcn/detect-sample", payload, { timeout: 120_000 });
  return data;
}

export async function runTcnUpload(file) {
  const content = await file.text();
  const { data } = await apiClient.post("/api/v1/tcn/detect-upload", content, {
    timeout: 120_000,
    headers: {
      "Content-Type": "text/csv",
      "X-Filename": file.name,
    },
  });
  return data;
}
