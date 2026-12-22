import axios from "axios";

const baseURL = import.meta.env.VITE_API_BASE_URL || "";

export const apiClient = axios.create({
  baseURL,
  timeout: 20_000,
  headers: {
    Accept: "application/json",
  },
});

export function buildQueryParams(filters = {}, extra = {}) {
  const params = {};
  const merged = { ...filters, ...extra };
  for (const [key, value] of Object.entries(merged)) {
    if (value !== undefined && value !== null && value !== "") {
      params[key] = value;
    }
  }
  return params;
}
