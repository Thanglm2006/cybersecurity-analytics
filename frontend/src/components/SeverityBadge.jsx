import React from "react";

const LABELS = {
  4: "Critical",
  3: "High",
  2: "Medium",
  1: "Low",
};

export function SeverityBadge({ severity }) {
  if (!severity) return <span className="badge badge-neutral">Normal</span>;
  const cls = severity >= 4 ? "badge-sev-4" : severity === 3 ? "badge-sev-3" : severity === 2 ? "badge-sev-2" : "badge-sev-1";
  return <span className={`badge ${cls}`}>S{severity} · {LABELS[severity] || "Other"}</span>;
}

export function formatNumber(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return Number(value).toLocaleString("en-US");
}

export function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = Number(bytes);
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 10 || idx === 0 ? 0 : 1)} ${units[idx]}`;
}
