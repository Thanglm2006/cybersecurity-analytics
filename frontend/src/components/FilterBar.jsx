import React from "react";
import { RotateCcw } from "lucide-react";

const ATTACK_CATEGORIES = [
  "Reconnaissance",
  "Analysis",
  "Fuzzers",
  "Generic",
  "DoS",
  "Exploits",
  "Shellcode",
  "Backdoors",
  "Worms",
  "Unknown",
];

export function FilterBar({ filters, setFilter, resetFilters }) {
  const hasFilters = Object.keys(filters).length > 0;
  return (
    <div className="filter-bar">
      <div className="filter-group">
        <label className="filter-label" htmlFor="f-session">Capture Session</label>
        <select
          id="f-session"
          className="control"
          value={filters.capture_session || ""}
          onChange={(e) => setFilter("capture_session", e.target.value)}
        >
          <option value="">Tất cả đợt (1 & 2)</option>
          <option value="1">Đợt 1 (Tháng 01/2015)</option>
          <option value="2">Đợt 2 (Tháng 02/2015)</option>
        </select>
      </div>

      <div className="filter-group">
        <label className="filter-label" htmlFor="f-cat">Nhóm tấn công</label>
        <select
          id="f-cat"
          className="control"
          value={filters.attack_category || ""}
          onChange={(e) => setFilter("attack_category", e.target.value)}
        >
          <option value="">Tất cả nhóm</option>
          {ATTACK_CATEGORIES.map((cat) => (
            <option key={cat} value={cat}>{cat}</option>
          ))}
        </select>
      </div>

      <div className="filter-group">
        <label className="filter-label" htmlFor="f-sev">Severity</label>
        <select
          id="f-sev"
          className="control"
          value={filters.severity || ""}
          onChange={(e) => setFilter("severity", e.target.value)}
        >
          <option value="">Mọi mức</option>
          <option value="4">S4 · Critical</option>
          <option value="3">S3 · High</option>
          <option value="2">S2 · Medium</option>
          <option value="1">S1 · Low</option>
        </select>
      </div>

      <div className="filter-group">
        <label className="filter-label" htmlFor="f-src">Source IP</label>
        <input
          id="f-src"
          className="control mono"
          placeholder="vd: 175.45.176.1"
          value={filters.src_ip || ""}
          onChange={(e) => setFilter("src_ip", e.target.value.trim())}
        />
      </div>

      <div className="filter-group">
        <label className="filter-label" htmlFor="f-dst">Destination IP</label>
        <input
          id="f-dst"
          className="control mono"
          placeholder="vd: 149.171.126.10"
          value={filters.dst_ip || ""}
          onChange={(e) => setFilter("dst_ip", e.target.value.trim())}
        />
      </div>

      <div style={{ marginLeft: "auto", display: "flex", alignItems: "flex-end", paddingTop: 14 }}>
        <button type="button" className="btn" disabled={!hasFilters} onClick={resetFilters}>
          <RotateCcw size={13} /> Xoá lọc
        </button>
      </div>
    </div>
  );
}
