import React from "react";
import { NavLink, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  Boxes,
  Clock,
  Crosshair,
  ExternalLink,
  Flame,
  LayoutDashboard,
  Network,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Users,
} from "lucide-react";
import { fetchDashboardFilters } from "../api/dashboardV2.js";
import { fetchReady } from "../api/soc.js";

const DESIGN_URL = import.meta.env.VITE_DESIGN_URL || "https://dw-design.caelestial.cv";

export const FILTER_KEYS = ["capture_session", "full_date", "hour", "attack_cat", "proto", "service", "src_ip", "dst_ip"];

const MAIN_NAV = [
  { to: "/", label: "Tổng quan (KPI)", icon: LayoutDashboard, end: true },
  { to: "/attack", label: "A. Attack Analysis", icon: ShieldAlert },
  { to: "/temporal", label: "B. Temporal Analysis", icon: Clock },
  { to: "/network", label: "C. Network Traffic", icon: Network },
  { to: "/hosts", label: "D. Nguồn & Đích", icon: Users },
  { to: "/behavior", label: "E. Behavior Analysis", icon: Flame },
  { to: "/olap-main", label: "F. OLAP & Pivot", icon: Boxes },
];

const EXTRA_NAV = [
  { to: "/incident-response", label: "Xử lý tấn công", icon: Siren },
  { to: "/investigation", label: "Điều tra IP", icon: Search },
  { to: "/threat-hunting", label: "Săn mối đe doạ", icon: Radar },
  { to: "/sources-targets", label: "Ma trận nguồn × đích", icon: Crosshair },
  { to: "/detection-performance", label: "Hiệu quả mô hình ML", icon: Activity },
  { to: "/olap", label: "OLAP & SQL nâng cao", icon: Boxes },
];

export function useDashboardFilters() {
  const [searchParams, setSearchParams] = useSearchParams();
  const filters = {};
  for (const k of FILTER_KEYS) {
    const v = searchParams.get(k);
    if (v) filters[k] = v;
  }

  const searchString = (() => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) p.set(k, v);
    const s = p.toString();
    return s ? `?${s}` : "";
  })();

  const setFilter = (k, v) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (v === "" || v === null || v === undefined) next.delete(k);
        else next.set(k, String(v));
        return next;
      },
      { replace: true }
    );
  };

  const resetFilters = () => setSearchParams(new URLSearchParams(), { replace: true });

  return { filters, searchString, setFilter, resetFilters };
}

export function DashboardShell({ filters, searchString, setFilter, resetFilters, children }) {
  const ready = useQuery({ queryKey: ["readyz"], queryFn: fetchReady, refetchInterval: 30_000, retry: 0 });
  const filterOpts = useQuery({ queryKey: ["d2-filters"], queryFn: fetchDashboardFilters, staleTime: 60_000 });
  const isReady = ready.data?.status === "ready";
  const hasFilters = Object.keys(filters).length > 0;

  return (
    <div className="app-shell">
      <aside className="sidebar" style={{ overflowY: "auto" }}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={18} /></div>
          <div>
            <div className="brand-title">UNSW-NB15 SOC</div>
            <div className="brand-sub">Dashboard phân tích</div>
          </div>
        </div>

        <div>
          <div className="nav-group-label">Phân tích chính (A–F)</div>
          <nav className="nav-list">
            {MAIN_NAV.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={`${item.to}${searchString}`}
                  end={item.end}
                  className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
                >
                  <Icon size={15} />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div>
          <div className="nav-group-label">An ninh bổ sung</div>
          <nav className="nav-list">
            {EXTRA_NAV.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={`${item.to}${searchString}`}
                  className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
                >
                  <Icon size={15} />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <a className="btn btn-primary" style={{ justifyContent: "center", fontSize: 12 }} href={DESIGN_URL} target="_blank" rel="noreferrer">
            Thiết kế hệ thống <ExternalLink size={12} />
          </a>
          <div style={{ fontSize: 11 }}>
            <span className={`status-dot ${isReady ? "ok" : "err"}`} />
            {ready.isLoading ? "Đang kiểm tra API…" : isReady ? "Warehouse Ready" : "API chưa sẵn sàng"}
          </div>
        </div>
      </aside>

      <div className="main-area">
        <div className="filter-bar">
          <div className="filter-group">
            <label className="filter-label">Đợt</label>
            <select className="control" style={{ minWidth: 96 }} value={filters.capture_session || ""} onChange={(e) => setFilter("capture_session", e.target.value)}>
              <option value="">Tất cả</option>
              {(filterOpts.data?.sessions || [1, 2]).map((s) => <option key={s} value={s}>Đợt {s}</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Ngày (UTC)</label>
            <select className="control mono" style={{ minWidth: 116 }} value={filters.full_date || ""} onChange={(e) => setFilter("full_date", e.target.value)}>
              <option value="">Tất cả</option>
              {(filterOpts.data?.dates || []).map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Giờ</label>
            <select className="control mono" style={{ minWidth: 84 }} value={filters.hour || ""} onChange={(e) => setFilter("hour", e.target.value)}>
              <option value="">Cả ngày</option>
              {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, "0")}h</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Loại tấn công</label>
            <select className="control" style={{ minWidth: 124 }} value={filters.attack_cat || ""} onChange={(e) => setFilter("attack_cat", e.target.value)}>
              <option value="">Tất cả</option>
              {(filterOpts.data?.attack_cats || []).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Proto</label>
            <select className="control mono" style={{ minWidth: 84 }} value={filters.proto || ""} onChange={(e) => setFilter("proto", e.target.value)}>
              <option value="">Tất cả</option>
              {(filterOpts.data?.protos || []).map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Service</label>
            <select className="control mono" style={{ minWidth: 86 }} value={filters.service || ""} onChange={(e) => setFilter("service", e.target.value)}>
              <option value="">Tất cả</option>
              {(filterOpts.data?.services || []).map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="filter-group">
            <label className="filter-label">Src IP</label>
            <input className="control mono" style={{ minWidth: 112 }} placeholder="175.45..." value={filters.src_ip || ""} onChange={(e) => setFilter("src_ip", e.target.value.trim())} />
          </div>
          <div className="filter-group">
            <label className="filter-label">Dst IP</label>
            <input className="control mono" style={{ minWidth: 112 }} placeholder="149.171..." value={filters.dst_ip || ""} onChange={(e) => setFilter("dst_ip", e.target.value.trim())} />
          </div>
          <div style={{ marginLeft: "auto", display: "flex", gap: 6, alignItems: "center", paddingTop: 14 }}>
            <span className="badge badge-info mono">UTC</span>
            <button type="button" className="btn" disabled={!hasFilters} onClick={resetFilters}>
              <RotateCcw size={13} /> Xoá lọc
            </button>
          </div>
        </div>

        <main className="page">{children}</main>
      </div>
    </div>
  );
}
