import React from "react";
import { NavLink } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, Boxes, Clock, Crosshair, Radar, Search, ShieldAlert, ShieldCheck, Siren } from "lucide-react";
import { fetchReady } from "../api/soc.js";
import { FilterBar } from "./FilterBar.jsx";

const NAV_ITEMS = [
  { to: "/overview", label: "Tổng quan", icon: ShieldAlert },
  { to: "/incident-response", label: "Xử lý tấn công", icon: Siren },
  { to: "/attack-insights", label: "Thời điểm & mục tiêu", icon: Clock },
  { to: "/threat-hunting", label: "Săn mối đe doạ", icon: Radar },
  { to: "/olap", label: "OLAP & SQL", icon: Boxes },
  { to: "/sources-targets", label: "Nguồn & mục tiêu", icon: Crosshair },
  { to: "/investigation", label: "Điều tra IP", icon: Search },
  { to: "/detection-performance", label: "Hiệu quả phát hiện", icon: Activity },
];

export function AppShell({ filters, setFilter, resetFilters, searchString, children }) {
  const ready = useQuery({
    queryKey: ["readyz"],
    queryFn: fetchReady,
    refetchInterval: 30_000,
    retry: 0,
  });

  const isReady = ready.data?.status === "ready";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={18} />
          </div>
          <div>
            <div className="brand-title">UNSW-NB15 SOC</div>
            <div className="brand-sub">Warehouse & ML Analytics</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={`${item.to}${searchString}`}
                className={({ isActive }) => `nav-link${isActive ? " active" : ""}`}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div>
            <span className={`status-dot ${isReady ? "ok" : "err"}`} />
            {ready.isLoading ? "Đang kiểm tra API…" : isReady ? "Warehouse Ready" : "API / DB chưa sẵn sàng"}
          </div>
          <div className="mono" style={{ fontSize: 11 }}>
            Read-only · mart.*
          </div>
        </div>
      </aside>

      <div className="main-area">
        <FilterBar filters={filters} setFilter={setFilter} resetFilters={resetFilters} />
        <main className="page">{children}</main>
      </div>
    </div>
  );
}
