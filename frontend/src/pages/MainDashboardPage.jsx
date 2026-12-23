import React, { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import {
  Activity,
  ChevronRight,
  Clock,
  ExternalLink,
  Layers,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Siren,
  X,
} from "lucide-react";
import {
  fetchDashboardBehavior,
  fetchDashboardFilters,
  fetchDashboardFlows,
  fetchDashboardHosts,
  fetchDashboardNetwork,
  fetchDashboardOlap,
  fetchDashboardOverview,
  fetchDashboardTemporal,
} from "../api/dashboardV2.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

const DESIGN_URL = import.meta.env.VITE_DESIGN_URL || "https://dw-design.caelestial.store";
const FILTER_KEYS = ["capture_session", "full_date", "hour", "attack_cat", "proto", "service", "src_ip", "dst_ip"];

const CAT_COLORS = {
  Generic: "#eab308",
  Exploits: "#f97316",
  Fuzzers: "#38bdf8",
  DoS: "#f43f5e",
  Reconnaissance: "#22c55e",
  Analysis: "#a78bfa",
  Backdoors: "#fb7185",
  Shellcode: "#ec4899",
  Worms: "#dc2626",
  Normal: "#10b981",
};

function fmtTs(ts) {
  if (!ts) return "—";
  try {
    return format(parseISO(ts), "dd/MM/yyyy HH:mm:ss");
  } catch {
    return String(ts);
  }
}

export function MainDashboardPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [metricMode, setMetricMode] = useState("flows"); // "flows" | "bytes"
  const [olapPath, setOlapPath] = useState({}); // { capture_session, full_date, hour }
  const [olapView, setOlapView] = useState("hierarchy"); // "hierarchy" | "pivot"
  const [drillModal, setDrillModal] = useState(null); // extra filter params for /flows

  const filters = useMemo(() => {
    const out = {};
    for (const k of FILTER_KEYS) {
      const v = searchParams.get(k);
      if (v) out[k] = v;
    }
    return out;
  }, [searchParams]);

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

  const resetFilters = () => {
    setSearchParams(new URLSearchParams(), { replace: true });
    setOlapPath({});
  };

  const filterOpts = useQuery({ queryKey: ["d2-filters"], queryFn: fetchDashboardFilters, staleTime: 60_000 });
  const overview = useQuery({ queryKey: ["d2-overview", filters], queryFn: () => fetchDashboardOverview(filters) });
  const temporal = useQuery({ queryKey: ["d2-temporal", filters], queryFn: () => fetchDashboardTemporal(filters) });
  const network = useQuery({ queryKey: ["d2-network", filters], queryFn: () => fetchDashboardNetwork(filters) });
  const hosts = useQuery({ queryKey: ["d2-hosts", filters], queryFn: () => fetchDashboardHosts(filters) });
  const behavior = useQuery({ queryKey: ["d2-behavior", filters.capture_session], queryFn: () => fetchDashboardBehavior(filters) });
  const olap = useQuery({
    queryKey: ["d2-olap", olapView, olapPath],
    queryFn: () => fetchDashboardOlap({ mode: olapView, ...olapPath }),
  });
  const drillFlows = useQuery({
    queryKey: ["d2-drill-flows", drillModal, filters],
    queryFn: () => fetchDashboardFlows({ ...filters, ...drillModal, limit: 60 }),
    enabled: Boolean(drillModal),
  });

  // Section A charts
  const donutOption = useMemo(() => {
    const items = overview.data?.attack_breakdown || [];
    const normVal = items.filter((r) => !r.is_attack).reduce((s, r) => s + Number(r[metricMode] || 0), 0);
    const atkVal = items.filter((r) => r.is_attack).reduce((s, r) => s + Number(r[metricMode] || 0), 0);
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "item",
        formatter: (p) => `${p.name}: <b>${metricMode === "bytes" ? formatBytes(p.value) : formatNumber(p.value)}</b> (${p.percent}%)`,
      },
      legend: { bottom: 0, textStyle: { color: "#9fb2d1", fontSize: 12 } },
      series: [
        {
          type: "pie",
          radius: ["52%", "76%"],
          center: ["50%", "44%"],
          label: { color: "#e6eefc", formatter: "{b}\n{d}%" },
          data: [
            { name: "Normal", value: normVal, itemStyle: { color: "#10b981" } },
            { name: "Attack", value: atkVal, itemStyle: { color: "#f43f5e" } },
          ],
        },
      ],
    };
  }, [overview.data, metricMode]);

  const catsBarOption = useMemo(() => {
    const items = (overview.data?.attack_breakdown || []).filter((r) => r.is_attack);
    const sorted = [...items].sort((a, b) => Number(b[metricMode] || 0) - Number(a[metricMode] || 0));
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        formatter: (params) => {
          const p = params[0];
          const val = metricMode === "bytes" ? formatBytes(p.value) : formatNumber(p.value);
          return `${p.name}: <b>${val}</b>`;
        },
      },
      grid: { left: 112, right: 24, top: 12, bottom: 26 },
      xAxis: {
        type: "value",
        axisLabel: {
          color: "#6c82a6",
          fontSize: 10,
          formatter: (v) => (metricMode === "bytes" ? formatBytes(v) : formatNumber(v)),
        },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: sorted.map((r) => r.attack_cat),
        axisLabel: { color: "#e6eefc", fontSize: 11.5 },
      },
      series: [
        {
          type: "bar",
          barMinHeight: 4, // ensures Worms (174) remains visibly clickable!
          data: sorted.map((r) => ({
            value: Number(r[metricMode] || 0),
            itemStyle: { color: CAT_COLORS[r.attack_cat] || "#f97316", borderRadius: [0, 4, 4, 0] },
          })),
        },
      ],
    };
  }, [overview.data, metricMode]);

  // Section B: Temporal trend (strictly separated per session) + heatmap
  const buildSessionTrend = (sessionNum, color) => {
    const rows = (temporal.data?.hourly || []).filter((r) => r.capture_session === sessionNum);
    const anomSet = new Set(
      (temporal.data?.anomaly_minutes || [])
        .filter((a) => a.capture_session === sessionNum)
        .map((a) => a.minute.slice(0, 13)) // YYYY-MM-DDTHH
    );
    const labels = rows.map((r) => `${r.full_date.slice(5)} ${String(r.hour).padStart(2, "0")}h${r.is_partial ? "*" : ""}`);
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 52, right: 16, top: 32, bottom: 38 },
      xAxis: { type: "category", data: labels, axisLabel: { color: "#6c82a6", fontSize: 10, rotate: 24 } },
      yAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10 }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      series: [
        {
          name: "Attacks",
          type: "line",
          smooth: true,
          symbolSize: (val, params) => {
            const row = rows[params.dataIndex];
            const key = `${row.full_date}T${String(row.hour).padStart(2, "0")}`;
            return anomSet.has(key) ? 11 : 5;
          },
          itemStyle: {
            color: (params) => {
              const row = rows[params.dataIndex];
              const key = `${row.full_date}T${String(row.hour).padStart(2, "0")}`;
              return anomSet.has(key) ? "#f43f5e" : color;
            },
          },
          lineStyle: { color, width: 2.2 },
          areaStyle: { color: sessionNum === 1 ? "rgba(56,189,248,0.12)" : "rgba(249,115,22,0.12)" },
          data: rows.map((r) => Number(r.attacks || 0)),
        },
      ],
    };
  };

  const heatmapOption = useMemo(() => {
    const rows = temporal.data?.hourly || [];
    const dates = [...new Set(rows.map((r) => r.full_date))].sort();
    const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, "0")}h`);
    let maxVal = 1;
    const data = rows.map((r) => {
      const val = Number(r.attacks || 0);
      if (val > maxVal) maxVal = val;
      return [r.hour, dates.indexOf(r.full_date), val];
    });
    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) => `${dates[p.value[1]]} · <b>${String(p.value[0]).padStart(2, "0")}:00 UTC</b><br/>Attacks: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 92, right: 16, top: 14, bottom: 48 },
      xAxis: { type: "category", data: hours, axisLabel: { color: "#9fb2d1", fontSize: 10 } },
      yAxis: { type: "category", data: dates, axisLabel: { color: "#e6eefc", fontSize: 11 } },
      visualMap: {
        min: 0,
        max: maxVal,
        orient: "horizontal",
        left: "center",
        bottom: 2,
        textStyle: { color: "#9fb2d1", fontSize: 10 },
        inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f97316", "#f43f5e"] },
      },
      series: [{ type: "heatmap", data }],
    };
  }, [temporal.data]);

  // Section C: Protocol stacked bar
  const protoOption = useMemo(() => {
    const items = network.data?.protocols || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 68, right: 18, top: 32, bottom: 26 },
      xAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10 }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      yAxis: { type: "category", inverse: true, data: items.map((r) => r.proto), axisLabel: { color: "#e6eefc", fontSize: 11 } },
      series: [
        { name: "Normal", type: "bar", stack: "p", data: items.map((r) => Number(r.normal || 0)), itemStyle: { color: "#10b981" } },
        { name: "Attack", type: "bar", stack: "p", data: items.map((r) => Number(r.attacks || 0)), itemStyle: { color: "#f43f5e", borderRadius: [0, 3, 3, 0] } },
      ],
    };
  }, [network.data]);

  // Section F: Pivot heatmap (attack_cat x proto)
  const pivotOption = useMemo(() => {
    const rows = olap.data?.pivot || [];
    const cats = [...new Set(rows.map((r) => r.attack_cat))];
    const protos = [...new Set(rows.map((r) => r.proto))];
    let maxVal = 1;
    const data = rows.map((r) => {
      const val = Number(r.attacks || 0);
      if (val > maxVal) maxVal = val;
      return [protos.indexOf(r.proto), cats.indexOf(r.attack_cat), val];
    });
    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) => `${cats[p.value[1]]} × ${protos[p.value[0]]}<br/>Attacks: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 112, right: 18, top: 14, bottom: 52 },
      xAxis: { type: "category", data: protos, axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 24 } },
      yAxis: { type: "category", data: cats, axisLabel: { color: "#e6eefc", fontSize: 11 } },
      visualMap: {
        min: 0, max: maxVal, orient: "horizontal", left: "center", bottom: 2,
        textStyle: { color: "#9fb2d1", fontSize: 10 },
        inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f43f5e"] },
      },
      series: [{ type: "heatmap", data }],
    };
  }, [olap.data]);

  const kpi = overview.data?.kpi;
  const hasFilters = Object.keys(filters).length > 0;

  return (
    <div style={{ minHeight: "100vh", background: "var(--bg-canvas)" }}>
      {/* Top compact header linking to Design Portal + Sub-pages */}
      <header className="dash-topbar">
        <div className="dash-topbar-inner">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldCheck size={20} color="#38bdf8" />
            <div>
              <div style={{ fontWeight: 700, fontSize: 15 }}>UNSW-NB15 — Giám sát & Phân tích Tấn công Mạng</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                Quy mô → Loại gì → Khi nào → Qua đâu → Ai tấn công ai → Hành vi ra sao → Đào sâu
              </div>
            </div>
          </div>
          <nav style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
            <a className="btn" href={DESIGN_URL} target="_blank" rel="noreferrer">
              Thiết kế hệ thống <ExternalLink size={12} />
            </a>
            <Link className="btn btn-primary" to="/incident-response"><Siren size={13} /> Xử lý tấn công</Link>
            <Link className="btn" to="/investigation">Điều tra IP</Link>
            <Link className="btn" to="/threat-hunting">Săn mối đe doạ</Link>
            <Link className="btn" to="/detection-performance">Hiệu quả ML</Link>
          </nav>
        </div>
      </header>

      {/* Global sticky filter bar */}
      <div className="filter-bar" style={{ padding: "10px 24px" }}>
        <div className="filter-group">
          <label className="filter-label">Đợt</label>
          <select className="control" style={{ minWidth: 104 }} value={filters.capture_session || ""} onChange={(e) => setFilter("capture_session", e.target.value)}>
            <option value="">Tất cả</option>
            {(filterOpts.data?.sessions || [1, 2]).map((s) => <option key={s} value={s}>Đợt {s}</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Ngày (UTC)</label>
          <select className="control mono" style={{ minWidth: 122 }} value={filters.full_date || ""} onChange={(e) => setFilter("full_date", e.target.value)}>
            <option value="">Tất cả ngày</option>
            {(filterOpts.data?.dates || []).map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Giờ (UTC)</label>
          <select className="control mono" style={{ minWidth: 92 }} value={filters.hour || ""} onChange={(e) => setFilter("hour", e.target.value)}>
            <option value="">Cả ngày</option>
            {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, "0")}:00</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Loại tấn công</label>
          <select className="control" style={{ minWidth: 132 }} value={filters.attack_cat || ""} onChange={(e) => setFilter("attack_cat", e.target.value)}>
            <option value="">Tất cả</option>
            {(filterOpts.data?.attack_cats || []).map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Protocol</label>
          <select className="control mono" style={{ minWidth: 98 }} value={filters.proto || ""} onChange={(e) => setFilter("proto", e.target.value)}>
            <option value="">Tất cả</option>
            {(filterOpts.data?.protos || []).map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Service</label>
          <select className="control mono" style={{ minWidth: 98 }} value={filters.service || ""} onChange={(e) => setFilter("service", e.target.value)}>
            <option value="">Tất cả</option>
            {(filterOpts.data?.services || []).map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div className="filter-group">
          <label className="filter-label">Source IP</label>
          <input className="control mono" style={{ minWidth: 124 }} placeholder="175.45..." value={filters.src_ip || ""} onChange={(e) => setFilter("src_ip", e.target.value.trim())} />
        </div>
        <div className="filter-group">
          <label className="filter-label">Dest IP</label>
          <input className="control mono" style={{ minWidth: 124 }} placeholder="149.171..." value={filters.dst_ip || ""} onChange={(e) => setFilter("dst_ip", e.target.value.trim())} />
        </div>
        <div style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center", paddingTop: 14 }}>
          <span className="badge badge-info mono">UTC</span>
          <button type="button" className="btn" disabled={!hasFilters} onClick={resetFilters}>
            <RotateCcw size={13} /> Xoá lọc
          </button>
        </div>
      </div>

      <main className="page" style={{ maxWidth: 1480, margin: "0 auto" }}>
        {/* KPI Row */}
        <section className="kpi-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(185px, 1fr))" }}>
          <div className="card">
            <div className="kpi-label"><Layers size={14} color="#38bdf8" /> Tổng luồng</div>
            <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(kpi?.total_flows)}</div>
            <div className="kpi-foot">{formatBytes(kpi?.total_bytes)} tổng dung lượng</div>
          </div>
          <div className="card">
            <div className="kpi-label"><ShieldAlert size={14} color="#f43f5e" /> Luồng tấn công</div>
            <div className="kpi-value" style={{ color: "#fb7185" }}>{overview.isLoading ? "…" : formatNumber(kpi?.attack_flows)}</div>
            <div className="kpi-foot">Normal: {formatNumber(kpi?.normal_flows)}</div>
          </div>
          <div className="card">
            <div className="kpi-label"><Activity size={14} color="#f97316" /> % tấn công</div>
            <div className="kpi-value">{overview.isLoading ? "…" : `${kpi?.attack_pct ?? 0}%`}</div>
            <div className="kpi-foot">Tỷ lệ trong tập đã lọc</div>
          </div>
          <div className="card">
            <div className="kpi-label">Số IP nguồn (tấn công)</div>
            <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(kpi?.unique_sources)}</div>
            <div className="kpi-foot">Duy nhất</div>
          </div>
          <div className="card">
            <div className="kpi-label">Số IP đích (bị nhắm)</div>
            <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(kpi?.unique_targets)}</div>
            <div className="kpi-foot">Duy nhất</div>
          </div>
        </section>

        {/* SECTION A: Attack Analysis */}
        <section id="section-a" className="scroll-sec">
          <div className="section-bar">
            <h2>A. Attack Analysis — Bị tấn công loại gì, chiếm bao nhiêu?</h2>
            <div style={{ display: "flex", gap: 6 }}>
              <button type="button" className={`btn${metricMode === "flows" ? " btn-primary" : ""}`} onClick={() => setMetricMode("flows")}>
                Theo số luồng
              </button>
              <button type="button" className={`btn${metricMode === "bytes" ? " btn-primary" : ""}`} onClick={() => setMetricMode("bytes")}>
                Theo dung lượng (bytes)
              </button>
            </div>
          </div>
          {overview.isError ? (
            <div className="card"><ErrorState error={overview.error} onRetry={() => overview.refetch()} /></div>
          ) : (
            <div className="grid-2">
              <div className="card">
                <h3 className="card-title">Normal vs Attack (Donut)</h3>
                {overview.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={donutOption} height={290} />}
              </div>
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">9 loại tấn công (thanh ngang)</h3>
                  <span className="card-sub">Giữ tỷ lệ dễ thấy Worms</span>
                </div>
                {overview.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={catsBarOption} height={290} />}
              </div>
            </div>
          )}
        </section>

        {/* SECTION B: Temporal Analysis */}
        <section id="section-b" className="scroll-sec">
          <div className="section-bar">
            <h2>B. Temporal Analysis — Tấn công diễn ra khi nào?</h2>
            <span className="card-sub">Múi giờ mặc định: UTC · dấu * là giờ đầu/cuối có thể chưa đủ 60 phút</span>
          </div>

          <div className="grid-3" style={{ marginBottom: 14 }}>
            {(overview.data?.coverage || []).map((c) => (
              <div key={c.capture_session} className="card" style={{ padding: "12px 16px" }}>
                <div className="kpi-label"><Clock size={13} color="#38bdf8" /> Độ phủ Đợt {c.capture_session} (UTC)</div>
                <div className="mono" style={{ fontSize: 12.5 }}>{fmtTs(c.min_ts)} → {fmtTs(c.max_ts)}</div>
                <div className="kpi-foot">{c.span_hours} giờ · {c.days} ngày lịch</div>
              </div>
            ))}
            <div className="card" style={{ padding: "12px 16px" }}>
              <div className="kpi-label">Giờ cao điểm tấn công</div>
              <div style={{ fontSize: 12.5 }}>
                Theo <strong>số luồng:</strong>{" "}
                <span className="mono" style={{ color: "#fb7185" }}>
                  {overview.data?.peak_by_count ? `S${overview.data.peak_by_count.capture_session} · ${overview.data.peak_by_count.full_date} ${String(overview.data.peak_by_count.hour).padStart(2, "0")}h (${formatNumber(overview.data.peak_by_count.attacks)})` : "—"}
                </span>
              </div>
              <div style={{ fontSize: 12.5 }}>
                Theo <strong>tỷ lệ %:</strong>{" "}
                <span className="mono" style={{ color: "#eab308" }}>
                  {overview.data?.peak_by_pct ? `S${overview.data.peak_by_pct.capture_session} · ${overview.data.peak_by_pct.full_date} ${String(overview.data.peak_by_pct.hour).padStart(2, "0")}h (${overview.data.peak_by_pct.attack_pct}%)` : "—"}
                </span>
              </div>
            </div>
          </div>

          <div className="grid-2" style={{ marginBottom: 14 }}>
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Xu hướng Đợt 1 (chấm đỏ = giờ có đỉnh bất thường)</h3>
                <span className="card-sub">Tháng 01/2015</span>
              </div>
              {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={buildSessionTrend(1, "#38bdf8")} height={240} />}
            </div>
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Xu hướng Đợt 2 (tách riêng, không nối khoảng trống ~26 ngày)</h3>
                <span className="card-sub">Tháng 02/2015</span>
              </div>
              {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={buildSessionTrend(2, "#f97316")} height={240} />}
            </div>
          </div>

          <div className="card">
            <h3 className="card-title">Heatmap Ngày × Giờ (UTC)</h3>
            {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={heatmapOption} height={240} />}
          </div>
        </section>

        {/* SECTION C: Network Traffic Analysis */}
        <section id="section-c" className="scroll-sec">
          <div className="section-bar">
            <h2>C. Network Traffic Analysis — Tấn công đi qua đâu?</h2>
            <span className="card-sub">Loại bỏ cổng -1 và 0 khỏi bảng xếp hạng</span>
          </div>
          <div className="grid-2">
            <div className="card">
              <h3 className="card-title">Protocol (thanh chồng: Normal vs Attack)</h3>
              {network.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={protoOption} height={300} />}
            </div>
            <div className="card">
              <h3 className="card-title">Top 15 Destination Port bị tấn công</h3>
              {network.isLoading ? (
                <LoadingCard lines={6} />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Port</th><th>Proto</th><th>Attacks</th><th>Số loại</th></tr></thead>
                    <tbody>
                      {(network.data?.ports || []).map((r, i) => (
                        <tr key={`${r.dst_port}-${r.proto}-${i}`}>
                          <td className="mono"><strong>{r.dst_port}</strong></td>
                          <td className="mono">{r.proto}</td>
                          <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                          <td className="mono">{r.types}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </section>

        {/* SECTION D: Source & Destination Analysis */}
        <section id="section-d" className="scroll-sec">
          <div className="section-bar">
            <h2>D. Source & Destination Analysis — Ai tấn công, máy nào bị nhắm?</h2>
            <span className="card-sub">Bấm vào bất kỳ IP nào để lọc toàn trang theo IP đó</span>
          </div>
          <div className="grid-2">
            <div className="card">
              <h3 className="card-title">Top 10 Source IP tấn công</h3>
              {hosts.isLoading ? (
                <LoadingCard lines={5} />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Source IP</th><th>Attacks</th><th>Số đích</th><th>Số loại</th></tr></thead>
                    <tbody>
                      {(hosts.data?.top_sources || []).map((r) => (
                        <tr key={r.src_ip} style={{ cursor: "pointer" }} onClick={() => setFilter("src_ip", r.src_ip)}>
                          <td className="mono" style={{ color: "#38bdf8" }}>{r.src_ip}</td>
                          <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                          <td className="mono">{r.targets}</td>
                          <td className="mono">{r.types}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="card">
              <h3 className="card-title">Top 10 Destination IP bị nhắm</h3>
              {hosts.isLoading ? (
                <LoadingCard lines={5} />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Destination IP</th><th>Attacks</th><th>Attack Bytes</th><th>Số nguồn</th></tr></thead>
                    <tbody>
                      {(hosts.data?.top_targets || []).map((r) => (
                        <tr key={r.dst_ip} style={{ cursor: "pointer" }} onClick={() => setFilter("dst_ip", r.dst_ip)}>
                          <td className="mono" style={{ color: "#38bdf8" }}>{r.dst_ip}</td>
                          <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                          <td className="mono">{formatBytes(r.attack_bytes)}</td>
                          <td className="mono">{r.sources}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </section>

        {/* SECTION E: Behavior Analysis */}
        <section id="section-e" className="scroll-sec">
          <div className="section-bar">
            <h2>E. Behavior Analysis — Mỗi loại tấn công trông ra sao?</h2>
            <span className="card-sub">Dùng trung vị & p95 (giữ Normal làm mốc); cảnh báo phút vượt mean + 3σ</span>
          </div>

          <div className="card" style={{ marginBottom: 14 }}>
            <h3 className="card-title">Hồ sơ lưu lượng theo từng loại tấn công (Median & P95)</h3>
            {behavior.isLoading ? (
              <LoadingCard lines={6} />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Loại</th>
                      <th>Flows</th>
                      <th>Dur Median (s)</th>
                      <th>Bytes Median</th>
                      <th>Bytes P95</th>
                      <th>Pkts Median</th>
                      <th>Src/Dst Ratio</th>
                      <th>Top Proto</th>
                      <th>Top Service</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(behavior.data?.profiles || []).map((r) => (
                      <tr key={r.attack_cat} style={{ background: r.attack_cat === "Normal" ? "rgba(16,185,129,0.08)" : undefined }}>
                        <td><strong>{r.attack_cat}</strong></td>
                        <td className="mono">{formatNumber(r.flows)}</td>
                        <td className="mono">{r.dur_median}</td>
                        <td className="mono">{formatBytes(r.bytes_median)}</td>
                        <td className="mono">{formatBytes(r.bytes_p95)}</td>
                        <td className="mono">{r.pkts_median}</td>
                        <td className="mono">{r.src_dst_ratio ?? "—"}</td>
                        <td className="mono">{r.top_proto}</td>
                        <td className="mono">{r.top_service}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Khoảng thời gian traffic cao bất thường (flows hoặc bytes &gt; mean + 3σ)</h3>
              <span className="card-sub">Traffic cao chưa chắc là tấn công — đối chiếu cột Attacks</span>
            </div>
            {behavior.isLoading ? (
              <LoadingCard lines={5} />
            ) : (behavior.data?.spikes || []).length === 0 ? (
              <EmptyState title="Không phát hiện phút vượt ngưỡng 3σ" />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr><th>Đợt</th><th>Phút (UTC)</th><th>Flows</th><th>Bytes</th><th>Attacks</th><th>z_flows</th><th>z_bytes</th><th>Drill-through</th></tr>
                  </thead>
                  <tbody>
                    {(behavior.data?.spikes || []).map((r, i) => (
                      <tr key={`${r.minute}-${i}`}>
                        <td><span className="badge badge-info">S{r.capture_session}</span></td>
                        <td className="mono">{r.minute}</td>
                        <td className="mono">{formatNumber(r.flows)}</td>
                        <td className="mono">{formatBytes(r.bytes)}</td>
                        <td className="mono" style={{ color: r.attacks > 0 ? "#fb7185" : "#94a3b8" }}>{formatNumber(r.attacks)}</td>
                        <td className="mono" style={{ color: r.z_flows > 3 ? "#f97316" : undefined }}>{r.z_flows}</td>
                        <td className="mono" style={{ color: r.z_bytes > 3 ? "#f97316" : undefined }}>{r.z_bytes}</td>
                        <td>
                          <button
                            type="button"
                            className="btn"
                            style={{ padding: "3px 8px", fontSize: 11 }}
                            onClick={() => setDrillModal({ capture_session: r.capture_session, minute: r.minute })}
                          >
                            Xem luồng
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* SECTION F: OLAP */}
        <section id="section-f" className="scroll-sec">
          <div className="section-bar">
            <h2>F. OLAP — Drill-down, Roll-up, Slice, Dice, Pivot & Drill-through</h2>
            <div style={{ display: "flex", gap: 6 }}>
              <button type="button" className={`btn${olapView === "hierarchy" ? " btn-primary" : ""}`} onClick={() => setOlapView("hierarchy")}>
                Drill-down / Roll-up
              </button>
              <button type="button" className={`btn${olapView === "pivot" ? " btn-primary" : ""}`} onClick={() => setOlapView("pivot")}>
                Pivot (Attack × Proto)
              </button>
              <Link className="btn" to="/olap">Mở trang OLAP đầy đủ →</Link>
            </div>
          </div>

          <div className="card">
            {olapView === "pivot" ? (
              olap.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={pivotOption} height={320} />
            ) : (
              <>
                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6, fontSize: 12 }}>
                  <button type="button" className={`btn${!olapPath.capture_session ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({})}>
                    Tất cả đợt
                  </button>
                  {olapPath.capture_session && (
                    <>
                      <ChevronRight size={13} opacity={0.5} />
                      <button type="button" className={`btn${olapPath.capture_session && !olapPath.full_date ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({ capture_session: olapPath.capture_session })}>
                        Đợt {olapPath.capture_session}
                      </button>
                    </>
                  )}
                  {olapPath.full_date && (
                    <>
                      <ChevronRight size={13} opacity={0.5} />
                      <button type="button" className={`btn${olapPath.full_date && olapPath.hour === undefined ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({ capture_session: olapPath.capture_session, full_date: olapPath.full_date })}>
                        {olapPath.full_date}
                      </button>
                    </>
                  )}
                  {olapPath.hour !== undefined && (
                    <>
                      <ChevronRight size={13} opacity={0.5} />
                      <span className="badge badge-info mono">{String(olapPath.hour).padStart(2, "0")}:00 UTC</span>
                    </>
                  )}
                </div>

                {olap.isLoading ? (
                  <LoadingCard lines={5} />
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead><tr><th>Mức ({olap.data?.level})</th><th>Flows</th><th>Attacks</th><th>Bytes</th><th>Thao tác</th></tr></thead>
                      <tbody>
                        {(olap.data?.hierarchy || []).map((r) => (
                          <tr key={r.key}>
                            <td className="mono"><strong>{r.label}</strong></td>
                            <td className="mono">{formatNumber(r.flows)}</td>
                            <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                            <td className="mono">{formatBytes(r.bytes)}</td>
                            <td>
                              {olap.data?.level === "minute" ? (
                                <button type="button" className="btn" style={{ padding: "3px 8px", fontSize: 11 }} onClick={() => setDrillModal({ capture_session: olapPath.capture_session, minute: r.key })}>
                                  Drill-through flows
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn"
                                  style={{ padding: "3px 8px", fontSize: 11 }}
                                  onClick={() => {
                                    if (olap.data.level === "capture_session") setOlapPath({ capture_session: Number(r.key) });
                                    else if (olap.data.level === "full_date") setOlapPath((p) => ({ ...p, full_date: r.key }));
                                    else if (olap.data.level === "hour") setOlapPath((p) => ({ ...p, hour: Number(r.key) }));
                                  }}
                                >
                                  Drill-down →
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </div>
        </section>
      </main>

      {/* Drill-through Modal */}
      {drillModal && (
        <div className="modal-backdrop" onClick={() => setDrillModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <div>
                <h3 className="card-title">Drill-through — Danh sách luồng mạng gốc (`mart.v_flow`)</h3>
                <span className="card-sub mono">{JSON.stringify(drillModal)}</span>
              </div>
              <button type="button" className="btn" onClick={() => setDrillModal(null)}><X size={14} /></button>
            </div>
            {drillFlows.isLoading ? (
              <LoadingCard lines={6} />
            ) : (drillFlows.data?.items || []).length === 0 ? (
              <EmptyState title="Không tìm thấy luồng nào" />
            ) : (
              <div className="table-wrap" style={{ maxHeight: 420 }}>
                <table className="data-table">
                  <thead><tr><th>Flow ID</th><th>Thời gian (UTC)</th><th>Src IP</th><th>Dst IP</th><th>Port</th><th>Proto/Svc</th><th>Bytes</th><th>Loại</th></tr></thead>
                  <tbody>
                    {drillFlows.data.items.map((f) => (
                      <tr key={f.flow_id}>
                        <td className="mono">{f.flow_id}</td>
                        <td className="mono">{fmtTs(f.start_ts)}</td>
                        <td className="mono">{f.src_ip}</td>
                        <td className="mono">{f.dst_ip}</td>
                        <td className="mono">{f.dst_port}</td>
                        <td className="mono">{f.proto}/{f.service}</td>
                        <td className="mono">{formatBytes(f.bytes)}</td>
                        <td><span className={`badge ${f.is_attack ? "badge-sev-4" : "badge-sev-1"}`}>{f.attack_cat}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
