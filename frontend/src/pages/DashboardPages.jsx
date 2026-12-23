import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import {
  Activity,
  ArrowRight,
  Boxes,
  ChevronRight,
  Clock,
  Code2,
  ExternalLink,
  Flame,
  Layers,
  Network,
  ShieldAlert,
  Users,
  X,
} from "lucide-react";

const DESIGN_URL = import.meta.env.VITE_DESIGN_URL || "https://dw-design.caelestial.cv";

function SqlEvidence({ meta, label = "Truy vấn PostgreSQL thực thi trực tiếp" }) {
  const [open, setOpen] = useState(false);
  if (!meta || !meta.queries || meta.queries.length === 0) return null;
  return (
    <div className="card" style={{ padding: "10px 14px", gap: 8 }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
          <span className="badge badge-sev-1 mono">SQL LIVE</span>
          <span style={{ color: "var(--text-secondary)" }}>
            {label} · <strong className="mono">{meta.query_count}</strong> lệnh · <strong className="mono">{meta.total_elapsed_ms} ms</strong>
          </span>
        </div>
        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
          <button type="button" className="btn" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => setOpen((v) => !v)}>
            <Code2 size={13} /> {open ? "Ẩn lệnh SQL" : "Xem lệnh SQL"}
          </button>
          <a className="btn" style={{ padding: "4px 10px", fontSize: 12 }} href={DESIGN_URL} target="_blank" rel="noreferrer">
            Giải thích ở Thiết kế <ExternalLink size={11} />
          </a>
        </div>
      </div>
      {open && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 4 }}>
          {meta.queries.map((q, idx) => (
            <div key={idx} style={{ background: "var(--bg-canvas)", border: "1px solid var(--border-subtle)", borderRadius: 8, padding: "8px 10px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>
                <span className="mono">Query #{idx + 1} · {q.rows} rows · {q.elapsed_ms} ms</span>
                {q.params && q.params.length > 0 && <span className="mono">params: [{q.params.join(", ")}]</span>}
              </div>
              <pre className="mono" style={{ margin: 0, fontSize: 11.5, color: "#7dd3fc", overflowX: "auto", whiteSpace: "pre-wrap" }}>{q.sql}</pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
import {
  fetchDashboardBehavior,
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
  try { return format(parseISO(ts), "dd/MM/yyyy HH:mm:ss"); } catch { return String(ts); }
}

function DrillModal({ drillModal, filters, onClose }) {
  const query = useQuery({
    queryKey: ["d2-drill-flows", drillModal, filters],
    queryFn: () => fetchDashboardFlows({ ...filters, ...drillModal, limit: 60 }),
    enabled: Boolean(drillModal),
  });
  if (!drillModal) return null;
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <div>
            <h3 className="card-title">Drill-through — Danh sách luồng mạng gốc (`mart.v_flow`)</h3>
            <span className="card-sub mono">{JSON.stringify(drillModal)}</span>
          </div>
          <button type="button" className="btn" onClick={onClose}><X size={14} /></button>
        </div>
        {query.isLoading ? (
          <LoadingCard lines={6} />
        ) : (query.data?.items || []).length === 0 ? (
          <EmptyState title="Không tìm thấy luồng nào" />
        ) : (
          <div className="table-wrap" style={{ maxHeight: 420 }}>
            <table className="data-table">
              <thead><tr><th>Flow ID</th><th>Thời gian (UTC)</th><th>Src IP</th><th>Dst IP</th><th>Port</th><th>Proto/Svc</th><th>Bytes</th><th>Loại</th></tr></thead>
              <tbody>
                {query.data.items.map((f) => (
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
  );
}

// 1. OVERVIEW (KPI Landing)
export function MainOverviewPage({ filters, searchString }) {
  const overview = useQuery({ queryKey: ["d2-overview", filters], queryFn: () => fetchDashboardOverview(filters) });
  const kpi = overview.data?.kpi;

  if (overview.isError) return <div className="card"><ErrorState error={overview.error} onRetry={() => overview.refetch()} /></div>;

  const cards = [
    { to: "/attack", code: "Mục A", title: "Attack Analysis", desc: "Normal vs Attack donut & 9 loại tấn công (Luồng / Bytes).", icon: ShieldAlert, color: "#f43f5e" },
    { to: "/temporal", code: "Mục B", title: "Temporal Analysis", desc: "Độ phủ UTC, xu hướng tách 2 đợt, heatmap & giờ cao điểm.", icon: Clock, color: "#38bdf8" },
    { to: "/network", code: "Mục C", title: "Network Traffic", desc: "Protocol thanh chồng & Top 15 Destination Port bị đánh.", icon: Network, color: "#f97316" },
    { to: "/hosts", code: "Mục D", title: "Nguồn & Đích", desc: "Top 10 Source IP & Dest IP, bấm IP lọc toàn bộ trang.", icon: Users, color: "#eab308" },
    { to: "/behavior", code: "Mục E", title: "Behavior Analysis", desc: "Hồ sơ Median/P95 & phút traffic bất thường > mean + 3σ.", icon: Flame, color: "#fb7185" },
    { to: "/olap-main", code: "Mục F", title: "OLAP & Pivot", desc: "Drill-down/Roll-up, Pivot Attack × Proto & Drill-through.", icon: Boxes, color: "#22c55e" },
  ];

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tổng quan giám sát tấn công mạng (UNSW-NB15)</h1>
          <p className="page-desc">Quy mô → Loại gì → Khi nào → Qua đâu → Ai tấn công ai → Hành vi ra sao → Đào sâu</p>
        </div>
      </div>

      <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(185px, 1fr))" }}>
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
          <div className="kpi-foot">Trong tập lọc hiện tại</div>
        </div>
        <div className="card">
          <div className="kpi-label">Số IP nguồn (tấn công)</div>
          <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(kpi?.unique_sources)}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Số IP đích (bị nhắm)</div>
          <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(kpi?.unique_targets)}</div>
        </div>
      </div>

      <div className="grid-3">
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
              {overview.data?.peak_by_count ? `S${overview.data.peak_by_count.capture_session} · ${String(overview.data.peak_by_count.hour).padStart(2, "0")}h (${formatNumber(overview.data.peak_by_count.attacks)})` : "—"}
            </span>
          </div>
          <div style={{ fontSize: 12.5 }}>
            Theo <strong>tỷ lệ %:</strong>{" "}
            <span className="mono" style={{ color: "#eab308" }}>
              {overview.data?.peak_by_pct ? `S${overview.data.peak_by_pct.capture_session} · ${String(overview.data.peak_by_pct.hour).padStart(2, "0")}h (${overview.data.peak_by_pct.attack_pct}%)` : "—"}
            </span>
          </div>
        </div>
      </div>

      <div className="grid-3">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.to} className="card" style={{ gap: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="badge badge-info">{c.code}</span>
                <Icon size={18} color={c.color} />
              </div>
              <h3 style={{ margin: 0, fontSize: 15 }}>{c.title}</h3>
              <p style={{ margin: 0, fontSize: 12.5, color: "var(--text-secondary)", flex: 1 }}>{c.desc}</p>
              <Link className="btn btn-primary" style={{ justifyContent: "center" }} to={`${c.to}${searchString}`}>
                Mở trang <ArrowRight size={13} />
              </Link>
            </div>
          );
        })}
      </div>
      <SqlEvidence meta={overview.data?.query_meta} label="KPI & độ phủ lấy trực tiếp từ PostgreSQL" />
    </>
  );
}

// 2. A. Attack Analysis
export function AttackAnalysisPage({ filters, setFilter }) {
  const [metricMode, setMetricMode] = useState("flows");
  const overview = useQuery({ queryKey: ["d2-overview", filters], queryFn: () => fetchDashboardOverview(filters) });

  const donutOption = useMemo(() => {
    const items = overview.data?.attack_breakdown || [];
    const normVal = items.filter((r) => !r.is_attack).reduce((s, r) => s + Number(r[metricMode] || 0), 0);
    const atkVal = items.filter((r) => r.is_attack).reduce((s, r) => s + Number(r[metricMode] || 0), 0);
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item", formatter: (p) => `${p.name}: <b>${metricMode === "bytes" ? formatBytes(p.value) : formatNumber(p.value)}</b> (${p.percent}%)` },
      legend: { bottom: 0, textStyle: { color: "#9fb2d1", fontSize: 12 } },
      series: [{
        type: "pie", radius: ["50%", "74%"], center: ["50%", "44%"],
        label: { color: "#e6eefc", formatter: "{b}\n{d}%" },
        data: [
          { name: "Normal", value: normVal, itemStyle: { color: "#10b981" } },
          { name: "Attack", value: atkVal, itemStyle: { color: "#f43f5e" } },
        ],
      }],
    };
  }, [overview.data, metricMode]);

  const sortedAttacks = useMemo(() => {
    const items = (overview.data?.attack_breakdown || []).filter((r) => r.is_attack);
    return [...items].sort((a, b) => Number(b[metricMode] || 0) - Number(a[metricMode] || 0));
  }, [overview.data, metricMode]);

  const barOption = useMemo(() => ({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, formatter: (ps) => `${ps[0].name}: <b>${metricMode === "bytes" ? formatBytes(ps[0].value) : formatNumber(ps[0].value)}</b>` },
    grid: { left: 112, right: 24, top: 14, bottom: 26 },
    xAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10, formatter: (v) => (metricMode === "bytes" ? formatBytes(v) : formatNumber(v)) }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
    yAxis: { type: "category", inverse: true, data: sortedAttacks.map((r) => r.attack_cat), axisLabel: { color: "#e6eefc", fontSize: 11.5 } },
    series: [{
      type: "bar", barMinHeight: 5, cursor: "pointer",
      data: sortedAttacks.map((r) => ({ value: Number(r[metricMode] || 0), itemStyle: { color: CAT_COLORS[r.attack_cat] || "#f97316", borderRadius: [0, 4, 4, 0] } })),
    }],
  }), [sortedAttacks, metricMode]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">A. Attack Analysis — Bị tấn công loại gì, chiếm bao nhiêu?</h1>
          <p className="page-desc">Bấm vào bất kỳ thanh loại tấn công nào để lọc toàn bộ dashboard theo loại đó.</p>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button type="button" className={`btn${metricMode === "flows" ? " btn-primary" : ""}`} onClick={() => setMetricMode("flows")}>Theo số luồng</button>
          <button type="button" className={`btn${metricMode === "bytes" ? " btn-primary" : ""}`} onClick={() => setMetricMode("bytes")}>Theo dung lượng (bytes)</button>
        </div>
      </div>

      {overview.isError ? <div className="card"><ErrorState error={overview.error} onRetry={() => overview.refetch()} /></div> : (
        <div className="grid-2">
          <div className="card">
            <h3 className="card-title">Normal vs Attack (Donut)</h3>
            {overview.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={donutOption} height={310} />}
          </div>
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">9 loại tấn công (bấm để lọc)</h3>
              <span className="card-sub">Giữ tỷ lệ vẫn thấy Worms</span>
            </div>
            {overview.isLoading ? <LoadingCard lines={6} /> : (
              <EChartBox
                option={barOption}
                height={310}
                onChartClick={(p) => p?.name && setFilter("attack_cat", p.name)}
              />
            )}
          </div>
        </div>
      )}

      <div className="card">
        <h3 className="card-title">Bảng số liệu chi tiết</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Loại</th><th>Phân loại</th><th>Số luồng</th><th>Dung lượng</th></tr></thead>
            <tbody>
              {(overview.data?.attack_breakdown || []).map((r) => (
                <tr key={r.attack_cat} style={{ cursor: "pointer" }} onClick={() => setFilter("attack_cat", r.attack_cat)}>
                  <td><strong>{r.attack_cat}</strong></td>
                  <td><span className={`badge ${r.is_attack ? "badge-sev-4" : "badge-sev-1"}`}>{r.is_attack ? "Attack" : "Normal"}</span></td>
                  <td className="mono">{formatNumber(r.flows)}</td>
                  <td className="mono">{formatBytes(r.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <SqlEvidence meta={overview.data?.query_meta} label="A. Attack Analysis (COUNT/SUM theo attack_cat)" />
    </>
  );
}

// 3. B. Temporal Analysis
export function TemporalAnalysisPage({ filters }) {
  const overview = useQuery({ queryKey: ["d2-overview", filters], queryFn: () => fetchDashboardOverview(filters) });
  const temporal = useQuery({ queryKey: ["d2-temporal", filters], queryFn: () => fetchDashboardTemporal(filters) });

  const buildSessionTrend = (sessionNum, color) => {
    const rows = (temporal.data?.hourly || []).filter((r) => r.capture_session === sessionNum);
    const anomSet = new Set((temporal.data?.anomaly_minutes || []).filter((a) => a.capture_session === sessionNum).map((a) => a.minute.slice(0, 13)));
    const labels = rows.map((r) => `${r.full_date.slice(5)} ${String(r.hour).padStart(2, "0")}h${r.is_partial ? "*" : ""}`);
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      grid: { left: 52, right: 16, top: 24, bottom: 38 },
      xAxis: { type: "category", data: labels, axisLabel: { color: "#6c82a6", fontSize: 10, rotate: 24 } },
      yAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10 }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      series: [{
        name: "Attacks", type: "line", smooth: true,
        symbolSize: (_, p) => anomSet.has(`${rows[p.dataIndex].full_date}T${String(rows[p.dataIndex].hour).padStart(2, "0")}`) ? 11 : 5,
        itemStyle: { color: (p) => anomSet.has(`${rows[p.dataIndex].full_date}T${String(rows[p.dataIndex].hour).padStart(2, "0")}`) ? "#f43f5e" : color },
        lineStyle: { color, width: 2.2 },
        areaStyle: { color: sessionNum === 1 ? "rgba(56,189,248,0.12)" : "rgba(249,115,22,0.12)" },
        data: rows.map((r) => Number(r.attacks || 0)),
      }],
    };
  };

  const heatmapOption = useMemo(() => {
    const rows = temporal.data?.hourly || [];
    const dates = [...new Set(rows.map((r) => r.full_date))].sort();
    const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, "0")}h`);
    let maxVal = 1;
    const data = rows.map((r) => { const v = Number(r.attacks || 0); if (v > maxVal) maxVal = v; return [r.hour, dates.indexOf(r.full_date), v]; });
    return {
      backgroundColor: "transparent",
      tooltip: { position: "top", formatter: (p) => `${dates[p.value[1]]} · <b>${String(p.value[0]).padStart(2, "0")}:00 UTC</b><br/>Attacks: <b>${formatNumber(p.value[2])}</b>` },
      grid: { left: 92, right: 16, top: 14, bottom: 48 },
      xAxis: { type: "category", data: hours, axisLabel: { color: "#9fb2d1", fontSize: 10 } },
      yAxis: { type: "category", data: dates, axisLabel: { color: "#e6eefc", fontSize: 11 } },
      visualMap: { min: 0, max: maxVal, orient: "horizontal", left: "center", bottom: 2, textStyle: { color: "#9fb2d1", fontSize: 10 }, inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f97316", "#f43f5e"] } },
      series: [{ type: "heatmap", data }],
    };
  }, [temporal.data]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">B. Temporal Analysis — Tấn công diễn ra khi nào?</h1>
          <p className="page-desc">Múi giờ UTC · dấu * đánh dấu giờ đầu/cuối mỗi đợt có thể chưa đủ 60 phút · hai đợt vẽ tách rời.</p>
        </div>
      </div>

      <div className="grid-3">
        {(overview.data?.coverage || []).map((c) => (
          <div key={c.capture_session} className="card" style={{ padding: "12px 16px" }}>
            <div className="kpi-label"><Clock size={13} color="#38bdf8" /> Độ phủ Đợt {c.capture_session}</div>
            <div className="mono" style={{ fontSize: 12.5 }}>{fmtTs(c.min_ts)} → {fmtTs(c.max_ts)}</div>
            <div className="kpi-foot">{c.span_hours} giờ · {c.days} ngày lịch</div>
          </div>
        ))}
        <div className="card" style={{ padding: "12px 16px" }}>
          <div className="kpi-label">Giờ cao điểm</div>
          <div style={{ fontSize: 12.5 }}>Số luồng: <strong className="mono" style={{ color: "#fb7185" }}>{overview.data?.peak_by_count ? `S${overview.data.peak_by_count.capture_session} ${String(overview.data.peak_by_count.hour).padStart(2, "0")}h (${formatNumber(overview.data.peak_by_count.attacks)})` : "—"}</strong></div>
          <div style={{ fontSize: 12.5 }}>Tỷ lệ %: <strong className="mono" style={{ color: "#eab308" }}>{overview.data?.peak_by_pct ? `S${overview.data.peak_by_pct.capture_session} ${String(overview.data.peak_by_pct.hour).padStart(2, "0")}h (${overview.data.peak_by_pct.attack_pct}%)` : "—"}</strong></div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">Xu hướng Đợt 1 (chấm đỏ = giờ có đỉnh bất thường)</h3>
          {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={buildSessionTrend(1, "#38bdf8")} height={260} />}
        </div>
        <div className="card">
          <h3 className="card-title">Xu hướng Đợt 2 (tách riêng ~26 ngày)</h3>
          {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={buildSessionTrend(2, "#f97316")} height={260} />}
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">Heatmap Ngày × Giờ (UTC)</h3>
        {temporal.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={heatmapOption} height={260} />}
      </div>
      <SqlEvidence meta={temporal.data?.query_meta} label="B. Temporal Analysis (GROUP BY session/date/hour & 3σ)" />
    </>
  );
}

// 4. C. Network Traffic Analysis
export function NetworkTrafficPage({ filters, setFilter }) {
  const network = useQuery({ queryKey: ["d2-network", filters], queryFn: () => fetchDashboardNetwork(filters) });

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
        { name: "Normal", type: "bar", stack: "p", cursor: "pointer", data: items.map((r) => Number(r.normal || 0)), itemStyle: { color: "#10b981" } },
        { name: "Attack", type: "bar", stack: "p", cursor: "pointer", data: items.map((r) => Number(r.attacks || 0)), itemStyle: { color: "#f43f5e", borderRadius: [0, 3, 3, 0] } },
      ],
    };
  }, [network.data]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">C. Network Traffic Analysis — Tấn công đi qua đâu?</h1>
          <p className="page-desc">Bấm vào thanh protocol để lọc toàn trang. Đã loại cổng -1 và 0 khỏi bảng Destination Port.</p>
        </div>
      </div>

      {network.isError ? <div className="card"><ErrorState error={network.error} onRetry={() => network.refetch()} /></div> : (
        <div className="grid-2">
          <div className="card">
            <h3 className="card-title">Protocol (thanh chồng: Normal vs Attack)</h3>
            {network.isLoading ? <LoadingCard lines={6} /> : (
              <EChartBox option={protoOption} height={340} onChartClick={(p) => p?.name && setFilter("proto", p.name)} />
            )}
          </div>
          <div className="card">
            <h3 className="card-title">Top 15 Destination Port bị tấn công</h3>
            {network.isLoading ? <LoadingCard lines={6} /> : (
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
      )}
      <SqlEvidence meta={network.data?.query_meta} label="C. Network Traffic (Protocol & Top 15 Destination Port)" />
    </>
  );
}

// 5. D. Source & Destination Analysis
export function HostsAnalysisPage({ filters, setFilter, searchString }) {
  const [srcLimit, setSrcLimit] = useState(10);
  const [dstLimit, setDstLimit] = useState(10);
  const hosts = useQuery({
    queryKey: ["d2-hosts", filters, srcLimit, dstLimit],
    queryFn: () => fetchDashboardHosts({ ...filters, src_limit: srcLimit, dst_limit: dstLimit }),
  });

  const limitOptions = [5, 10, 20, 50, 100];

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">D. Source & Destination Analysis — Ai tấn công, máy nào bị nhắm?</h1>
          <p className="page-desc">Bấm vào bất kỳ IP nào để lọc toàn bộ dashboard theo IP đó. Chọn số lượng Top hiển thị tùy ý ở từng bảng.</p>
        </div>
      </div>

      {hosts.isError ? <div className="card"><ErrorState error={hosts.error} onRetry={() => hosts.refetch()} /></div> : (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Top {srcLimit} Source IP tấn công</h3>
              <select className="control mono" style={{ minWidth: 96, padding: "4px 8px", fontSize: 12 }} value={srcLimit} onChange={(e) => setSrcLimit(Number(e.target.value))}>
                {limitOptions.map((n) => <option key={n} value={n}>Top {n}</option>)}
                <option value={500}>Tất cả</option>
              </select>
            </div>
            {hosts.isLoading ? <LoadingCard lines={6} /> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>#</th><th>Source IP</th><th>Attacks</th><th>Đích</th><th>Loại</th><th></th></tr></thead>
                  <tbody>
                    {(hosts.data?.top_sources || []).map((r, idx) => (
                      <tr key={r.src_ip} style={{ cursor: "pointer" }} onClick={() => setFilter("src_ip", r.src_ip)}>
                        <td className="mono" style={{ color: "var(--text-muted)" }}>{idx + 1}</td>
                        <td className="mono" style={{ color: "#38bdf8" }}>{r.src_ip}</td>
                        <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                        <td className="mono">{r.targets}</td>
                        <td className="mono">{r.types}</td>
                        <td onClick={(e) => e.stopPropagation()}><Link to={`/investigation?ip=${encodeURIComponent(r.src_ip)}${searchString ? `&${searchString.slice(1)}` : ""}`}>Soi →</Link></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Top {dstLimit} Destination IP bị nhắm</h3>
              <select className="control mono" style={{ minWidth: 96, padding: "4px 8px", fontSize: 12 }} value={dstLimit} onChange={(e) => setDstLimit(Number(e.target.value))}>
                {limitOptions.map((n) => <option key={n} value={n}>Top {n}</option>)}
                <option value={500}>Tất cả</option>
              </select>
            </div>
            {hosts.isLoading ? <LoadingCard lines={6} /> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>#</th><th>Destination IP</th><th>Attacks</th><th>Attack Bytes</th><th>Nguồn</th><th></th></tr></thead>
                  <tbody>
                    {(hosts.data?.top_targets || []).map((r, idx) => (
                      <tr key={r.dst_ip} style={{ cursor: "pointer" }} onClick={() => setFilter("dst_ip", r.dst_ip)}>
                        <td className="mono" style={{ color: "var(--text-muted)" }}>{idx + 1}</td>
                        <td className="mono" style={{ color: "#38bdf8" }}>{r.dst_ip}</td>
                        <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attacks)}</td>
                        <td className="mono">{formatBytes(r.attack_bytes)}</td>
                        <td className="mono">{r.sources}</td>
                        <td onClick={(e) => e.stopPropagation()}><Link to={`/investigation?ip=${encodeURIComponent(r.dst_ip)}${searchString ? `&${searchString.slice(1)}` : ""}`}>Soi →</Link></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
      <SqlEvidence meta={hosts.data?.query_meta} label="D. Source & Destination (Top IP tấn công & bị nhắm)" />
    </>
  );
}

// 6. E. Behavior Analysis
export function BehaviorAnalysisPage({ filters }) {
  const [drillModal, setDrillModal] = useState(null);
  const behavior = useQuery({ queryKey: ["d2-behavior", filters.capture_session], queryFn: () => fetchDashboardBehavior(filters) });

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">E. Behavior Analysis — Mỗi loại tấn công trông ra sao?</h1>
          <p className="page-desc">Dùng trung vị & P95 (giữ Normal làm mốc so sánh). Cảnh báo phút có lưu lượng vượt mean + 3σ.</p>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">Hồ sơ lưu lượng theo từng loại tấn công (Median & P95)</h3>
        {behavior.isLoading ? <LoadingCard lines={6} /> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Loại</th><th>Flows</th><th>Dur Median (s)</th><th>Bytes Median</th><th>Bytes P95</th><th>Pkts Median</th><th>Src/Dst Ratio</th><th>Top Proto</th><th>Top Service</th></tr>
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
          <h3 className="card-title">Khoảng thời gian traffic cao bất thường (&gt; mean + 3σ)</h3>
          <span className="card-sub">Traffic cao chưa chắc là tấn công — đối chiếu cột Attacks</span>
        </div>
        {behavior.isLoading ? <LoadingCard lines={5} /> : (behavior.data?.spikes || []).length === 0 ? (
          <EmptyState title="Không phát hiện phút vượt ngưỡng 3σ" />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Đợt</th><th>Phút (UTC)</th><th>Flows</th><th>Bytes</th><th>Attacks</th><th>z_flows</th><th>z_bytes</th><th>Drill-through</th></tr></thead>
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
                    <td><button type="button" className="btn" style={{ padding: "3px 8px", fontSize: 11 }} onClick={() => setDrillModal({ capture_session: r.capture_session, minute: r.minute })}>Xem luồng</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <SqlEvidence meta={behavior.data?.query_meta} label="E. Behavior Analysis (percentile_cont 0.5/0.95 & z-score > 3σ)" />
      <DrillModal drillModal={drillModal} filters={filters} onClose={() => setDrillModal(null)} />
    </>
  );
}

// 7. F. OLAP & Pivot
export function OlapMainPage({ filters }) {
  const [olapPath, setOlapPath] = useState({});
  const [olapView, setOlapView] = useState("hierarchy");
  const [drillModal, setDrillModal] = useState(null);

  const olap = useQuery({
    queryKey: ["d2-olap", olapView, olapPath],
    queryFn: () => fetchDashboardOlap({ mode: olapView, ...olapPath }),
  });

  const pivotOption = useMemo(() => {
    const rows = olap.data?.pivot || [];
    const cats = [...new Set(rows.map((r) => r.attack_cat))];
    const protos = [...new Set(rows.map((r) => r.proto))];
    let maxVal = 1;
    const data = rows.map((r) => { const v = Number(r.attacks || 0); if (v > maxVal) maxVal = v; return [protos.indexOf(r.proto), cats.indexOf(r.attack_cat), v]; });
    return {
      backgroundColor: "transparent",
      tooltip: { position: "top", formatter: (p) => `${cats[p.value[1]]} × ${protos[p.value[0]]}<br/>Attacks: <b>${formatNumber(p.value[2])}</b>` },
      grid: { left: 112, right: 18, top: 14, bottom: 52 },
      xAxis: { type: "category", data: protos, axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 24 } },
      yAxis: { type: "category", data: cats, axisLabel: { color: "#e6eefc", fontSize: 11 } },
      visualMap: { min: 0, max: maxVal, orient: "horizontal", left: "center", bottom: 2, textStyle: { color: "#9fb2d1", fontSize: 10 }, inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f43f5e"] } },
      series: [{ type: "heatmap", data }],
    };
  }, [olap.data]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">F. OLAP — Drill-down, Roll-up, Pivot & Drill-through</h1>
          <p className="page-desc">Khoan sâu theo thời gian (Đợt → Ngày → Giờ → Phút) hoặc xem ma trận Pivot (Loại tấn công × Protocol).</p>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button type="button" className={`btn${olapView === "hierarchy" ? " btn-primary" : ""}`} onClick={() => setOlapView("hierarchy")}>Drill-down / Roll-up</button>
          <button type="button" className={`btn${olapView === "pivot" ? " btn-primary" : ""}`} onClick={() => setOlapView("pivot")}>Pivot (Attack × Proto)</button>
        </div>
      </div>

      <div className="card">
        {olapView === "pivot" ? (
          olap.isLoading ? <LoadingCard lines={6} /> : <EChartBox option={pivotOption} height={360} />
        ) : (
          <>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6, fontSize: 12 }}>
              <button type="button" className={`btn${!olapPath.capture_session ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({})}>Tất cả đợt</button>
              {olapPath.capture_session && (
                <>
                  <ChevronRight size={13} opacity={0.5} />
                  <button type="button" className={`btn${olapPath.capture_session && !olapPath.full_date ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({ capture_session: olapPath.capture_session })}>Đợt {olapPath.capture_session}</button>
                </>
              )}
              {olapPath.full_date && (
                <>
                  <ChevronRight size={13} opacity={0.5} />
                  <button type="button" className={`btn${olapPath.full_date && olapPath.hour === undefined ? " btn-primary" : ""}`} style={{ padding: "4px 10px" }} onClick={() => setOlapPath({ capture_session: olapPath.capture_session, full_date: olapPath.full_date })}>{olapPath.full_date}</button>
                </>
              )}
              {olapPath.hour !== undefined && (
                <>
                  <ChevronRight size={13} opacity={0.5} />
                  <span className="badge badge-info mono">{String(olapPath.hour).padStart(2, "0")}:00 UTC</span>
                </>
              )}
            </div>
            {olap.isLoading ? <LoadingCard lines={6} /> : (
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
                            <button type="button" className="btn" style={{ padding: "3px 8px", fontSize: 11 }} onClick={() => setDrillModal({ capture_session: olapPath.capture_session, minute: r.key })}>Drill-through flows</button>
                          ) : (
                            <button type="button" className="btn" style={{ padding: "3px 8px", fontSize: 11 }} onClick={() => {
                              if (olap.data.level === "capture_session") setOlapPath({ capture_session: Number(r.key) });
                              else if (olap.data.level === "full_date") setOlapPath((p) => ({ ...p, full_date: r.key }));
                              else if (olap.data.level === "hour") setOlapPath((p) => ({ ...p, hour: Number(r.key) }));
                            }}>Drill-down →</button>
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
      <SqlEvidence meta={olap.data?.query_meta} label="F. OLAP (Hierarchy Drill-down/Roll-up & Pivot)" />
      <DrillModal drillModal={drillModal} filters={filters} onClose={() => setDrillModal(null)} />
    </>
  );
}
