import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { Clock, Server, ShieldAlert, Sparkles } from "lucide-react";
import { fetchPeakHours, fetchSystemProfiles, fetchSystemTimeline } from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { SeverityBadge, formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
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
  Unknown: "#94a3b8",
};

function fmtHour(h) {
  if (h === null || h === undefined) return "—";
  return `${String(h).padStart(2, "0")}:00`;
}

function buildSystemSessionOption(rows) {
  const hours = [...new Set(rows.map((r) => r.hour_bucket))].sort();
  const cats = [...new Set(rows.map((r) => r.attack_cat))];
  const lookup = new Map();
  for (const r of rows) {
    lookup.set(`${r.hour_bucket}|${r.attack_cat}`, r.attack_flows);
  }
  const labels = hours.map((h) => {
    try {
      return format(parseISO(h), "MM-dd HH:mm");
    } catch {
      return h;
    }
  });
  return {
    backgroundColor: "transparent",
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
    legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 10 } },
    grid: { left: 54, right: 16, top: 36, bottom: 40 },
    xAxis: {
      type: "category",
      data: labels,
      axisLabel: { color: "#6c82a6", fontSize: 10, rotate: 24 },
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#6c82a6", fontSize: 11 },
      splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
    },
    series: cats.map((cat) => ({
      name: cat,
      type: "bar",
      stack: "attacks",
      barMaxWidth: 26,
      data: hours.map((h) => lookup.get(`${h}|${cat}`) || 0),
      itemStyle: { color: CAT_COLORS[cat] || "#38bdf8" },
    })),
  };
}

export function AttackInsightsPage({ filters, searchString }) {
  const [selectedIp, setSelectedIp] = useState("");

  const peak = useQuery({
    queryKey: ["sec-peak-hours", filters.capture_session, filters.severity, filters.attack_category],
    queryFn: () => fetchPeakHours(filters),
  });
  const systems = useQuery({
    queryKey: ["sec-systems", filters.dst_ip, filters.severity, filters.attack_category],
    queryFn: () => fetchSystemProfiles(filters),
  });

  const activeIp = selectedIp || systems.data?.[0]?.dst_ip || "";

  const sysTimeline = useQuery({
    queryKey: ["sec-system-timeline", activeIp, filters.capture_session, filters.severity, filters.attack_category],
    queryFn: () => fetchSystemTimeline(activeIp, filters),
    enabled: Boolean(activeIp),
  });

  const heatmapOption = useMemo(() => {
    const items = peak.data?.items || [];
    const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, "0")}h`);
    const cats = [...new Set(items.map((i) => i.attack_cat))];
    const agg = new Map();
    for (const r of items) {
      const k = `${r.hour_utc}|${r.attack_cat}`;
      agg.set(k, (agg.get(k) || 0) + r.attack_flows);
    }
    const data = [];
    let maxVal = 1;
    for (const [k, val] of agg.entries()) {
      const [h, cat] = k.split("|");
      data.push([Number(h), cats.indexOf(cat), val]);
      if (val > maxVal) maxVal = val;
    }
    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) => `${cats[p.value[1]]} lúc <b>${String(p.value[0]).padStart(2, "0")}:00 UTC</b><br/>Attack flows: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 112, right: 18, top: 16, bottom: 52 },
      xAxis: {
        type: "category",
        data: hours,
        axisLabel: { color: "#9fb2d1", fontSize: 10 },
        splitArea: { show: true, areaStyle: { color: ["rgba(15,23,42,0.18)", "rgba(20,31,54,0.32)"] } },
      },
      yAxis: {
        type: "category",
        data: cats,
        axisLabel: { color: "#e6eefc", fontSize: 11 },
      },
      visualMap: {
        min: 0,
        max: maxVal,
        calculable: true,
        orient: "horizontal",
        left: "center",
        bottom: 4,
        textStyle: { color: "#9fb2d1", fontSize: 10 },
        inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f97316", "#f43f5e"] },
      },
      series: [{ type: "heatmap", data }],
    };
  }, [peak.data]);

  const hourStackOption = useMemo(() => {
    const items = peak.data?.items || [];
    const hours = Array.from({ length: 24 }, (_, i) => i);
    const s1 = new Array(24).fill(0);
    const s2 = new Array(24).fill(0);
    for (const r of items) {
      if (r.capture_session === 1) s1[r.hour_utc] += r.attack_flows;
      else s2[r.hour_utc] += r.attack_flows;
    }
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 54, right: 16, top: 32, bottom: 26 },
      xAxis: {
        type: "category",
        data: hours.map((h) => `${String(h).padStart(2, "0")}h`),
        axisLabel: { color: "#6c82a6", fontSize: 10 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: "#6c82a6", fontSize: 11 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      series: [
        { name: "Session 1 (01/2015)", type: "bar", stack: "s", data: s1, itemStyle: { color: "#38bdf8" } },
        { name: "Session 2 (02/2015)", type: "bar", stack: "s", data: s2, itemStyle: { color: "#f43f5e", borderRadius: [3, 3, 0, 0] } },
      ],
    };
  }, [peak.data]);

  const sysCatOption = useMemo(() => {
    const map = new Map();
    for (const r of sysTimeline.data?.timeline || []) {
      map.set(r.attack_cat, (map.get(r.attack_cat) || 0) + r.attack_flows);
    }
    const items = [...map.entries()].sort((a, b) => b[1] - a[1]);
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item", formatter: "{b}: <b>{c}</b> ({d}%)" },
      legend: { bottom: 0, textStyle: { color: "#9fb2d1", fontSize: 10 } },
      series: [
        {
          type: "pie",
          radius: ["45%", "72%"],
          center: ["50%", "42%"],
          label: { color: "#e6eefc", fontSize: 11 },
          data: items.map(([name, value]) => ({
            name,
            value,
            itemStyle: { color: CAT_COLORS[name] || "#38bdf8" },
          })),
        },
      ],
    };
  }, [sysTimeline.data]);

  const sysS1 = useMemo(
    () => (sysTimeline.data?.timeline || []).filter((r) => r.capture_session === 1),
    [sysTimeline.data]
  );
  const sysS2 = useMemo(
    () => (sysTimeline.data?.timeline || []).filter((r) => r.capture_session === 2),
    [sysTimeline.data]
  );

  const topSystem = systems.data?.[0];

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Phân tích thời điểm & mục tiêu tấn công</h1>
          <p className="page-desc">
            Trả lời trực tiếp: Hệ thống bị tấn công <strong>lúc nào nhiều nhất</strong>, <strong>bằng loại tấn công nào</strong>, nhắm vào <strong>dịch vụ nào</strong>.
          </p>
        </div>
      </div>

      {peak.data && topSystem && (
        <div className="notice-banner" style={{ fontSize: 13, padding: "12px 16px" }}>
          <Sparkles size={16} color="#38bdf8" style={{ flexShrink: 0 }} />
          <span>
            <strong>Kết luận nhanh:</strong> Toàn hệ thống bị tấn công dữ dội nhất vào khung giờ{" "}
            <strong className="mono" style={{ color: "#fb7185" }}>{fmtHour(peak.data.peak_hour_utc)} UTC</strong>{" "}
            ({formatNumber(peak.data.peak_hour_flows)} flows). Loại tấn công chiếm ưu thế:{" "}
            <strong style={{ color: "#eab308" }}>{peak.data.dominant_category}</strong> ({formatNumber(peak.data.dominant_category_flows)} flows).
            Hệ thống bị nhắm nhiều nhất: <strong className="mono" style={{ color: "#38bdf8" }}>{topSystem.dst_ip}</strong>{" "}
            ({formatNumber(topSystem.attack_flows)} flows, cao điểm lúc <strong className="mono">{fmtHour(topSystem.peak_hour_utc)} UTC</strong>, chủ yếu là <strong>{topSystem.dominant_attack_cat}</strong> trên dịch vụ <strong className="mono">{topSystem.dominant_service}</strong>).
          </span>
        </div>
      )}

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label"><Clock size={14} color="#f43f5e" /> Giờ cao điểm (UTC)</div>
          <div className="kpi-value" style={{ color: "#fb7185" }}>{peak.isLoading ? "…" : fmtHour(peak.data?.peak_hour_utc)}</div>
          <div className="kpi-foot">{formatNumber(peak.data?.peak_hour_flows)} attack flows trong giờ này</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldAlert size={14} color="#eab308" /> Loại tấn công chính</div>
          <div className="kpi-value" style={{ fontSize: 22 }}>{peak.isLoading ? "…" : (peak.data?.dominant_category || "—")}</div>
          <div className="kpi-foot">{formatNumber(peak.data?.dominant_category_flows)} flows</div>
        </div>
        <div className="card">
          <div className="kpi-label"><Server size={14} color="#38bdf8" /> Mục tiêu bị đánh nhiều nhất</div>
          <div className="kpi-value" style={{ fontSize: 19 }}>{systems.isLoading ? "…" : (topSystem?.dst_ip || "—")}</div>
          <div className="kpi-foot">Dịch vụ chính: <span className="mono">{topSystem?.dominant_service || "—"}</span></div>
        </div>
        <div className="card">
          <div className="kpi-label">Số hệ thống bị tấn công</div>
          <div className="kpi-value">{systems.isLoading ? "…" : formatNumber(systems.data?.length)}</div>
          <div className="kpi-foot">Chọn bất kỳ host nào ở bảng dưới</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Heatmap: Giờ trong ngày (UTC) × Loại tấn công</h2>
            <span className="card-sub">mart.mv_attack_peak_hours</span>
          </div>
          {peak.isError ? (
            <ErrorState error={peak.error} onRetry={() => peak.refetch()} />
          ) : peak.isLoading ? (
            <LoadingCard lines={7} />
          ) : (
            <EChartBox option={heatmapOption} height={320} />
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Tấn công theo khung giờ (0h → 23h UTC)</h2>
            <span className="card-sub">Tách Session 1 & Session 2</span>
          </div>
          {peak.isError ? (
            <ErrorState error={peak.error} onRetry={() => peak.refetch()} />
          ) : peak.isLoading ? (
            <LoadingCard lines={7} />
          ) : (
            <EChartBox option={hourStackOption} height={320} />
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Hồ sơ từng hệ thống bị tấn công (bấm một dòng để soi chi tiết)</h2>
          <span className="card-sub">mart.mv_system_attack_profile</span>
        </div>
        {systems.isError ? (
          <ErrorState error={systems.error} onRetry={() => systems.refetch()} />
        ) : systems.isLoading ? (
          <LoadingCard lines={5} />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hệ thống (Destination IP)</th>
                  <th>Attack Flows</th>
                  <th>Giờ cao điểm (UTC)</th>
                  <th>Loại chính</th>
                  <th>Dịch vụ chính</th>
                  <th>Attackers</th>
                  <th>Loại</th>
                  <th>Tổng Bytes</th>
                  <th>Max Sev</th>
                </tr>
              </thead>
              <tbody>
                {(systems.data || []).map((s) => {
                  const isActive = s.dst_ip === activeIp;
                  return (
                    <tr
                      key={s.dst_ip}
                      onClick={() => setSelectedIp(s.dst_ip)}
                      style={{
                        cursor: "pointer",
                        background: isActive ? "rgba(56, 189, 248, 0.12)" : undefined,
                      }}
                    >
                      <td className="mono">
                        <strong>{s.dst_ip}</strong>{" "}
                        {s.dst_is_private && <span className="badge badge-info">Internal</span>}
                      </td>
                      <td className="mono">{formatNumber(s.attack_flows)}</td>
                      <td className="mono" style={{ color: "#fb7185" }}>
                        {fmtHour(s.peak_hour_utc)} <span style={{ color: "var(--text-muted)" }}>({formatNumber(s.peak_hour_flows)})</span>
                      </td>
                      <td><strong>{s.dominant_attack_cat}</strong></td>
                      <td className="mono">{s.dominant_service}</td>
                      <td className="mono">{formatNumber(s.unique_attackers)}</td>
                      <td className="mono">{s.attack_types}</td>
                      <td className="mono">{formatBytes(s.total_bytes)}</td>
                      <td><SeverityBadge severity={s.max_severity} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {activeIp && (
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">
                Soi sâu hệ thống: <span className="mono" style={{ color: "#38bdf8" }}>{activeIp}</span>
              </h2>
              {sysTimeline.data?.profile && (
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                  Cao điểm lúc <strong className="mono" style={{ color: "#fb7185" }}>{fmtHour(sysTimeline.data.profile.peak_hour_utc)} UTC</strong>{" "}
                  ({formatNumber(sysTimeline.data.profile.peak_hour_flows)} flows) · Loại tấn công chính:{" "}
                  <strong>{sysTimeline.data.profile.dominant_attack_cat}</strong> · Dịch vụ bị nhắm:{" "}
                  <strong className="mono">{sysTimeline.data.profile.dominant_service}</strong> ·{" "}
                  <Link to={`/investigation?ip=${encodeURIComponent(activeIp)}${searchString ? `&${searchString.slice(1)}` : ""}`}>
                    Mở điều tra flow chi tiết →
                  </Link>
                </div>
              )}
            </div>
          </div>

          {sysTimeline.isError ? (
            <ErrorState error={sysTimeline.error} onRetry={() => sysTimeline.refetch()} />
          ) : sysTimeline.isLoading ? (
            <LoadingCard lines={6} />
          ) : (sysTimeline.data?.timeline || []).length === 0 ? (
            <EmptyState title="Không có dữ liệu timeline theo bộ lọc hiện tại" />
          ) : (
            <div className="grid-3">
              <div>
                <div className="card-sub" style={{ marginBottom: 8 }}>Tỷ lệ loại tấn công vào {activeIp}</div>
                <EChartBox option={sysCatOption} height={260} />
              </div>
              <div>
                <div className="card-sub" style={{ marginBottom: 8 }}>Diễn biến Session 1 (01/2015)</div>
                {sysS1.length === 0 ? (
                  <EmptyState title="Không bị đánh trong Session 1" />
                ) : (
                  <EChartBox option={buildSystemSessionOption(sysS1)} height={260} />
                )}
              </div>
              <div>
                <div className="card-sub" style={{ marginBottom: 8 }}>Diễn biến Session 2 (02/2015)</div>
                {sysS2.length === 0 ? (
                  <EmptyState title="Không bị đánh trong Session 2" />
                ) : (
                  <EChartBox option={buildSystemSessionOption(sysS2)} height={260} />
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}
