import React, { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { AlertCircle, Layers, ShieldAlert, TrendingUp } from "lucide-react";
import { fetchOverview, fetchSocRules, fetchThreatsByCategory, fetchTimeline } from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

const SEV_COLORS = {
  4: "#f43f5e",
  3: "#f97316",
  2: "#eab308",
  1: "#22c55e",
};

function buildTimelineOption(points, titleColor = "#38bdf8") {
  const labels = points.map((p) => {
    try {
      return format(parseISO(p.hour_bucket), "MM-dd HH:mm");
    } catch {
      return p.hour_bucket;
    }
  });
  return {
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    legend: {
      top: 0,
      textStyle: { color: "#9fb2d1", fontSize: 11 },
    },
    grid: { left: 52, right: 18, top: 32, bottom: 38 },
    xAxis: {
      type: "category",
      data: labels,
      axisLabel: { color: "#6c82a6", fontSize: 10, rotate: 24 },
      axisLine: { lineStyle: { color: "#1f2e4a" } },
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#6c82a6", fontSize: 11 },
      splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
    },
    series: [
      {
        name: "Total flows",
        type: "line",
        smooth: true,
        symbolSize: 5,
        data: points.map((p) => p.total_flows),
        lineStyle: { color: titleColor, width: 2 },
        itemStyle: { color: titleColor },
        areaStyle: { color: "rgba(56,189,248,0.10)" },
      },
      {
        name: "Attack flows",
        type: "bar",
        barMaxWidth: 18,
        data: points.map((p) => p.attack_flows),
        itemStyle: { color: "#f43f5e", borderRadius: [3, 3, 0, 0] },
      },
    ],
  };
}

export function OverviewPage({ filters }) {
  const overview = useQuery({
    queryKey: ["overview", filters],
    queryFn: () => fetchOverview(filters),
  });
  const categories = useQuery({
    queryKey: ["threats-by-category", filters],
    queryFn: () => fetchThreatsByCategory(filters),
  });
  const timeline = useQuery({
    queryKey: ["timeline", filters],
    queryFn: () => fetchTimeline(filters),
  });
  const rules = useQuery({
    queryKey: ["soc-rules", filters.capture_session],
    queryFn: () => fetchSocRules(filters),
  });

  const session1Points = useMemo(
    () => (timeline.data || []).filter((p) => p.capture_session === 1),
    [timeline.data]
  );
  const session2Points = useMemo(
    () => (timeline.data || []).filter((p) => p.capture_session === 2),
    [timeline.data]
  );

  const categoryOption = useMemo(() => {
    const items = categories.data || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 112, right: 24, top: 14, bottom: 26 },
      xAxis: {
        type: "value",
        axisLabel: { color: "#6c82a6", fontSize: 11 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: items.map((c) => c.attack_category),
        axisLabel: { color: "#e6eefc", fontSize: 12 },
        axisLine: { lineStyle: { color: "#1f2e4a" } },
      },
      series: [
        {
          type: "bar",
          data: items.map((c) => ({
            value: c.flow_count,
            itemStyle: { color: SEV_COLORS[c.severity] || "#38bdf8", borderRadius: [0, 4, 4, 0] },
          })),
        },
      ],
    };
  }, [categories.data]);

  const severityOption = useMemo(() => {
    const items = overview.data?.severity_breakdown || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      legend: { bottom: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      series: [
        {
          type: "pie",
          radius: ["48%", "74%"],
          center: ["50%", "44%"],
          label: { color: "#e6eefc", fontSize: 11 },
          data: items.map((s) => ({
            name: `S${s.severity} · ${s.label}`,
            value: s.flow_count,
            itemStyle: { color: SEV_COLORS[s.severity] || "#38bdf8" },
          })),
        },
      ],
    };
  }, [overview.data]);

  if (overview.isError) {
    return (
      <div className="card">
        <ErrorState error={overview.error} onRetry={() => overview.refetch()} />
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tổng quan mối đe doạ</h1>
          <p className="page-desc">
            Theo dõi số luồng mạng, tỷ lệ tấn công, phân bố nhóm/severity và diễn biến theo giờ tách riêng hai đợt thu thập.
          </p>
        </div>
      </div>

      <div className="notice-banner">
        <AlertCircle size={15} color="#38bdf8" />
        <span>
          Dữ liệu phòng lab IXIA PerfectStorm gồm hai đợt cách nhau ~26 ngày (Session 1: 01/2015, Session 2: 02/2015) — biểu đồ thời gian không nối liền hai đợt.
        </span>
      </div>

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label"><Layers size={14} color="#38bdf8" /> Tổng số flow</div>
          <div className="kpi-value">{overview.isLoading ? "…" : formatNumber(overview.data?.total_flows)}</div>
          <div className="kpi-foot">Sau lọc hiện tại</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldAlert size={14} color="#f43f5e" /> Flow tấn công</div>
          <div className="kpi-value" style={{ color: "#fb7185" }}>
            {overview.isLoading ? "…" : formatNumber(overview.data?.attack_flows)}
          </div>
          <div className="kpi-foot">Theo nhãn ground-truth</div>
        </div>
        <div className="card">
          <div className="kpi-label"><TrendingUp size={14} color="#f97316" /> Tỷ lệ tấn công</div>
          <div className="kpi-value">
            {overview.isLoading ? "…" : `${((overview.data?.attack_rate || 0) * 100).toFixed(2)}%`}
          </div>
          <div className="kpi-foot">Không đại diện cho mạng doanh nghiệp thật</div>
        </div>
        <div className="card">
          <div className="kpi-label">Phân tách Session</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {(overview.data?.sessions || []).map((s) => (
              <div key={s.capture_session} style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                <span style={{ color: "var(--text-secondary)" }}>Session {s.capture_session}</span>
                <span className="mono">
                  {formatNumber(s.flow_count)} <span style={{ color: "#fb7185" }}>({formatNumber(s.attack_count)})</span>
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Phân bố theo nhóm tấn công</h2>
            <span className="card-sub">Màu theo Severity</span>
          </div>
          {categories.isLoading ? (
            <LoadingCard lines={6} />
          ) : (categories.data || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={categoryOption} height={290} />
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Phân bố theo Severity</h2>
            <span className="card-sub">S1 (Low) → S4 (Critical)</span>
          </div>
          {overview.isLoading ? (
            <LoadingCard lines={6} />
          ) : (overview.data?.severity_breakdown || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={severityOption} height={290} />
          )}
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Diễn biến theo giờ — Capture Session 1</h2>
            <span className="card-sub">Tháng 01/2015 (UTC)</span>
          </div>
          {timeline.isLoading ? (
            <LoadingCard lines={5} />
          ) : session1Points.length === 0 ? (
            <EmptyState title="Không có dữ liệu Session 1" />
          ) : (
            <EChartBox option={buildTimelineOption(session1Points, "#38bdf8")} height={260} />
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Diễn biến theo giờ — Capture Session 2</h2>
            <span className="card-sub">Tháng 02/2015 (UTC)</span>
          </div>
          {timeline.isLoading ? (
            <LoadingCard lines={5} />
          ) : session2Points.length === 0 ? (
            <EmptyState title="Không có dữ liệu Session 2" />
          ) : (
            <EChartBox option={buildTimelineOption(session2Points, "#22d3ee")} height={260} />
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Luật phát hiện SOC baseline (không dùng nhãn)</h2>
          <span className="card-sub">Từ các view mart.*</span>
        </div>
        {rules.isLoading ? (
          <LoadingCard lines={3} />
        ) : rules.isError ? (
          <ErrorState error={rules.error} onRetry={() => rules.refetch()} />
        ) : (
          <div className="grid-3">
            {(rules.data || []).map((rule) => (
              <div key={rule.rule} className="rule-card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong style={{ fontSize: 13 }}>{rule.title}</strong>
                  <span className={`badge ${rule.alert_count > 0 ? "badge-sev-3" : "badge-neutral"} mono`}>
                    {formatNumber(rule.alert_count)}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{rule.description}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
