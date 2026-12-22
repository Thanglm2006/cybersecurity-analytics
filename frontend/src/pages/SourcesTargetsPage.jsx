import React, { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { fetchSourcesTargetsSummary } from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { SeverityBadge, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

export function SourcesTargetsPage({ filters, searchString }) {
  const query = useQuery({
    queryKey: ["sources-targets-summary", filters],
    queryFn: () => fetchSourcesTargetsSummary(filters),
  });

  const heatmapOption = useMemo(() => {
    const matrix = query.data?.matrix || [];
    const sources = [...new Set(matrix.map((m) => m.source_ip))];
    const targets = [...new Set(matrix.map((m) => m.destination_ip))];
    const data = matrix.map((m) => [
      targets.indexOf(m.destination_ip),
      sources.indexOf(m.source_ip),
      m.attack_flows,
    ]);
    const maxVal = Math.max(...matrix.map((m) => m.attack_flows), 1);

    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) =>
          `${sources[p.value[1]]} → ${targets[p.value[0]]}<br/>Attack flows: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 124, right: 24, top: 18, bottom: 72 },
      xAxis: {
        type: "category",
        data: targets,
        axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 32 },
        splitArea: { show: true, areaStyle: { color: ["rgba(15,23,42,0.2)", "rgba(20,31,54,0.35)"] } },
      },
      yAxis: {
        type: "category",
        data: sources,
        axisLabel: { color: "#9fb2d1", fontSize: 10 },
      },
      visualMap: {
        min: 0,
        max: maxVal,
        calculable: true,
        orient: "horizontal",
        left: "center",
        bottom: 6,
        textStyle: { color: "#9fb2d1", fontSize: 10 },
        inRange: { color: ["#14213d", "#0284c7", "#f97316", "#f43f5e"] },
      },
      series: [
        {
          type: "heatmap",
          data,
          emphasis: { itemStyle: { borderColor: "#e6eefc", borderWidth: 1 } },
        },
      ],
    };
  }, [query.data]);

  const serviceOption = useMemo(() => {
    const items = query.data?.top_services || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 78, right: 22, top: 16, bottom: 26 },
      xAxis: {
        type: "value",
        axisLabel: { color: "#6c82a6", fontSize: 11 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: items.map((s) => `${s.service}${s.capture_session ? ` (S${s.capture_session})` : ""}`),
        axisLabel: { color: "#e6eefc", fontSize: 12 },
      },
      series: [
        {
          name: "Attack flows",
          type: "bar",
          data: items.map((s) => s.attack_flows),
          itemStyle: { color: "#f97316", borderRadius: [0, 4, 4, 0] },
        },
      ],
    };
  }, [query.data]);

  if (query.isError) {
    return (
      <div className="card">
        <ErrorState error={query.error} onRetry={() => query.refetch()} />
      </div>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Nguồn và mục tiêu tấn công</h1>
          <p className="page-desc">
            Nhận diện các máy tấn công nổi bật, mục tiêu bị nhắm, dịch vụ bị khai thác và ma trận tương tác source × destination.
          </p>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Ma trận Source × Destination</h2>
            <span className="card-sub">Top 40 cặp có nhiều attack flows</span>
          </div>
          {query.isLoading ? (
            <LoadingCard lines={7} />
          ) : (query.data?.matrix || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={heatmapOption} height={360} />
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Dịch vụ bị nhắm nhiều nhất</h2>
            <span className="card-sub">Theo mart.v_top_services</span>
          </div>
          {query.isLoading ? (
            <LoadingCard lines={7} />
          ) : (query.data?.top_services || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={serviceOption} height={360} />
          )}
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">Top máy nguồn tấn công</h2>
          {query.isLoading ? (
            <LoadingCard lines={5} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>Attack flows</th>
                    <th>Loại</th>
                    <th>Đích</th>
                    <th>Max Sev</th>
                  </tr>
                </thead>
                <tbody>
                  {(query.data?.top_sources || []).map((row) => (
                    <tr key={row.ip}>
                      <td className="mono">
                        <Link to={`/investigation?ip=${encodeURIComponent(row.ip)}${searchString ? `&${searchString.slice(1)}` : ""}`}>
                          {row.ip}
                        </Link>
                      </td>
                      <td className="mono">{formatNumber(row.attack_flows)}</td>
                      <td className="mono">{row.attack_types}</td>
                      <td className="mono">{row.counterparts}</td>
                      <td><SeverityBadge severity={row.max_severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h2 className="card-title">Top máy đích bị nhắm</h2>
          {query.isLoading ? (
            <LoadingCard lines={5} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Destination IP</th>
                    <th>Attack flows</th>
                    <th>Loại</th>
                    <th>Nguồn</th>
                    <th>Max Sev</th>
                  </tr>
                </thead>
                <tbody>
                  {(query.data?.top_targets || []).map((row) => (
                    <tr key={row.ip}>
                      <td className="mono">
                        <Link to={`/investigation?ip=${encodeURIComponent(row.ip)}${searchString ? `&${searchString.slice(1)}` : ""}`}>
                          {row.ip}
                        </Link>
                      </td>
                      <td className="mono">{formatNumber(row.attack_flows)}</td>
                      <td className="mono">{row.attack_types}</td>
                      <td className="mono">{row.counterparts}</td>
                      <td><SeverityBadge severity={row.max_severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
