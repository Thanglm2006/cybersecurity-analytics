import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { fetchAlerts, fetchModelPerformance } from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { DataTable } from "../components/DataTable.jsx";
import { SeverityBadge, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

export function DetectionPerformancePage({ filters, searchString }) {
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const perf = useQuery({
    queryKey: ["model-performance", filters],
    queryFn: () => fetchModelPerformance(filters),
  });
  const alerts = useQuery({
    queryKey: ["alerts", filters, offset],
    queryFn: () => fetchAlerts(filters, { limit, offset }),
  });

  const ablationOption = useMemo(() => {
    const variants = perf.data?.offline_evaluation?.variants;
    if (!variants) return null;
    const rows = [];
    for (const [variant, block] of Object.entries(variants)) {
      const models = block?.binary?.models || {};
      for (const [name, m] of Object.entries(models)) {
        rows.push({
          label: `${name} (${variant})`,
          recall: Number(((m.recall || 0) * 100).toFixed(2)),
          precision: Number(((m.precision || 0) * 100).toFixed(2)),
          prAuc: Number(((m.pr_auc || 0) * 100).toFixed(2)),
        });
      }
    }
    if (rows.length === 0) return null;
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 50, right: 20, top: 34, bottom: 54 },
      xAxis: {
        type: "category",
        data: rows.map((r) => r.label),
        axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 20 },
      },
      yAxis: {
        type: "value",
        max: 100,
        axisLabel: { color: "#6c82a6", formatter: "{value}%" },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      series: [
        { name: "Recall", type: "bar", data: rows.map((r) => r.recall), itemStyle: { color: "#38bdf8" } },
        { name: "Precision", type: "bar", data: rows.map((r) => r.precision), itemStyle: { color: "#22c55e" } },
        { name: "PR-AUC", type: "bar", data: rows.map((r) => r.prAuc), itemStyle: { color: "#f97316" } },
      ],
    };
  }, [perf.data]);

  const alertColumns = useMemo(
    () => [
      {
        accessorKey: "priority",
        header: "Priority",
        cell: ({ getValue }) => <SeverityBadge severity={getValue()} />,
      },
      {
        accessorKey: "start_ts",
        header: "Thời gian",
        cell: ({ getValue }) => {
          try {
            return <span className="mono">{format(parseISO(getValue()), "yyyy-MM-dd HH:mm:ss")}</span>;
          } catch {
            return <span className="mono">{getValue()}</span>;
          }
        },
      },
      {
        accessorKey: "source_ip",
        header: "Source IP",
        cell: ({ getValue }) => (
          <Link className="mono" to={`/investigation?ip=${encodeURIComponent(getValue())}${searchString ? `&${searchString.slice(1)}` : ""}`}>
            {getValue()}
          </Link>
        ),
      },
      {
        accessorKey: "destination_ip",
        header: "Destination IP",
        cell: ({ getValue }) => (
          <Link className="mono" to={`/investigation?ip=${encodeURIComponent(getValue())}${searchString ? `&${searchString.slice(1)}` : ""}`}>
            {getValue()}
          </Link>
        ),
      },
      {
        accessorKey: "attack_category",
        header: "Dự đoán",
        cell: ({ getValue }) => <span className="badge badge-info">{getValue() || "Anomaly"}</span>,
      },
      {
        accessorKey: "attack_score",
        header: "Attack Score",
        cell: ({ getValue }) => <span className="mono">{getValue() != null ? Number(getValue()).toFixed(3) : "—"}</span>,
      },
      {
        accessorKey: "anomaly_score",
        header: "Anomaly",
        cell: ({ getValue }) => <span className="mono">{getValue() != null ? Number(getValue()).toFixed(3) : "—"}</span>,
      },
      {
        accessorKey: "true_attack_cat",
        header: "Nhãn thật",
        cell: ({ row }) => (
          <span style={{ color: row.original.true_label === 1 ? "#fb7185" : "var(--text-muted)", fontSize: 12 }}>
            {row.original.true_attack_cat || (row.original.true_label === 1 ? "Attack" : "Normal")}
          </span>
        ),
      },
    ],
    [searchString]
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Hiệu quả phát hiện & Hàng đợi cảnh báo</h1>
          <p className="page-desc">
            Theo dõi Recall, Precision, FPR, cảnh báo giả/giờ từ warehouse (`mart.v_model_evaluation`) và so sánh ablation `full` vs `no_ttl`.
          </p>
        </div>
      </div>

      {perf.isError ? (
        <div className="card">
          <ErrorState error={perf.error} onRetry={() => perf.refetch()} />
        </div>
      ) : perf.isLoading ? (
        <div className="card"><LoadingCard lines={4} /></div>
      ) : (perf.data?.metrics || []).length === 0 ? (
        <div className="card">
          <EmptyState
            title="Chưa có model scoring trong dw.fact_detection"
            description="Chạy `python -m ml.run_pipeline --dsn $DW_DSN --score` để huấn luyện 3 lớp mô hình và ghi cảnh báo ngược vào warehouse."
          />
        </div>
      ) : (
        <div className="card">
          <h2 className="card-title">Metrics trực tiếp từ Warehouse</h2>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Task</th>
                  <th>Scored</th>
                  <th>Alerts</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>FPR</th>
                  <th>FP / giờ</th>
                  <th>Bỏ sót (FN)</th>
                </tr>
              </thead>
              <tbody>
                {perf.data.metrics.map((m) => (
                  <tr key={m.model_key}>
                    <td className="mono">{m.model_name || `model-${m.model_key}`}</td>
                    <td><span className="badge badge-info">{m.model_task || "—"}</span></td>
                    <td className="mono">{formatNumber(m.scored_count)}</td>
                    <td className="mono">{formatNumber(m.alert_count)}</td>
                    <td className="mono">{(m.precision * 100).toFixed(2)}%</td>
                    <td className="mono" style={{ color: "#38bdf8" }}>{(m.recall * 100).toFixed(2)}%</td>
                    <td className="mono">{(m.fpr * 100).toFixed(2)}%</td>
                    <td className="mono">{m.false_alerts_per_hour}</td>
                    <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(m.fn)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {ablationOption && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">So sánh Offline Ablation: `full` vs `no_ttl`</h2>
            <span className="card-sub">Từ reports/ml_evaluation.json</span>
          </div>
          <EChartBox option={ablationOption} height={290} />
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Hàng đợi cảnh báo ưu tiên</h2>
          <span className="card-sub">mart.v_alert_queue · bấm IP để điều tra</span>
        </div>
        {alerts.isError ? (
          <ErrorState error={alerts.error} onRetry={() => alerts.refetch()} />
        ) : alerts.isLoading ? (
          <LoadingCard lines={6} />
        ) : (
          <DataTable
            data={alerts.data?.items || []}
            columns={alertColumns}
            total={alerts.data?.total || 0}
            limit={limit}
            offset={offset}
            onPageChange={setOffset}
            emptyMessage="Chưa có cảnh báo nào khớp bộ lọc hiện tại."
          />
        )}
      </div>
    </>
  );
}
