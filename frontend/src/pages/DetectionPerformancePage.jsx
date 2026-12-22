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

  const multiclassInfo = useMemo(() => {
    const mc =
      perf.data?.offline_evaluation?.variants?.full?.multiclass ||
      perf.data?.offline_evaluation?.variants?.no_ttl?.multiclass;
    if (!mc || mc.skipped || !mc.best_model) return null;
    return { bestModel: mc.best_model, ...(mc.models?.[mc.best_model] || {}) };
  }, [perf.data]);

  const perClassOption = useMemo(() => {
    const list = multiclassInfo?.per_class || [];
    if (list.length === 0) return null;
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 112, right: 20, top: 32, bottom: 26 },
      xAxis: {
        type: "value",
        max: 100,
        axisLabel: { color: "#6c82a6", formatter: "{value}%" },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: list.map((c) => `${c.attack_category} (n=${c.support})`),
        axisLabel: { color: "#e6eefc", fontSize: 11 },
      },
      series: [
        { name: "Recall", type: "bar", data: list.map((c) => Number(((c.recall || 0) * 100).toFixed(2))), itemStyle: { color: "#38bdf8" } },
        { name: "F1", type: "bar", data: list.map((c) => Number(((c.f1 || 0) * 100).toFixed(2))), itemStyle: { color: "#22c55e" } },
      ],
    };
  }, [multiclassInfo]);

  const confusionOption = useMemo(() => {
    const labels = multiclassInfo?.labels || [];
    const matrix = multiclassInfo?.confusion_matrix || [];
    if (labels.length === 0 || matrix.length === 0) return null;
    const data = [];
    let maxVal = 1;
    for (let r = 0; r < matrix.length; r += 1) {
      for (let c = 0; c < matrix[r].length; c += 1) {
        const val = matrix[r][c];
        data.push([c, r, val]);
        if (val > maxVal) maxVal = val;
      }
    }
    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) => `Thật: <b>${labels[p.value[1]]}</b><br/>Dự đoán: <b>${labels[p.value[0]]}</b><br/>Số flow: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 108, right: 20, top: 14, bottom: 72 },
      xAxis: { type: "category", data: labels, axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 28 } },
      yAxis: { type: "category", data: labels, axisLabel: { color: "#9fb2d1", fontSize: 10 } },
      visualMap: {
        min: 0,
        max: maxVal,
        orient: "horizontal",
        left: "center",
        bottom: 4,
        textStyle: { color: "#9fb2d1", fontSize: 10 },
        inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f43f5e"] },
      },
      series: [{ type: "heatmap", data, label: { show: labels.length <= 10, color: "#e6eefc", fontSize: 10 } }],
    };
  }, [multiclassInfo]);

  const anomalySummary = useMemo(() => {
    const an =
      perf.data?.offline_evaluation?.variants?.full?.anomaly ||
      perf.data?.offline_evaluation?.variants?.no_ttl?.anomaly;
    return an?.models || null;
  }, [perf.data]);

  const crossSessionSummary = useMemo(() => {
    return perf.data?.offline_evaluation?.cross_session_generalization || null;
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

      {(perClassOption || confusionOption) && (
        <div className="grid-2">
          {perClassOption && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Recall & F1 từng nhóm tấn công ({multiclassInfo?.bestModel})</h2>
                <span className="card-sub">Macro-F1: {((multiclassInfo?.macro_f1 || 0) * 100).toFixed(2)}%</span>
              </div>
              <EChartBox option={perClassOption} height={310} />
            </div>
          )}
          {confusionOption && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Ma trận nhầm lẫn (Confusion Matrix)</h2>
                <span className="card-sub">Phân loại đa lớp</span>
              </div>
              <EChartBox option={confusionOption} height={310} />
            </div>
          )}
        </div>
      )}

      {(anomalySummary || crossSessionSummary) && (
        <div className="grid-2">
          {anomalySummary && (
            <div className="card">
              <h2 className="card-title">Lớp 3 — Phát hiện bất thường (Recall tại FPR cố định)</h2>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Model</th>
                      <th>Target FPR</th>
                      <th>Recall</th>
                      <th>FPR thực</th>
                      <th>PR-AUC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(anomalySummary).map(([name, m]) => (
                      <tr key={name}>
                        <td className="mono">{name}</td>
                        <td className="mono">{((m.target_fpr || 0) * 100).toFixed(1)}%</td>
                        <td className="mono" style={{ color: "#38bdf8" }}>{((m.recall || 0) * 100).toFixed(2)}%</td>
                        <td className="mono">{((m.fpr || 0) * 100).toFixed(2)}%</td>
                        <td className="mono">{((m.pr_auc || 0) * 100).toFixed(2)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {crossSessionSummary && (
            <div className="card">
              <h2 className="card-title">Kiểm thử tổng quát hoá: Train Session 1 → Test Session 2</h2>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Variant</th>
                      <th>Best Model</th>
                      <th>Recall</th>
                      <th>Precision</th>
                      <th>PR-AUC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(crossSessionSummary).map(([variant, block]) => {
                      const best = block?.models?.[block?.best_model];
                      if (!best) return null;
                      return (
                        <tr key={variant}>
                          <td className="mono">{variant}</td>
                          <td className="mono">{block.best_model}</td>
                          <td className="mono" style={{ color: "#38bdf8" }}>{((best.recall || 0) * 100).toFixed(2)}%</td>
                          <td className="mono">{((best.precision || 0) * 100).toFixed(2)}%</td>
                          <td className="mono">{((best.pr_auc || 0) * 100).toFixed(2)}%</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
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
