import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { fetchAlerts, fetchModelPerformance } from "../api/soc.js";
import { DataTable } from "../components/DataTable.jsx";
import { formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

export function DetectionPerformancePage({ filters, searchString }) {
  const [offset, setOffset] = useState(0);
  const limit = 50;
  const perf = useQuery({
    queryKey: ["temporal-tcn-performance", filters],
    queryFn: () => fetchModelPerformance(filters),
  });
  const alerts = useQuery({
    queryKey: ["temporal-tcn-alerts", filters, offset],
    queryFn: () => fetchAlerts(filters, { limit, offset }),
  });

  const alertColumns = useMemo(
    () => [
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
        header: "TCN dự đoán",
        cell: ({ getValue }) => <span className="badge badge-info">{getValue() || "Chưa phân loại"}</span>,
      },
      {
        accessorKey: "attack_probability",
        header: "Xác suất tấn công",
        cell: ({ getValue }) => <span className="mono">{getValue() != null ? `${(Number(getValue()) * 100).toFixed(2)}%` : "—"}</span>,
      },
      {
        accessorKey: "true_attack_cat",
        header: "Nhãn dataset",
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
          <h1 className="page-title">Temporal TCN: Hiệu quả phát hiện</h1>
          <p className="page-desc">
            Mỗi dự đoán dùng cửa sổ flow theo thứ tự thời gian và được lưu tại <code>dw.fact_temporal_detection</code>.
          </p>
        </div>
      </div>

      {perf.isError ? (
        <div className="card"><ErrorState error={perf.error} onRetry={() => perf.refetch()} /></div>
      ) : perf.isLoading ? (
        <div className="card"><LoadingCard lines={4} /></div>
      ) : (perf.data?.metrics || []).length === 0 ? (
        <div className="card">
          <EmptyState
            title="Chưa có kết quả Temporal TCN trong warehouse"
            description="Chạy ml.evaluate_raw_capture trên các CSV gốc theo đúng thứ tự ETL và thêm --score-to-warehouse để ghi dự đoán."
          />
        </div>
      ) : (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Metric từ fact_temporal_detection</h2>
            <span className="card-sub">So sánh dự đoán nhị phân với nhãn UNSW-NB15</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Model version</th>
                  <th>Sequence length</th>
                  <th>Threshold</th>
                  <th>Scored flows</th>
                  <th>Alerts</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>FPR</th>
                  <th>FP / giờ</th>
                  <th>FN</th>
                </tr>
              </thead>
              <tbody>
                {perf.data.metrics.map((m) => (
                  <tr key={m.model_version}>
                    <td className="mono">{m.model_version}</td>
                    <td className="mono">{m.sequence_length}</td>
                    <td className="mono">{m.threshold != null ? `${(m.threshold * 100).toFixed(2)}%` : "—"}</td>
                    <td className="mono">{formatNumber(m.scored_count)}</td>
                    <td className="mono">{formatNumber(m.alert_count)}</td>
                    <td className="mono">{(m.precision * 100).toFixed(2)}%</td>
                    <td className="mono">{(m.recall * 100).toFixed(2)}%</td>
                    <td className="mono">{(m.fpr * 100).toFixed(2)}%</td>
                    <td className="mono">{m.false_alerts_per_hour}</td>
                    <td className="mono">{formatNumber(m.fn)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Flow Temporal TCN được gắn cờ tấn công</h2>
          <span className="card-sub">mart.v_temporal_tcn_alert_queue · bấm IP để điều tra</span>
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
            emptyMessage="Chưa có flow nào được Temporal TCN gắn cờ."
          />
        )}
      </div>
    </>
  );
}
