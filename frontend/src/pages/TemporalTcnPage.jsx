import React, { useMemo, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, Cpu, Play, Upload, XCircle } from "lucide-react";
import { fetchTcnSavedMetrics, fetchTcnStatus, runTcnSample, runTcnUpload } from "../api/dashboardV2.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, LoadingCard } from "../components/StateView.jsx";

export function TemporalTcnPage() {
  const [fileIndex, setFileIndex] = useState(1);
  const [startRow, setStartRow] = useState(0);
  const [nRows, setNRows] = useState(2000);
  const [selectedFile, setSelectedFile] = useState(null);
  const [rowFilter, setRowFilter] = useState("all"); // all | attack | mismatch
  const [liveResult, setLiveResult] = useState(null);

  const statusQuery = useQuery({ queryKey: ["tcn-status"], queryFn: fetchTcnStatus });
  const savedQuery = useQuery({ queryKey: ["tcn-saved-metrics"], queryFn: fetchTcnSavedMetrics });

  const sampleMut = useMutation({
    mutationFn: runTcnSample,
    onSuccess: (data) => setLiveResult(data),
  });

  const uploadMut = useMutation({
    mutationFn: runTcnUpload,
    onSuccess: (data) => setLiveResult(data),
  });

  const isRunning = sampleMut.isPending || uploadMut.isPending;
  const runError = sampleMut.error || uploadMut.error;

  const activeBinary = liveResult?.binary_metrics || savedQuery.data?.metrics?.binary_metrics_at_validation_f1_threshold || null;
  const activeCat = liveResult?.category_metrics || savedQuery.data?.metrics?.category_metrics || null;
  const activeThresholds = liveResult?.thresholds || statusQuery.data?.thresholds || savedQuery.data?.metrics?.thresholds || null;

  const distOption = useMemo(() => {
    const items = liveResult?.predicted_distribution || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 112, right: 20, top: 14, bottom: 26 },
      xAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10 }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      yAxis: { type: "category", inverse: true, data: items.map((i) => i.category), axisLabel: { color: "#e6eefc", fontSize: 11 } },
      series: [{
        type: "bar", barMinHeight: 4,
        data: items.map((i) => ({
          value: i.count,
          itemStyle: { color: i.category === "Normal" ? "#10b981" : "#f43f5e", borderRadius: [0, 4, 4, 0] },
        })),
      }],
    };
  }, [liveResult]);

  const histOption = useMemo(() => {
    const items = liveResult?.probability_histogram || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      grid: { left: 50, right: 16, top: 16, bottom: 32 },
      xAxis: { type: "category", data: items.map((i) => i.bin), axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 20 } },
      yAxis: { type: "value", axisLabel: { color: "#6c82a6", fontSize: 10 }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      series: [{ name: "Flows", type: "bar", data: items.map((i) => i.count), itemStyle: { color: "#38bdf8", borderRadius: [4, 4, 0, 0] } }],
    };
  }, [liveResult]);

  const catCmOption = useMemo(() => {
    const labels = activeCat?.labels || [];
    const cm = activeCat?.confusion_matrix || [];
    if (labels.length === 0 || cm.length === 0) return null;
    const data = [];
    let maxVal = 1;
    for (let r = 0; r < cm.length; r += 1) {
      for (let c = 0; c < cm[r].length; c += 1) {
        data.push([c, r, cm[r][c]]);
        if (cm[r][c] > maxVal) maxVal = cm[r][c];
      }
    }
    return {
      backgroundColor: "transparent",
      tooltip: {
        position: "top",
        formatter: (p) => `Thật: <b>${labels[p.value[1]]}</b><br/>Dự đoán: <b>${labels[p.value[0]]}</b><br/>Flows: <b>${formatNumber(p.value[2])}</b>`,
      },
      grid: { left: 108, right: 18, top: 14, bottom: 72 },
      xAxis: { type: "category", data: labels, axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 28 } },
      yAxis: { type: "category", data: labels, axisLabel: { color: "#9fb2d1", fontSize: 10 } },
      visualMap: { min: 0, max: maxVal, orient: "horizontal", left: "center", bottom: 2, textStyle: { color: "#9fb2d1", fontSize: 10 }, inRange: { color: ["#14213d", "#0284c7", "#eab308", "#f43f5e"] } },
      series: [{ type: "heatmap", data, label: { show: labels.length <= 10, color: "#e6eefc", fontSize: 10 } }],
    };
  }, [activeCat]);

  const filteredPredictions = useMemo(() => {
    const rows = liveResult?.predictions || [];
    if (rowFilter === "attack") return rows.filter((r) => r.predicted_label === 1);
    if (rowFilter === "mismatch") return rows.filter((r) => r.is_match === false);
    return rows;
  }, [liveResult, rowFilter]);

  const st = statusQuery.data;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Phát hiện tấn công dựa trên luồng truy cập (Temporal TCN)</h1>
          <p className="page-desc">
            Chấm điểm chuỗi luồng thời gian bằng <code className="mono">models/unsw_nb15_temporal_tcn.pt</code> qua <code className="mono">ml/evaluate_raw_capture.py</code>.
          </p>
        </div>
      </div>

      {/* Model Status Strip */}
      <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(185px, 1fr))" }}>
        <div className="card">
          <div className="kpi-label"><Cpu size={14} color="#38bdf8" /> Trạng thái model</div>
          <div className="kpi-value" style={{ fontSize: 18, color: st?.model_exists && st?.torch_available ? "#4ade80" : "#fb7185" }}>
            {statusQuery.isLoading ? "…" : st?.model_exists && st?.torch_available ? "Sẵn sàng" : "Thiếu torch/model"}
          </div>
          <div className="kpi-foot mono">{st?.model_size_bytes ? `${(st.model_size_bytes / 1024).toFixed(0)} KB · ${st.device}` : "unsw_nb15_temporal_tcn.pt"}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Sequence Length</div>
          <div className="kpi-value">{st?.sequence_length ?? "—"}</div>
          <div className="kpi-foot">Cửa sổ chuỗi luồng liên tiếp</div>
        </div>
        <div className="card">
          <div className="kpi-label">Ngưỡng Best F1</div>
          <div className="kpi-value" style={{ fontSize: 22, color: "#38bdf8" }}>
            {activeThresholds?.validation_best_f1 != null ? Number(activeThresholds.validation_best_f1).toFixed(4) : "—"}
          </div>
          <div className="kpi-foot">Từ tập validation</div>
        </div>
        <div className="card">
          <div className="kpi-label">Ngưỡng FPR 5%</div>
          <div className="kpi-value" style={{ fontSize: 22, color: "#eab308" }}>
            {activeThresholds?.validation_fpr5 != null ? Number(activeThresholds.validation_fpr5).toFixed(4) : "—"}
          </div>
          <div className="kpi-foot">Giảm báo động giả</div>
        </div>
        <div className="card">
          <div className="kpi-label">Số lớp phân loại</div>
          <div className="kpi-value">{st?.label_classes?.length || "—"}</div>
          <div className="kpi-foot">Normal + 9 nhóm tấn công</div>
        </div>
      </div>

      {st?.load_error && (
        <div className="notice-banner" style={{ borderColor: "rgba(244,63,94,0.45)", color: "#fda4af" }}>
          <AlertTriangle size={16} />
          <span>Không tải được model: {st.load_error}</span>
        </div>
      )}

      {/* 2 Live Inference Controls */}
      <div className="grid-2">
        <div className="card">
          <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Play size={15} color="#38bdf8" /> Chạy trực tiếp trên dữ liệu thô (`data/raw/`)
          </h2>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "flex-end" }}>
            <div className="filter-group">
              <label className="filter-label">File raw</label>
              <select className="control mono" style={{ minWidth: 165 }} value={fileIndex} onChange={(e) => setFileIndex(Number(e.target.value))}>
                {[1, 2, 3, 4].map((i) => <option key={i} value={i}>UNSW-NB15_{i}.csv</option>)}
              </select>
            </div>
            <div className="filter-group">
              <label className="filter-label">Bắt đầu từ dòng</label>
              <input type="number" min={0} step={500} className="control mono" style={{ width: 120, minWidth: 100 }} value={startRow} onChange={(e) => setStartRow(Math.max(0, Number(e.target.value) || 0))} />
            </div>
            <div className="filter-group">
              <label className="filter-label">Số luồng</label>
              <select className="control mono" style={{ minWidth: 104 }} value={nRows} onChange={(e) => setNRows(Number(e.target.value))}>
                {[500, 1000, 2000, 5000, 10000].map((n) => <option key={n} value={n}>{formatNumber(n)}</option>)}
              </select>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={isRunning || !st?.torch_available}
              onClick={() => sampleMut.mutate({ file_index: fileIndex, start_row: startRow, n_rows: nRows })}
            >
              <Activity size={14} /> {sampleMut.isPending ? "Đang suy luận…" : "Chạy phát hiện TCN"}
            </button>
          </div>
          <div className="card-sub">
            Đọc đúng đoạn luồng liên tiếp giữ nguyên thứ tự thời gian để TCN tính cửa sổ chuỗi.
          </div>
        </div>

        <div className="card">
          <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Upload size={15} color="#38bdf8" /> Upload file CSV thô (49 cột, không header)
          </h2>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
            <input
              type="file"
              accept=".csv,text/csv"
              className="control"
              style={{ flex: 1, minWidth: 200 }}
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
            <button
              type="button"
              className="btn btn-primary"
              disabled={isRunning || !selectedFile || !st?.torch_available}
              onClick={() => selectedFile && uploadMut.mutate(selectedFile)}
            >
              <Upload size={14} /> {uploadMut.isPending ? "Đang phân tích…" : "Phân tích file"}
            </button>
          </div>
          <div className="card-sub">
            Hỗ trợ tối đa 25.000 dòng mỗi lần upload trực tiếp từ trình duyệt.
          </div>
        </div>
      </div>

      {runError && (
        <div className="notice-banner" style={{ borderColor: "rgba(244,63,94,0.45)", color: "#fda4af" }}>
          <XCircle size={16} />
          <span>Lỗi suy luận: {runError?.response?.data?.detail || runError?.message}</span>
        </div>
      )}

      {isRunning && <div className="card"><LoadingCard lines={6} /></div>}

      {/* Summary & Metrics */}
      {liveResult && (
        <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))" }}>
          <div className="card">
            <div className="kpi-label">Nguồn chấm điểm</div>
            <div style={{ fontSize: 12.5, fontWeight: 600 }} className="mono">{liveResult.source}</div>
            <div className="kpi-foot">{liveResult.elapsed_ms} ms · {liveResult.device}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Luồng đã chấm</div>
            <div className="kpi-value">{formatNumber(liveResult.scored_rows)}</div>
          </div>
          <div className="card">
            <div className="kpi-label">Phát hiện tấn công (F1)</div>
            <div className="kpi-value" style={{ color: "#fb7185" }}>{formatNumber(liveResult.summary.detected_attacks_f1)}</div>
            <div className="kpi-foot">{liveResult.summary.attack_rate_f1_pct}% tổng luồng</div>
          </div>
          <div className="card">
            <div className="kpi-label">Phát hiện (ngưỡng FPR5)</div>
            <div className="kpi-value" style={{ color: "#eab308" }}>{formatNumber(liveResult.summary.detected_attacks_fpr5)}</div>
            <div className="kpi-foot">{liveResult.summary.attack_rate_fpr5_pct}% tổng luồng</div>
          </div>
          <div className="card">
            <div className="kpi-label">Xác suất tấn công TB</div>
            <div className="kpi-value">{liveResult.summary.avg_probability.toFixed(3)}</div>
          </div>
        </div>
      )}

      {activeBinary && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Độ chính xác nhị phân (Normal vs Attack — ngưỡng validation Best F1)</h2>
            <span className="card-sub">
              {liveResult ? "Kết quả phiên chạy vừa rồi" : "Từ reports/unsw_nb15_raw_predictions.metrics.json"}
            </span>
          </div>
          <div className="kpi-grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(135px, 1fr))" }}>
            {[
              ["Precision", activeBinary.precision],
              ["Recall", activeBinary.recall],
              ["Macro-F1", activeBinary.macro_f1],
              ["PR-AUC", activeBinary.pr_auc],
              ["ROC-AUC", activeBinary.roc_auc],
              ["Balanced Acc", activeBinary.balanced_accuracy],
              ["MCC", activeBinary.mcc],
            ].map(([label, val]) => (
              <div key={label} className="rule-card">
                <div className="kpi-label">{label}</div>
                <div className="mono" style={{ fontSize: 20, fontWeight: 700, color: "#38bdf8" }}>
                  {val != null ? `${(Number(val) * 100).toFixed(2)}%` : "—"}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {liveResult && (
        <div className="grid-2">
          <div className="card">
            <h3 className="card-title">Phân bố nhóm tấn công do TCN dự đoán</h3>
            <EChartBox option={distOption} height={280} />
          </div>
          <div className="card">
            <h3 className="card-title">Phân bố xác suất tấn công (`attack_probability`)</h3>
            <EChartBox option={histOption} height={280} />
          </div>
        </div>
      )}

      {catCmOption && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Ma trận nhầm lẫn đa lớp (TemporalMultiTaskTCN)</h2>
            <span className="card-sub">Macro-F1: {((activeCat.macro_f1 || 0) * 100).toFixed(2)}% · Weighted-F1: {((activeCat.weighted_f1 || 0) * 100).toFixed(2)}%</span>
          </div>
          <EChartBox option={catCmOption} height={340} />
        </div>
      )}

      {liveResult && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Chi tiết luồng đã phát hiện (preview top 200)</h2>
            <div style={{ display: "flex", gap: 6 }}>
              {[["all", "Tất cả"], ["attack", "Chỉ Attack dự đoán"], ["mismatch", "Dự đoán sai"]].map(([k, lbl]) => (
                <button key={k} type="button" className={`btn${rowFilter === k ? " btn-primary" : ""}`} style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => setRowFilter(k)}>
                  {lbl}
                </button>
              ))}
            </div>
          </div>
          {filteredPredictions.length === 0 ? (
            <EmptyState title="Không có dòng nào khớp bộ lọc" />
          ) : (
            <div className="table-wrap" style={{ maxHeight: 460 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Flow</th>
                    <th>Nguồn → Đích</th>
                    <th>Port</th>
                    <th>Proto/Svc</th>
                    <th>Xác suất</th>
                    <th>Dự đoán TCN</th>
                    <th>Nhãn thật</th>
                    <th>Khớp</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPredictions.map((r) => (
                    <tr key={r.flow_id}>
                      <td className="mono">{r.flow_id}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{r.srcip} → {r.dstip}</td>
                      <td className="mono">{r.dsport}</td>
                      <td className="mono">{r.proto}/{r.service}</td>
                      <td className="mono" style={{ color: r.attack_probability >= 0.5 ? "#fb7185" : "#4ade80", fontWeight: 600 }}>
                        {(r.attack_probability * 100).toFixed(1)}%
                      </td>
                      <td>
                        <span className={`badge ${r.predicted_label === 1 ? "badge-sev-4" : "badge-sev-1"}`}>
                          {r.predicted_attack_cat}
                        </span>
                      </td>
                      <td style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        {r.actual_attack_cat || "—"}
                      </td>
                      <td>
                        {r.is_match === true ? <CheckCircle2 size={15} color="#4ade80" /> : r.is_match === false ? <XCircle size={15} color="#fb7185" /> : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {!liveResult && !activeBinary && (
        <div className="card">
          <EmptyState
            title="Chưa có kết quả suy luận TCN"
            description="Chọn file UNSW-NB15_1..4.csv hoặc upload một file CSV 49 cột ở trên, rồi bấm 'Chạy phát hiện TCN' để chấm điểm trực tiếp bằng models/unsw_nb15_temporal_tcn.pt."
          />
        </div>
      )}
    </>
  );
}
