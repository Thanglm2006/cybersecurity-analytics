import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Cpu, Sliders } from "lucide-react";
import { fetchFuzzyLive, simulateFuzzyResponse } from "../api/dashboardV2.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { formatNumber } from "./SeverityBadge.jsx";
import { LoadingCard } from "./StateView.jsx";

const ATTACK_TYPES = [
  "Worms",
  "Shellcode",
  "Backdoors",
  "Exploits",
  "DoS",
  "Generic",
  "Fuzzers",
  "Analysis",
  "Reconnaissance",
];

const COUNT_PRESETS = [5, 50, 500, 5000, 50000, 200000];

export function FuzzyResponsePanel({ captureSession, assetWeight, onAssetWeightChange }) {
  const [attackCat, setAttackCat] = useState("DoS");
  const [attackCount, setAttackCount] = useState(500);

  const sim = useQuery({
    queryKey: ["fuzzy-sim", attackCat, attackCount, assetWeight],
    queryFn: () =>
      simulateFuzzyResponse({
        attack_cat: attackCat,
        attack_count: Math.max(1, Number(attackCount) || 1),
        asset_weight: assetWeight,
      }),
  });

  const live = useQuery({
    queryKey: ["fuzzy-live", captureSession, assetWeight],
    queryFn: () => fetchFuzzyLive({ capture_session: captureSession, asset_weight: assetWeight }),
  });

  const curveOption = useMemo(() => {
    const curve = sim.data?.defuzz_curve || [];
    const score = sim.data?.crisp_score ?? 0;
    const xs = curve.map((p) => p.x);
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 10.5 } },
      grid: { left: 42, right: 16, top: 32, bottom: 28 },
      xAxis: {
        type: "category",
        data: xs,
        axisLabel: { color: "#6c82a6", fontSize: 10 },
      },
      yAxis: {
        type: "value",
        min: 0,
        max: 1.05,
        axisLabel: { color: "#6c82a6", fontSize: 10 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      series: [
        { name: "Watchlist", type: "line", showSymbol: false, data: curve.map((p) => p.watchlist), lineStyle: { color: "#22c55e", width: 1.4, type: "dashed" } },
        { name: "Rate Limit", type: "line", showSymbol: false, data: curve.map((p) => p.rate_limit), lineStyle: { color: "#eab308", width: 1.4, type: "dashed" } },
        { name: "Block & Patch", type: "line", showSymbol: false, data: curve.map((p) => p.block_patch), lineStyle: { color: "#f97316", width: 1.4, type: "dashed" } },
        { name: "Emergency Isolate", type: "line", showSymbol: false, data: curve.map((p) => p.emergency_isolate), lineStyle: { color: "#f43f5e", width: 1.4, type: "dashed" } },
        {
          name: "Fuzzy Output (Mamdani)",
          type: "line",
          showSymbol: false,
          data: curve.map((p) => p.aggregated),
          lineStyle: { color: "#38bdf8", width: 2.6 },
          areaStyle: { color: "rgba(56,189,248,0.22)" },
          markLine: {
            symbol: "none",
            lineStyle: { color: "#ffffff", width: 2, type: "solid" },
            label: { formatter: `Centroid: ${score}`, color: "#ffffff", fontWeight: 700, fontSize: 11 },
            data: [{ xAxis: String(Math.min(100, Math.max(0, Math.round(score / 2) * 2))) }],
          },
        },
      ],
    };
  }, [sim.data]);

  const result = sim.data;

  return (
    <div className="card" style={{ gap: 16 }}>
      <div className="card-header">
        <div>
          <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 16 }}>
            <Cpu size={17} color="#38bdf8" /> Mô phỏng xử lý tấn công bằng Fuzzy Logic (Mamdani)
          </h2>
          <span className="card-sub">
            2 đầu vào mờ: <strong>Kiểu tấn công (Severity 1–4)</strong> + <strong>Số lần tấn công (thang log10)</strong> × trọng số tài sản → Giải mờ Centroid (0–100)
          </span>
        </div>
      </div>

      <div className="grid-2" style={{ alignItems: "start", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1.3fr)" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="rule-card" style={{ gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--text-secondary)", fontWeight: 600 }}>
              <Sliders size={13} /> THAM SỐ MÔ PHỎNG
            </div>

            <div className="filter-group">
              <label className="filter-label">Kiểu tấn công (UNSW-NB15)</label>
              <select className="control" value={attackCat} onChange={(e) => setAttackCat(e.target.value)}>
                {ATTACK_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>

            <div className="filter-group">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <label className="filter-label">Số lần tấn công (flows)</label>
                <input
                  type="number"
                  min={1}
                  max={5000000}
                  className="control mono"
                  style={{ width: 120, minWidth: 100, padding: "4px 8px", fontSize: 12 }}
                  value={attackCount}
                  onChange={(e) => setAttackCount(Math.max(1, Number(e.target.value) || 1))}
                />
              </div>
              <input
                type="range"
                min={0}
                max={5.4}
                step={0.05}
                value={Math.log10(Math.max(1, attackCount))}
                onChange={(e) => setAttackCount(Math.round(10 ** Number(e.target.value)))}
                style={{ width: "100%", accentColor: "#38bdf8" }}
              />
              <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                {COUNT_PRESETS.map((n) => (
                  <button
                    key={n}
                    type="button"
                    className={`btn${attackCount === n ? " btn-primary" : ""}`}
                    style={{ padding: "2px 8px", fontSize: 11 }}
                    onClick={() => setAttackCount(n)}
                  >
                    {formatNumber(n)}
                  </button>
                ))}
              </div>
            </div>

            <div className="filter-group">
              <label className="filter-label">Trọng số tài sản</label>
              <select className="control mono" value={assetWeight} onChange={(e) => onAssetWeightChange(Number(e.target.value))}>
                <option value={0.5}>0.5x (Mạng thử nghiệm)</option>
                <option value={1}>1.0x (Mặc định)</option>
                <option value={1.5}>1.5x (Quan trọng)</option>
                <option value={2}>2.0x (Server cốt lõi)</option>
                <option value={3}>3.0x (DB / Domain Controller)</option>
              </select>
            </div>
          </div>

          {result && (
            <div className="rule-card" style={{ borderColor: result.response_color, gap: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="kpi-label">Điểm rủi ro Fuzzy (Centroid)</span>
                <span className="badge mono" style={{ background: `${result.response_color}26`, color: result.response_color }}>
                  Tier {result.response_tier}
                </span>
              </div>
              <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
                <span className="mono" style={{ fontSize: 34, fontWeight: 700, color: result.response_color }}>
                  {result.crisp_score.toFixed(1)}
                </span>
                <span style={{ color: "var(--text-muted)", fontSize: 13 }}>/ 100</span>
              </div>
              <div style={{ fontWeight: 700, fontSize: 14, color: result.response_color }}>
                {result.response_label}
              </div>
              <div style={{ fontSize: 12.5, color: "var(--text-primary)" }}>{result.recommended_action}</div>
              <ul style={{ margin: "2px 0 0", paddingLeft: 18, fontSize: 12, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 2 }}>
                {result.playbook_steps.map((s) => <li key={s}>{s}</li>)}
              </ul>
            </div>
          )}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div>
            <div className="card-sub" style={{ marginBottom: 6 }}>Đường cong tập mờ đầu ra & Điểm giải mờ Centroid</div>
            {sim.isLoading ? <LoadingCard lines={5} /> : <EChartBox option={curveOption} height={250} />}
          </div>

          {result && (
            <div className="grid-2" style={{ gap: 10 }}>
              <div className="rule-card" style={{ gap: 6 }}>
                <div className="filter-label">Mờ hoá Severity ({result.effective_severity}/4.0)</div>
                {Object.entries(result.severity_memberships).map(([k, v]) => (
                  <div key={k} style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="mono">{k}</span>
                    <span className="mono" style={{ color: v > 0 ? "#38bdf8" : "var(--text-muted)" }}>μ = {v.toFixed(3)}</span>
                  </div>
                ))}
              </div>
              <div className="rule-card" style={{ gap: 6 }}>
                <div className="filter-label">Mờ hoá Số lần (log₁₀ = {result.log10_count})</div>
                {Object.entries(result.count_memberships).map(([k, v]) => (
                  <div key={k} style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                    <span className="mono">{k}</span>
                    <span className="mono" style={{ color: v > 0 ? "#f97316" : "var(--text-muted)" }}>μ = {v.toFixed(3)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result && (
            <div className="table-wrap">
              <table className="data-table">
                <thead><tr><th>Luật Fuzzy kích hoạt (MIN–MAX Mamdani)</th><th>μ Sev</th><th>μ Count</th><th>Độ mạnh</th></tr></thead>
                <tbody>
                  {result.fired_rules.slice(0, 6).map((r, i) => (
                    <tr key={i}>
                      <td className="mono" style={{ fontSize: 11 }}>{r.rule}</td>
                      <td className="mono">{r.severity_mu}</td>
                      <td className="mono">{r.count_mu}</td>
                      <td className="mono" style={{ color: "#38bdf8", fontWeight: 600 }}>{r.strength}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div>
        <div className="card-header" style={{ marginBottom: 8 }}>
          <h3 className="card-title">Xếp hạng Fuzzy trực tiếp trên dữ liệu thật (9 kiểu tấn công UNSW-NB15)</h3>
          <span className="card-sub">Bấm 1 dòng để nạp vào bộ mô phỏng phía trên</span>
        </div>
        {live.isLoading ? <LoadingCard lines={4} /> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Kiểu tấn công</th><th>Số lần (thực tế)</th><th>Base Sev</th><th>Điểm Fuzzy</th><th>Quyết định xử lý</th></tr></thead>
              <tbody>
                {(live.data?.items || []).map((item) => (
                  <tr
                    key={item.attack_cat}
                    style={{ cursor: "pointer", background: item.attack_cat === attackCat ? "rgba(56,189,248,0.10)" : undefined }}
                    onClick={() => {
                      setAttackCat(item.attack_cat);
                      setAttackCount(item.attack_count);
                    }}
                  >
                    <td><strong>{item.attack_cat}</strong></td>
                    <td className="mono">{formatNumber(item.attack_count)}</td>
                    <td className="mono">{item.base_severity}</td>
                    <td className="mono" style={{ color: item.response_color, fontWeight: 700 }}>{item.crisp_score.toFixed(1)}</td>
                    <td>
                      <span className="badge" style={{ background: `${item.response_color}26`, color: item.response_color }}>
                        {item.response_label}
                      </span>
                    </td>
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
