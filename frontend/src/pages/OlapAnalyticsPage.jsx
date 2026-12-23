import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Code2, Layers, Scissors } from "lucide-react";
import {
  fetchOlapAnalytics,
  fetchOlapDice,
  fetchOlapDrilldown,
  fetchOlapRollup,
  fetchOlapSlice,
} from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { SeverityBadge, formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

const LEVEL_LABELS = {
  capture_session: "Session",
  full_date: "Ngày",
  hour_utc: "Giờ (UTC)",
  attack_cat: "Nhóm tấn công",
  service: "Dịch vụ",
};

const ROLLUP_BADGE = {
  GRAND_TOTAL: { label: "GRAND TOTAL", cls: "badge-sev-4" },
  SESSION_SUBTOTAL: { label: "SESSION SUBTOTAL", cls: "badge-sev-3" },
  DATE_SUBTOTAL: { label: "DATE SUBTOTAL", cls: "badge-info" },
  HOUR_DETAIL: { label: "HOUR DETAIL", cls: "badge-neutral" },
};

const DICE_PROTOS = ["tcp", "udp", "unas", "arp", "ospf", "sctp", "icmp"];
const DICE_CATS = ["Generic", "Exploits", "Fuzzers", "DoS", "Reconnaissance", "Analysis", "Backdoors", "Shellcode", "Worms"];

const SQL_SNIPPETS = {
  rollup: `SELECT CASE WHEN GROUPING(capture_session)=1 THEN 'GRAND_TOTAL' ... END AS rollup_level,
       capture_session, full_date, hour_utc,
       sum(flow_count) AS total_flows, sum(attack_flows) AS attack_flows
FROM mart.mv_olap_cube
GROUP BY ROLLUP (capture_session, full_date, hour_utc);`,
  top3: `WITH ranked AS (
  SELECT capture_session, attack_cat, sum(attack_flows) AS attack_flows,
         ROW_NUMBER() OVER (PARTITION BY capture_session ORDER BY sum(attack_flows) DESC) AS rn
  FROM mart.mv_olap_cube WHERE is_attack = 1 GROUP BY capture_session, attack_cat
) SELECT * FROM ranked WHERE rn <= 3;`,
  growth: `SELECT capture_session, full_date, hour_utc, attack_flows,
       LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc) AS prev_hour,
       SUM(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc) AS cumulative,
       AVG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc ROWS 2 PRECEDING) AS ma_3h
FROM hourly;`,
  pareto: `SELECT src_ip, attack_flows,
       SUM(attack_flows) OVER (ORDER BY attack_flows DESC) * 100.0 / SUM(attack_flows) OVER () AS cumulative_pct
FROM mart.mv_multi_stage_attackers;`,
  quartile: `SELECT dst_ip, attack_flows,
       NTILE(4) OVER (ORDER BY attack_flows DESC) AS risk_quartile,
       PERCENT_RANK() OVER (ORDER BY attack_flows ASC) * 100 AS percentile_rank
FROM mart.mv_system_attack_profile;`,
};

function toggleList(list, value) {
  return list.includes(value) ? list.filter((x) => x !== value) : [...list, value];
}

export function OlapAnalyticsPage() {
  const [tab, setTab] = useState("rollup");
  const [showSql, setShowSql] = useState(false);

  // Drill-down breadcrumb state
  const [ddParams, setDdParams] = useState({ level: "capture_session" });

  // Slice state
  const [sliceDim, setSliceDim] = useState("capture_session");
  const [sliceVal, setSliceVal] = useState("2");
  const [sliceBreak, setSliceBreak] = useState("attack_cat");

  // Dice state
  const [diceSessions, setDiceSessions] = useState([1, 2]);
  const [diceProtos, setDiceProtos] = useState(["tcp", "udp"]);
  const [diceSevs, setDiceSevs] = useState([3, 4]);
  const [diceCats, setDiceCats] = useState([]);
  const [hourMin, setHourMin] = useState(0);
  const [hourMax, setHourMax] = useState(23);

  const rollup = useQuery({ queryKey: ["olap-rollup"], queryFn: fetchOlapRollup, enabled: tab === "rollup" });
  const drilldown = useQuery({ queryKey: ["olap-drilldown", ddParams], queryFn: () => fetchOlapDrilldown(ddParams), enabled: tab === "drilldown" });
  const slice = useQuery({
    queryKey: ["olap-slice", sliceDim, sliceVal, sliceBreak],
    queryFn: () => fetchOlapSlice({ dimension: sliceDim, value: sliceVal, breakdown_by: sliceBreak }),
    enabled: tab === "slice-dice" && Boolean(sliceVal),
  });
  const dice = useQuery({
    queryKey: ["olap-dice", diceSessions, diceProtos, diceSevs, diceCats, hourMin, hourMax],
    queryFn: () =>
      fetchOlapDice({
        sessions: diceSessions.join(","),
        protos: diceProtos.join(","),
        severities: diceSevs.join(","),
        categories: diceCats.join(","),
        hour_min: hourMin,
        hour_max: hourMax,
        limit: 50,
      }),
    enabled: tab === "slice-dice",
  });
  const analytics = useQuery({ queryKey: ["olap-analytics"], queryFn: fetchOlapAnalytics, enabled: tab === "analytics" });

  const sliceOption = useMemo(() => {
    const items = slice.data?.items || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 112, right: 20, top: 16, bottom: 26 },
      xAxis: { type: "value", axisLabel: { color: "#6c82a6" }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      yAxis: { type: "category", inverse: true, data: items.map((i) => i.breakdown_key), axisLabel: { color: "#e6eefc", fontSize: 11 } },
      series: [
        { name: "Attack flows", type: "bar", data: items.map((i) => i.attack_flows), itemStyle: { color: "#f43f5e", borderRadius: [0, 4, 4, 0] } },
      ],
    };
  }, [slice.data]);

  const paretoOption = useMemo(() => {
    const items = analytics.data?.pareto_attackers || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 56, right: 48, top: 32, bottom: 54 },
      xAxis: { type: "category", data: items.map((i) => i.src_ip), axisLabel: { color: "#9fb2d1", fontSize: 10, rotate: 28 } },
      yAxis: [
        { type: "value", name: "Flows", axisLabel: { color: "#6c82a6" }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
        { type: "value", name: "Tích luỹ %", max: 100, axisLabel: { color: "#eab308", formatter: "{value}%" } },
      ],
      series: [
        { name: "Attack flows", type: "bar", data: items.map((i) => i.attack_flows), itemStyle: { color: "#38bdf8" } },
        { name: "Tích luỹ %", type: "line", yAxisIndex: 1, smooth: true, data: items.map((i) => i.cumulative_pct), lineStyle: { color: "#eab308", width: 2 }, itemStyle: { color: "#eab308" } },
      ],
    };
  }, [analytics.data]);

  const growthOption = useMemo(() => {
    const items = analytics.data?.hourly_growth || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 56, right: 20, top: 32, bottom: 48 },
      xAxis: {
        type: "category",
        data: items.map((i) => `S${i.capture_session} ${String(i.hour_utc).padStart(2, "0")}h`),
        axisLabel: { color: "#6c82a6", fontSize: 10, rotate: 28 },
      },
      yAxis: { type: "value", axisLabel: { color: "#6c82a6" }, splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } } },
      series: [
        { name: "Attack flows", type: "bar", data: items.map((i) => i.attack_flows), itemStyle: { color: "rgba(244,63,94,0.65)" } },
        { name: "Moving Avg (3h)", type: "line", smooth: true, data: items.map((i) => i.moving_avg_3h), lineStyle: { color: "#38bdf8", width: 2 }, itemStyle: { color: "#38bdf8" } },
      ],
    };
  }, [analytics.data]);

  const handleDrill = (row) => {
    const next = drilldown.data?.next_level;
    if (!next) return;
    setDdParams((prev) => ({
      ...prev,
      level: next,
      [ddParams.level]: row.level === "capture_session" || row.level === "hour_utc" ? Number(row.key) : row.key,
    }));
  };

  const resetToLevel = (targetLevel) => {
    const order = ["capture_session", "full_date", "hour_utc", "attack_cat", "service"];
    const idx = order.indexOf(targetLevel);
    const nextParams = { level: targetLevel };
    for (let i = 0; i < idx; i += 1) {
      const k = order[i];
      if (ddParams[k] !== undefined) nextParams[k] = ddParams[k];
    }
    setDdParams(nextParams);
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">OLAP Cube & Truy vấn SQL phân tích</h1>
          <p className="page-desc">
            Thực hiện trực tiếp các phép <strong>Roll-up</strong>, <strong>Drill-down</strong>, <strong>Slice</strong>, <strong>Dice</strong> trên <code className="mono">mart.mv_olap_cube</code> và các truy vấn phân tích dùng Window Functions (<code className="mono">ROW_NUMBER</code>, <code className="mono">LAG</code>, <code className="mono">NTILE</code>, Pareto).
          </p>
        </div>
        <button type="button" className="btn" onClick={() => setShowSql((s) => !s)}>
          <Code2 size={14} /> {showSql ? "Ẩn SQL mẫu" : "Xem SQL mẫu"}
        </button>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
        {[
          ["rollup", "Roll-up (ROLLUP SQL)"],
          ["drilldown", "Drill-down (Phân cấp)"],
          ["slice-dice", "Slice & Dice"],
          ["analytics", "Analytical Queries"],
        ].map(([k, lbl]) => (
          <button key={k} type="button" className={`btn${tab === k ? " btn-primary" : ""}`} onClick={() => setTab(k)}>
            {lbl}
          </button>
        ))}
      </div>

      {tab === "rollup" && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title"><Layers size={15} /> OLAP Roll-up: Giờ → Ngày → Session → GRAND TOTAL</h2>
            <span className="card-sub">PostgreSQL GROUP BY ROLLUP + GROUPING()</span>
          </div>
          {showSql && <pre className="rule-card mono" style={{ fontSize: 11, overflowX: "auto", color: "#7dd3fc" }}>{SQL_SNIPPETS.rollup}</pre>}
          {rollup.isError ? (
            <ErrorState error={rollup.error} onRetry={() => rollup.refetch()} />
          ) : rollup.isLoading ? (
            <LoadingCard lines={7} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Cấp Roll-up</th>
                    <th>Session</th>
                    <th>Ngày (UTC)</th>
                    <th>Giờ (UTC)</th>
                    <th>Total Flows</th>
                    <th>Attack Flows</th>
                    <th>Attack %</th>
                    <th>Total Bytes</th>
                  </tr>
                </thead>
                <tbody>
                  {(rollup.data || []).map((r, i) => {
                    const meta = ROLLUP_BADGE[r.rollup_level] || ROLLUP_BADGE.HOUR_DETAIL;
                    const isBold = r.rollup_level !== "HOUR_DETAIL";
                    return (
                      <tr key={i} style={{ background: r.rollup_level === "GRAND_TOTAL" ? "rgba(244,63,94,0.12)" : r.rollup_level === "SESSION_SUBTOTAL" ? "rgba(56,189,248,0.08)" : undefined, fontWeight: isBold ? 600 : 400 }}>
                        <td><span className={`badge ${meta.cls}`}>{meta.label}</span></td>
                        <td className="mono">{r.capture_session ?? "ALL"}</td>
                        <td className="mono">{r.full_date ?? "ALL"}</td>
                        <td className="mono">{r.hour_utc !== null && r.hour_utc !== undefined ? `${String(r.hour_utc).padStart(2, "0")}:00` : "ALL"}</td>
                        <td className="mono">{formatNumber(r.total_flows)}</td>
                        <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attack_flows)}</td>
                        <td className="mono">{r.attack_rate_pct.toFixed(2)}%</td>
                        <td className="mono">{formatBytes(r.total_bytes)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "drilldown" && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">OLAP Drill-down: Khoan sâu theo phân cấp</h2>
            <span className="card-sub">Bấm vào 1 dòng bất kỳ để đi sâu hơn</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6, fontSize: 12 }}>
            {["capture_session", "full_date", "hour_utc", "attack_cat", "service"].map((lvl, idx) => {
              const active = ddParams.level === lvl;
              const selectedVal = ddParams[lvl];
              return (
                <React.Fragment key={lvl}>
                  {idx > 0 && <ChevronRight size={13} opacity={0.5} />}
                  <button
                    type="button"
                    className={`btn${active ? " btn-primary" : ""}`}
                    style={{ padding: "4px 10px", fontSize: 12 }}
                    onClick={() => resetToLevel(lvl)}
                  >
                    {LEVEL_LABELS[lvl]}{selectedVal !== undefined ? `: ${selectedVal}` : ""}
                  </button>
                </React.Fragment>
              );
            })}
          </div>
          {drilldown.isError ? (
            <ErrorState error={drilldown.error} onRetry={() => drilldown.refetch()} />
          ) : drilldown.isLoading ? (
            <LoadingCard lines={6} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{LEVEL_LABELS[ddParams.level]}</th>
                    <th>Total Flows</th>
                    <th>Attack Flows</th>
                    <th>Attack %</th>
                    <th>Tỷ trọng cấp hiện tại</th>
                    <th>Total Bytes</th>
                  </tr>
                </thead>
                <tbody>
                  {(drilldown.data?.items || []).map((r) => (
                    <tr
                      key={r.key}
                      onClick={() => handleDrill(r)}
                      style={{ cursor: drilldown.data?.next_level ? "pointer" : "default" }}
                    >
                      <td className="mono">
                        <strong>{r.label}</strong>
                        {drilldown.data?.next_level && <span style={{ color: "var(--accent)", marginLeft: 8, fontSize: 11 }}>Drill →</span>}
                      </td>
                      <td className="mono">{formatNumber(r.total_flows)}</td>
                      <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attack_flows)}</td>
                      <td className="mono">{r.attack_rate_pct.toFixed(2)}%</td>
                      <td className="mono">{r.share_pct.toFixed(2)}%</td>
                      <td className="mono">{formatBytes(r.total_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "slice-dice" && (
        <>
          <div className="card">
            <div className="card-header">
              <h2 className="card-title"><Scissors size={15} /> SLICE (Cắt 1 lát trên 1 chiều cố định)</h2>
              <span className="card-sub">Chọn 1 chiều + 1 giá trị</span>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "flex-end" }}>
              <div className="filter-group">
                <label className="filter-label">Chiều cố định</label>
                <select className="control" value={sliceDim} onChange={(e) => setSliceDim(e.target.value)}>
                  <option value="capture_session">capture_session</option>
                  <option value="severity">severity</option>
                  <option value="proto">proto</option>
                  <option value="service">service</option>
                  <option value="attack_cat">attack_cat</option>
                </select>
              </div>
              <div className="filter-group">
                <label className="filter-label">Giá trị lát cắt</label>
                <input className="control mono" value={sliceVal} onChange={(e) => setSliceVal(e.target.value.trim())} placeholder="vd: 2, 4, tcp, http" />
              </div>
              <div className="filter-group">
                <label className="filter-label">Phân rã theo</label>
                <select className="control" value={sliceBreak} onChange={(e) => setSliceBreak(e.target.value)}>
                  <option value="attack_cat">attack_cat</option>
                  <option value="service">service</option>
                  <option value="proto">proto</option>
                  <option value="severity">severity</option>
                  <option value="capture_session">capture_session</option>
                </select>
              </div>
            </div>
            {slice.isLoading ? (
              <LoadingCard lines={5} />
            ) : slice.isError ? (
              <ErrorState error={slice.error} onRetry={() => slice.refetch()} />
            ) : (slice.data?.items || []).length === 0 ? (
              <EmptyState title="Lát cắt này không có dữ liệu" />
            ) : (
              <div className="grid-2">
                <EChartBox option={sliceOption} height={270} />
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr><th>{sliceBreak}</th><th>Flows</th><th>Attacks</th><th>%</th><th>Bytes</th></tr>
                    </thead>
                    <tbody>
                      {slice.data.items.slice(0, 12).map((r) => (
                        <tr key={r.breakdown_key}>
                          <td className="mono">{r.breakdown_key}</td>
                          <td className="mono">{formatNumber(r.flow_count)}</td>
                          <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attack_flows)}</td>
                          <td className="mono">{r.attack_rate_pct.toFixed(2)}%</td>
                          <td className="mono">{formatBytes(r.total_bytes)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">DICE (Cắt khối con trên NHIỀU chiều đồng thời)</h2>
              <span className="card-sub">
                Kết quả: <strong className="mono">{formatNumber(dice.data?.total_flows)}</strong> flows ·{" "}
                <strong className="mono" style={{ color: "#fb7185" }}>{formatNumber(dice.data?.total_attacks)}</strong> attacks ({dice.data?.attack_rate_pct ?? 0}%)
              </span>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                <span className="card-sub" style={{ minWidth: 80 }}>Session:</span>
                {[1, 2].map((s) => (
                  <button key={s} type="button" className={`btn${diceSessions.includes(s) ? " btn-primary" : ""}`} style={{ padding: "3px 10px" }} onClick={() => setDiceSessions((p) => toggleList(p, s))}>S{s}</button>
                ))}
                <span className="card-sub" style={{ marginLeft: 12 }}>Severity:</span>
                {[1, 2, 3, 4].map((s) => (
                  <button key={s} type="button" className={`btn${diceSevs.includes(s) ? " btn-primary" : ""}`} style={{ padding: "3px 10px" }} onClick={() => setDiceSevs((p) => toggleList(p, s))}>S{s}</button>
                ))}
                <span className="card-sub" style={{ marginLeft: 12 }}>Giờ UTC:</span>
                <input type="number" min={0} max={23} className="control mono" style={{ width: 64, minWidth: 64 }} value={hourMin} onChange={(e) => setHourMin(Number(e.target.value))} />
                <span>→</span>
                <input type="number" min={0} max={23} className="control mono" style={{ width: 64, minWidth: 64 }} value={hourMax} onChange={(e) => setHourMax(Number(e.target.value))} />
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                <span className="card-sub" style={{ minWidth: 80 }}>Protocol:</span>
                {DICE_PROTOS.map((p) => (
                  <button key={p} type="button" className={`btn${diceProtos.includes(p) ? " btn-primary" : ""}`} style={{ padding: "3px 9px", fontSize: 12 }} onClick={() => setDiceProtos((prev) => toggleList(prev, p))}>{p}</button>
                ))}
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                <span className="card-sub" style={{ minWidth: 80 }}>Attack Cat:</span>
                {DICE_CATS.map((c) => (
                  <button key={c} type="button" className={`btn${diceCats.includes(c) ? " btn-primary" : ""}`} style={{ padding: "3px 9px", fontSize: 12 }} onClick={() => setDiceCats((prev) => toggleList(prev, c))}>{c}</button>
                ))}
              </div>
            </div>
            {dice.isLoading ? (
              <LoadingCard lines={5} />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr><th>Session</th><th>Proto</th><th>Service</th><th>Attack Cat</th><th>Sev</th><th>Flows</th><th>Attacks</th><th>Bytes</th></tr>
                  </thead>
                  <tbody>
                    {(dice.data?.items || []).map((r, i) => (
                      <tr key={i}>
                        <td><span className="badge badge-info">S{r.capture_session}</span></td>
                        <td className="mono">{r.proto}</td>
                        <td className="mono">{r.service}</td>
                        <td><strong>{r.attack_cat}</strong></td>
                        <td><SeverityBadge severity={r.severity} /></td>
                        <td className="mono">{formatNumber(r.flow_count)}</td>
                        <td className="mono" style={{ color: "#fb7185" }}>{formatNumber(r.attack_flows)}</td>
                        <td className="mono">{formatBytes(r.total_bytes)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {tab === "analytics" && (
        analytics.isError ? (
          <div className="card"><ErrorState error={analytics.error} onRetry={() => analytics.refetch()} /></div>
        ) : analytics.isLoading ? (
          <div className="card"><LoadingCard lines={7} /></div>
        ) : (
          <>
            <div className="grid-2">
              <div className="card">
                <div className="card-header">
                  <h2 className="card-title">Tăng trưởng tấn công & Trung bình trượt 3h (`LAG` + `AVG OVER`)</h2>
                </div>
                {showSql && <pre className="rule-card mono" style={{ fontSize: 11, overflowX: "auto", color: "#7dd3fc" }}>{SQL_SNIPPETS.growth}</pre>}
                <EChartBox option={growthOption} height={280} />
              </div>

              <div className="card">
                <div className="card-header">
                  <h2 className="card-title">Pareto 80/20 các IP nguồn tấn công (`SUM OVER`)</h2>
                </div>
                {showSql && <pre className="rule-card mono" style={{ fontSize: 11, overflowX: "auto", color: "#7dd3fc" }}>{SQL_SNIPPETS.pareto}</pre>}
                <EChartBox option={paretoOption} height={280} />
              </div>
            </div>

            <div className="grid-2">
              <div className="card">
                <h2 className="card-title">Top 3 nhóm tấn công mỗi Session (`ROW_NUMBER`)</h2>
                {showSql && <pre className="rule-card mono" style={{ fontSize: 11, overflowX: "auto", color: "#7dd3fc" }}>{SQL_SNIPPETS.top3}</pre>}
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Session</th><th>Rank</th><th>Nhóm</th><th>Attack Flows</th><th>Tỷ trọng</th></tr></thead>
                    <tbody>
                      {(analytics.data?.top_categories_by_session || []).map((r, i) => (
                        <tr key={i}>
                          <td><span className="badge badge-info">S{r.capture_session}</span></td>
                          <td className="mono">#{r.rank_in_session}</td>
                          <td><strong>{r.attack_cat}</strong></td>
                          <td className="mono">{formatNumber(r.attack_flows)}</td>
                          <td className="mono">{r.share_pct}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="card">
                <h2 className="card-title">Phân vị rủi ro host đích (`NTILE(4)` & `PERCENT_RANK`)</h2>
                {showSql && <pre className="rule-card mono" style={{ fontSize: 11, overflowX: "auto", color: "#7dd3fc" }}>{SQL_SNIPPETS.quartile}</pre>}
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Host IP</th><th>Flows</th><th>Quartile</th><th>Percentile</th><th>Max Sev</th></tr></thead>
                    <tbody>
                      {(analytics.data?.host_quartiles || []).slice(0, 10).map((r) => (
                        <tr key={r.dst_ip}>
                          <td className="mono">{r.dst_ip}</td>
                          <td className="mono">{formatNumber(r.attack_flows)}</td>
                          <td><span className={`badge ${r.risk_quartile === 1 ? "badge-sev-4" : "badge-info"}`}>Q{r.risk_quartile}</span></td>
                          <td className="mono">{r.percentile_rank}%</td>
                          <td><SeverityBadge severity={r.max_severity} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="card">
              <h2 className="card-title">Tỷ lệ tấn công theo dịch vụ vs Trung bình toàn cục (`AVG() OVER ()`)</h2>
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Service</th><th>Total Flows</th><th>Attack Flows</th><th>Attack Rate</th><th>TB Toàn cục</th><th>Chênh lệch</th></tr></thead>
                  <tbody>
                    {(analytics.data?.service_vs_global || []).map((r) => (
                      <tr key={r.service}>
                        <td className="mono">{r.service}</td>
                        <td className="mono">{formatNumber(r.total_flows)}</td>
                        <td className="mono">{formatNumber(r.attack_flows)}</td>
                        <td className="mono">{r.attack_rate_pct}%</td>
                        <td className="mono">{r.global_avg_rate_pct}%</td>
                        <td className="mono" style={{ color: r.diff_from_avg_pct >= 0 ? "#fb7185" : "#4ade80" }}>
                          {r.diff_from_avg_pct >= 0 ? "+" : ""}{r.diff_from_avg_pct}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )
      )}
    </>
  );
}
