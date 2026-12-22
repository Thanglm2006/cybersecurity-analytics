import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { GitBranch, Network, ShieldOff, Siren } from "lucide-react";
import {
  fetchIncidents,
  fetchMitreTactics,
  fetchMultiStageAttackers,
  fetchNetworkPosture,
  fetchPortEvasion,
  fetchProtocolProfile,
  fetchSocRules,
} from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { DataTable } from "../components/DataTable.jsx";
import { SeverityBadge, formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

function invLink(ip, searchString) {
  return `/investigation?ip=${encodeURIComponent(ip)}${searchString ? `&${searchString.slice(1)}` : ""}`;
}

export function ThreatHuntingPage({ filters, searchString }) {
  const [incidentOffset, setIncidentOffset] = useState(0);
  const [activeRule, setActiveRule] = useState("port_scan");
  const incidentLimit = 25;

  const mitre = useQuery({ queryKey: ["sec-mitre", filters], queryFn: () => fetchMitreTactics(filters) });
  const multiStage = useQuery({ queryKey: ["sec-multi-stage", filters], queryFn: () => fetchMultiStageAttackers(filters) });
  const posture = useQuery({ queryKey: ["sec-posture", filters.capture_session], queryFn: () => fetchNetworkPosture(filters) });
  const protoProfile = useQuery({ queryKey: ["sec-proto-profile", filters.capture_session], queryFn: () => fetchProtocolProfile(filters) });
  const portEvasion = useQuery({ queryKey: ["sec-port-evasion", filters.capture_session, filters.severity], queryFn: () => fetchPortEvasion(filters) });
  const incidents = useQuery({
    queryKey: ["sec-incidents", filters, incidentOffset],
    queryFn: () => fetchIncidents(filters, { limit: incidentLimit, offset: incidentOffset }),
  });
  const socRules = useQuery({ queryKey: ["soc-rules", filters.capture_session], queryFn: () => fetchSocRules(filters) });

  const mitreOption = useMemo(() => {
    const map = new Map();
    for (const row of mitre.data || []) {
      const cur = map.get(row.tactic) || { s1: 0, s2: 0 };
      if (row.capture_session === 1) cur.s1 += row.attack_flows;
      else cur.s2 += row.attack_flows;
      map.set(row.tactic, cur);
    }
    const entries = [...map.entries()].sort((a, b) => (b[1].s1 + b[1].s2) - (a[1].s1 + a[1].s2));
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: "#9fb2d1", fontSize: 11 } },
      grid: { left: 165, right: 20, top: 32, bottom: 26 },
      xAxis: {
        type: "value",
        axisLabel: { color: "#6c82a6", fontSize: 11 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      yAxis: {
        type: "category",
        inverse: true,
        data: entries.map(([t]) => t),
        axisLabel: { color: "#e6eefc", fontSize: 11 },
      },
      series: [
        { name: "Session 1", type: "bar", stack: "s", data: entries.map(([, v]) => v.s1), itemStyle: { color: "#38bdf8" } },
        { name: "Session 2", type: "bar", stack: "s", data: entries.map(([, v]) => v.s2), itemStyle: { color: "#f43f5e", borderRadius: [0, 4, 4, 0] } },
      ],
    };
  }, [mitre.data]);

  const directionOption = useMemo(() => {
    const map = new Map();
    for (const row of posture.data || []) {
      map.set(row.direction, (map.get(row.direction) || 0) + row.attack_flows);
    }
    const colors = ["#f43f5e", "#f97316", "#eab308", "#38bdf8"];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item", formatter: "{b}<br/>Attack flows: <b>{c}</b> ({d}%)" },
      legend: { bottom: 0, textStyle: { color: "#9fb2d1", fontSize: 10 } },
      series: [
        {
          type: "pie",
          radius: ["45%", "72%"],
          center: ["50%", "42%"],
          label: { show: false },
          data: [...map.entries()].map(([name, value], i) => ({
            name,
            value,
            itemStyle: { color: colors[i % colors.length] },
          })),
        },
      ],
    };
  }, [posture.data]);

  const eastWestAttacks = useMemo(
    () => (posture.data || []).filter((r) => r.direction.startsWith("East-West")).reduce((s, r) => s + r.attack_flows, 0),
    [posture.data]
  );

  const selectedRuleObj = useMemo(
    () => (socRules.data || []).find((r) => r.rule === activeRule) || (socRules.data || [])[0],
    [socRules.data, activeRule]
  );

  const incidentColumns = useMemo(
    () => [
      {
        accessorKey: "severity",
        header: "Sev",
        cell: ({ getValue }) => <SeverityBadge severity={getValue()} />,
      },
      {
        accessorKey: "window_5m",
        header: "Cửa sổ 5m (UTC)",
        cell: ({ getValue }) => {
          try {
            return <span className="mono">{format(parseISO(getValue()), "yyyy-MM-dd HH:mm")}</span>;
          } catch {
            return <span className="mono">{getValue()}</span>;
          }
        },
      },
      {
        accessorKey: "src_ip",
        header: "Source IP",
        cell: ({ getValue }) => <Link className="mono" to={invLink(getValue(), searchString)}>{getValue()}</Link>,
      },
      {
        accessorKey: "dst_ip",
        header: "Destination IP",
        cell: ({ getValue }) => <Link className="mono" to={invLink(getValue(), searchString)}>{getValue()}</Link>,
      },
      {
        accessorKey: "attack_cat",
        header: "Nhóm / Tactic",
        cell: ({ row }) => (
          <span>
            <strong>{row.original.attack_cat}</strong>
            <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{row.original.tactic || "—"}</div>
          </span>
        ),
      },
      {
        accessorKey: "flow_count",
        header: "Flows",
        cell: ({ getValue }) => <span className="mono">{formatNumber(getValue())}</span>,
      },
      {
        accessorKey: "distinct_ports",
        header: "Ports",
        cell: ({ getValue }) => <span className="mono">{formatNumber(getValue())}</span>,
      },
      {
        accessorKey: "total_bytes",
        header: "Bytes",
        cell: ({ getValue }) => <span className="mono">{formatBytes(getValue())}</span>,
      },
      {
        accessorKey: "recommended_action",
        header: "Khuyến nghị xử lý",
        cell: ({ getValue }) => <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{getValue()}</span>,
      },
    ],
    [searchString]
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Săn mối đe doạ chuyên sâu (Threat Hunting)</h1>
          <p className="page-desc">
            Phân tích MITRE ATT&CK kill-chain, tương quan sự cố 5 phút kèm khuyến nghị phản ứng, phát hiện lẩn tránh cổng và hành vi East-West.
          </p>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label"><GitBranch size={14} color="#f43f5e" /> Kill-Chain Actors</div>
          <div className="kpi-value">{multiStage.isLoading ? "…" : formatNumber((multiStage.data || []).filter((a) => a.tactic_count >= 2).length)}</div>
          <div className="kpi-foot">Nguồn dùng ≥ 2 chiến thuật MITRE</div>
        </div>
        <div className="card">
          <div className="kpi-label"><Siren size={14} color="#f97316" /> Sự cố tương quan (5m)</div>
          <div className="kpi-value">{incidents.isLoading ? "…" : formatNumber(incidents.data?.total)}</div>
          <div className="kpi-foot">Đã gộp giảm nhiễu cảnh báo</div>
        </div>
        <div className="card">
          <div className="kpi-label"><Network size={14} color="#eab308" /> Tấn công East-West</div>
          <div className="kpi-value">{posture.isLoading ? "…" : formatNumber(eastWestAttacks)}</div>
          <div className="kpi-foot">Internal → Internal (di chuyển ngang)</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldOff size={14} color="#38bdf8" /> Lệch cổng dịch vụ</div>
          <div className="kpi-value">{portEvasion.isLoading ? "…" : formatNumber((portEvasion.data || []).length)}</div>
          <div className="kpi-foot">HTTP/SSH/DNS/FTP chạy cổng lạ</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">MITRE ATT&CK Tactics (Session 1 vs 2)</h2>
            <span className="card-sub">mart.mv_mitre_tactics</span>
          </div>
          {mitre.isError ? (
            <ErrorState error={mitre.error} onRetry={() => mitre.refetch()} />
          ) : mitre.isLoading ? (
            <LoadingCard lines={6} />
          ) : (mitre.data || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={mitreOption} height={300} />
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Hướng tấn công (Perimeter vs Lateral)</h2>
            <span className="card-sub">Dựa trên dim_host.is_private</span>
          </div>
          {posture.isError ? (
            <ErrorState error={posture.error} onRetry={() => posture.refetch()} />
          ) : posture.isLoading ? (
            <LoadingCard lines={6} />
          ) : (posture.data || []).length === 0 ? (
            <EmptyState />
          ) : (
            <EChartBox option={directionOption} height={300} />
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Top kẻ tấn công đa giai đoạn (Kill-Chain Risk Score)</h2>
          <span className="card-sub">Bấm IP để điều tra timeline chi tiết</span>
        </div>
        {multiStage.isLoading ? (
          <LoadingCard lines={5} />
        ) : multiStage.isError ? (
          <ErrorState error={multiStage.error} onRetry={() => multiStage.refetch()} />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Risk Score</th>
                  <th>Max Sev</th>
                  <th>Attack Flows</th>
                  <th>Victims</th>
                  <th>Chiến thuật MITRE</th>
                  <th>Nhóm tấn công</th>
                </tr>
              </thead>
              <tbody>
                {(multiStage.data || []).map((a) => (
                  <tr key={a.src_ip}>
                    <td className="mono">
                      <Link to={invLink(a.src_ip, searchString)}>{a.src_ip}</Link>{" "}
                      {a.src_is_private && <span className="badge badge-sev-2">Internal</span>}
                    </td>
                    <td className="mono" style={{ color: "#fb7185", fontWeight: 600 }}>{a.risk_score}</td>
                    <td><SeverityBadge severity={a.max_severity} /></td>
                    <td className="mono">{formatNumber(a.attack_flows)}</td>
                    <td className="mono">{formatNumber(a.victim_count)}</td>
                    <td style={{ whiteSpace: "normal", minWidth: 200 }}>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                        {a.tactics.map((t) => <span key={t} className="badge badge-info">{t}</span>)}
                      </div>
                    </td>
                    <td style={{ whiteSpace: "normal", minWidth: 160, fontSize: 12, color: "var(--text-secondary)" }}>
                      {a.categories.join(", ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Hàng đợi sự cố tương quan 5 phút & Khuyến nghị Playbook</h2>
          <span className="card-sub">mart.mv_incidents</span>
        </div>
        {incidents.isError ? (
          <ErrorState error={incidents.error} onRetry={() => incidents.refetch()} />
        ) : incidents.isLoading ? (
          <LoadingCard lines={6} />
        ) : (
          <DataTable
            data={incidents.data?.items || []}
            columns={incidentColumns}
            total={incidents.data?.total || 0}
            limit={incidentLimit}
            offset={incidentOffset}
            onPageChange={setIncidentOffset}
          />
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Phát hiện dịch vụ chạy cổng bất thường</h2>
            <span className="card-sub">Dấu hiệu C2 / tunneling / né firewall</span>
          </div>
          {portEvasion.isLoading ? (
            <LoadingCard lines={5} />
          ) : (portEvasion.data || []).length === 0 ? (
            <EmptyState title="Không phát hiện lệch cổng đáng kể" />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Đợt</th>
                    <th>Service</th>
                    <th>Port</th>
                    <th>Flows</th>
                    <th>Attack %</th>
                    <th>Max Sev</th>
                  </tr>
                </thead>
                <tbody>
                  {(portEvasion.data || []).slice(0, 15).map((r, i) => (
                    <tr key={`${r.capture_session}-${r.service}-${r.dst_port}-${i}`}>
                      <td><span className="badge badge-info">S{r.capture_session}</span></td>
                      <td className="mono">{r.service}</td>
                      <td className="mono">{r.dst_port}</td>
                      <td className="mono">{formatNumber(r.flow_count)}</td>
                      <td className="mono" style={{ color: r.attack_rate_pct >= 50 ? "#fb7185" : "var(--text-primary)" }}>
                        {r.attack_rate_pct.toFixed(1)}%
                      </td>
                      <td><SeverityBadge severity={r.max_severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Hồ sơ hành vi Normal vs Attack theo giao thức</h2>
            <span className="card-sub">So sánh bytes, duration, loss, ratio</span>
          </div>
          {protoProfile.isLoading ? (
            <LoadingCard lines={5} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Proto / Service</th>
                    <th>Loại</th>
                    <th>Flows</th>
                    <th>Avg Dur (s)</th>
                    <th>Avg S/D Bytes</th>
                    <th>Ratio</th>
                  </tr>
                </thead>
                <tbody>
                  {(protoProfile.data || []).slice(0, 15).map((r, i) => (
                    <tr key={`${r.capture_session}-${r.proto}-${r.service}-${r.is_attack}-${i}`}>
                      <td className="mono">{r.proto}/{r.service} <span style={{ color: "var(--text-muted)" }}>(S{r.capture_session})</span></td>
                      <td>
                        <span className={`badge ${r.is_attack ? "badge-sev-4" : "badge-sev-1"}`}>
                          {r.is_attack ? "Attack" : "Normal"}
                        </span>
                      </td>
                      <td className="mono">{formatNumber(r.flow_count)}</td>
                      <td className="mono">{r.avg_duration_s.toFixed(3)}</td>
                      <td className="mono">{formatBytes(r.avg_sbytes)} / {formatBytes(r.avg_dbytes)}</td>
                      <td className="mono">{r.avg_byte_ratio.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Bằng chứng luật phát hiện SOC (drill-down)</h2>
          <span className="card-sub">Chọn từng luật để xem sự kiện mẫu</span>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {(socRules.data || []).map((r) => (
            <button
              key={r.rule}
              type="button"
              className={`btn${selectedRuleObj?.rule === r.rule ? " btn-primary" : ""}`}
              onClick={() => setActiveRule(r.rule)}
            >
              {r.title} <span className="mono">({formatNumber(r.alert_count)})</span>
            </button>
          ))}
        </div>
        {selectedRuleObj && (
          <>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{selectedRuleObj.description}</div>
            {selectedRuleObj.sample_events.length === 0 ? (
              <EmptyState title="Luật này chưa ghi nhận sự kiện nào" />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      {Object.keys(selectedRuleObj.sample_events[0]).map((col) => (
                        <th key={col}>{col}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {selectedRuleObj.sample_events.map((ev, idx) => (
                      <tr key={idx}>
                        {Object.entries(ev).map(([col, val]) => (
                          <td key={col} className="mono">
                            {(col === "src_ip" || col === "dst_ip") && val ? (
                              <Link to={invLink(String(val), searchString)}>{String(val)}</Link>
                            ) : (
                              String(val ?? "—")
                            )}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}
