import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { Check, Copy, ShieldBan, ShieldCheck, ShieldQuestion, Siren, Terminal } from "lucide-react";
import { fetchPlaybook, fetchResponseIncidents, patchIncidentTriage } from "../api/soc.js";
import { FuzzyResponsePanel } from "../components/FuzzyResponsePanel.jsx";
import { SeverityBadge, formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

const STATUS_META = {
  new: { label: "Mới", cls: "badge-sev-4" },
  investigating: { label: "Đang xử lý", cls: "badge-sev-3" },
  contained: { label: "Đã cô lập", cls: "badge-info" },
  resolved: { label: "Đã đóng", cls: "badge-sev-1" },
  false_positive: { label: "Báo động giả", cls: "badge-neutral" },
};

function invLink(ip, searchString) {
  return `/investigation?ip=${encodeURIComponent(ip)}${searchString ? `&${searchString.slice(1)}` : ""}`;
}

export function IncidentResponsePage({ filters, searchString }) {
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [assetWeight, setAssetWeight] = useState(1.0);
  const [offset, setOffset] = useState(0);
  const [selectedKey, setSelectedKey] = useState("");
  const [noteDraft, setNoteDraft] = useState("");
  const [assigneeDraft, setAssigneeDraft] = useState("");
  const [checkedSteps, setCheckedSteps] = useState({});
  const [copiedCmd, setCopiedCmd] = useState("");
  const limit = 25;

  const playbookQuery = useQuery({
    queryKey: ["response-playbook"],
    queryFn: fetchPlaybook,
    staleTime: Infinity,
  });

  const incidentsQuery = useQuery({
    queryKey: ["response-incidents", filters, statusFilter, assetWeight, offset],
    queryFn: () => fetchResponseIncidents(filters, { status: statusFilter, assetWeight, limit, offset }),
  });

  const mutation = useMutation({
    mutationFn: ({ key, payload }) => patchIncidentTriage(key, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["response-incidents"] });
    },
  });

  const items = incidentsQuery.data?.items || [];
  const counts = incidentsQuery.data?.status_counts || {};
  const activeIncident = useMemo(
    () => items.find((i) => i.incident_key === selectedKey) || items[0] || null,
    [items, selectedKey]
  );

  const activePlaybook = useMemo(() => {
    if (!activeIncident || !playbookQuery.data) return null;
    return playbookQuery.data.find((p) => p.severity === activeIncident.severity) || null;
  }, [activeIncident, playbookQuery.data]);

  const handleSelect = (inc) => {
    setSelectedKey(inc.incident_key);
    setNoteDraft(inc.notes || "");
    setAssigneeDraft(inc.assigned_to || "");
  };

  const handleAction = (nextStatus) => {
    if (!activeIncident) return;
    mutation.mutate({
      key: activeIncident.incident_key,
      payload: {
        src_ip: activeIncident.src_ip,
        dst_ip: activeIncident.dst_ip,
        attack_cat: activeIncident.attack_cat,
        window_5m: activeIncident.window_5m,
        status: nextStatus,
        asset_weight: assetWeight,
        assigned_to: assigneeDraft.trim() || null,
        notes: noteDraft.trim() || null,
      },
    });
  };

  const handleCopy = (label, cmd) => {
    navigator.clipboard?.writeText(cmd).then(() => {
      setCopiedCmd(label);
      setTimeout(() => setCopiedCmd(""), 1800);
    });
  };

  const blockCommands = activeIncident
    ? [
        { label: "Linux iptables", cmd: `sudo iptables -I INPUT -s ${activeIncident.src_ip} -j DROP` },
        { label: "Ubuntu ufw", cmd: `sudo ufw deny from ${activeIncident.src_ip} to any` },
        { label: "Windows Firewall", cmd: `netsh advfirewall firewall add rule name="Block ${activeIncident.src_ip}" dir=in action=block remoteip=${activeIncident.src_ip}` },
      ]
    : [];

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Phát hiện, xếp ưu tiên &amp; Xử lý tấn công (Fuzzy Logic + Playbook)</h1>
          <p className="page-desc">
            Kết hợp hệ suy diễn mờ <strong>Mamdani Fuzzy Logic</strong> (kiểu tấn công × số lần tấn công) và Playbook ứng cứu sự cố 5 phút lưu vào PostgreSQL.
          </p>
        </div>
      </div>

      <FuzzyResponsePanel
        captureSession={filters?.capture_session}
        assetWeight={assetWeight}
        onAssetWeightChange={setAssetWeight}
      />

      <div className="kpi-grid">
        <div className="card">
          <div className="kpi-label"><Siren size={14} color="#f43f5e" /> Chờ xử lý (Mới)</div>
          <div className="kpi-value" style={{ color: "#fb7185" }}>{formatNumber(counts.new || 0)}</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldQuestion size={14} color="#f97316" /> Đang điều tra</div>
          <div className="kpi-value" style={{ color: "#fb923c" }}>{formatNumber(counts.investigating || 0)}</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldBan size={14} color="#38bdf8" /> Đã cô lập</div>
          <div className="kpi-value" style={{ color: "#38bdf8" }}>{formatNumber(counts.contained || 0)}</div>
        </div>
        <div className="card">
          <div className="kpi-label"><ShieldCheck size={14} color="#22c55e" /> Đã đóng / False Pos</div>
          <div className="kpi-value" style={{ color: "#4ade80" }}>
            {formatNumber((counts.resolved || 0) + (counts.false_positive || 0))}
          </div>
        </div>
      </div>

      <div className="card">
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            {[
              ["", "Tất cả"],
              ["new", "Mới"],
              ["investigating", "Đang xử lý"],
              ["contained", "Đã cô lập"],
              ["resolved", "Đã đóng"],
              ["false_positive", "Báo động giả"],
            ].map(([val, lbl]) => (
              <button
                key={val || "all"}
                type="button"
                className={`btn${statusFilter === val ? " btn-primary" : ""}`}
                onClick={() => { setStatusFilter(val); setOffset(0); }}
              >
                {lbl}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--text-secondary)" }}>
            <span>Trọng số tài sản (giả định):</span>
            <select
              className="control mono"
              style={{ minWidth: 96 }}
              value={assetWeight}
              onChange={(e) => setAssetWeight(Number(e.target.value))}
            >
              <option value={1}>1.0x (Mặc định)</option>
              <option value={1.5}>1.5x (Quan trọng)</option>
              <option value={2}>2.0x (Server cốt lõi)</option>
              <option value={3}>3.0x (DB / Domain)</option>
            </select>
          </div>
        </div>
      </div>

      <div className="grid-2" style={{ alignItems: "start", gridTemplateColumns: "minmax(0, 1.35fr) minmax(0, 1fr)" }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Hàng đợi sự cố đã xếp ưu tiên</h2>
            <span className="card-sub">Bấm vào 1 sự cố để mở Playbook xử lý</span>
          </div>

          {incidentsQuery.isError ? (
            <ErrorState error={incidentsQuery.error} onRetry={() => incidentsQuery.refetch()} />
          ) : incidentsQuery.isLoading ? (
            <LoadingCard lines={7} />
          ) : items.length === 0 ? (
            <EmptyState title="Không có sự cố nào ở trạng thái này" />
          ) : (
            <>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Điểm</th>
                      <th>Sev</th>
                      <th>Trạng thái</th>
                      <th>Nguồn → Đích</th>
                      <th>Loại tấn công</th>
                      <th>Flows</th>
                      <th>Thời điểm (5m)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((inc) => {
                      const isSel = activeIncident?.incident_key === inc.incident_key;
                      const st = STATUS_META[inc.status] || STATUS_META.new;
                      return (
                        <tr
                          key={inc.incident_key}
                          onClick={() => handleSelect(inc)}
                          style={{
                            cursor: "pointer",
                            background: isSel ? "rgba(56, 189, 248, 0.14)" : undefined,
                          }}
                        >
                          <td className="mono" style={{ fontWeight: 700, color: inc.priority_score >= 3 ? "#fb7185" : "#38bdf8" }}>
                            {inc.priority_score.toFixed(2)}
                          </td>
                          <td><SeverityBadge severity={inc.severity} /></td>
                          <td><span className={`badge ${st.cls}`}>{st.label}</span></td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {inc.src_ip} → {inc.dst_ip}
                          </td>
                          <td><strong>{inc.attack_cat}</strong></td>
                          <td className="mono">{formatNumber(inc.flow_count)}</td>
                          <td className="mono" style={{ fontSize: 11 }}>
                            {(() => {
                              try { return format(parseISO(inc.window_5m), "MM-dd HH:mm"); } catch { return inc.window_5m; }
                            })()}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="pagination">
                <span className="mono">
                  {offset + 1}–{Math.min(offset + items.length, incidentsQuery.data?.total || 0)} / {formatNumber(incidentsQuery.data?.total || 0)}
                </span>
                <div style={{ display: "flex", gap: 6 }}>
                  <button type="button" className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
                    Trước
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={offset + limit >= (incidentsQuery.data?.total || 0)}
                    onClick={() => setOffset(offset + limit)}
                  >
                    Sau
                  </button>
                </div>
              </div>
            </>
          )}
        </div>

        <div className="card">
          {!activeIncident ? (
            <EmptyState title="Chọn một sự cố" description="Bấm vào bất kỳ dòng nào bên trái để xem Playbook, lệnh chặn firewall và cập nhật trạng thái xử lý." />
          ) : (
            <>
              <div className="card-header">
                <div>
                  <h2 className="card-title">Playbook xử lý sự cố</h2>
                  <div className="card-sub mono" style={{ marginTop: 2 }}>
                    <Link to={invLink(activeIncident.src_ip, searchString)}>{activeIncident.src_ip}</Link>
                    {" → "}
                    <Link to={invLink(activeIncident.dst_ip, searchString)}>{activeIncident.dst_ip}</Link>
                  </div>
                </div>
                <SeverityBadge severity={activeIncident.severity} />
              </div>

              <div className="rule-card" style={{ gap: 4 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                  <span>Nhóm / Tactic</span>
                  <strong>{activeIncident.attack_cat} · {activeIncident.tactic || "—"}</strong>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                  <span>Công thức ưu tiên</span>
                  <span className="mono" style={{ color: "#38bdf8" }}>
                    {activeIncident.confidence.toFixed(2)} × {activeIncident.severity} × {activeIncident.asset_weight} = <strong>{activeIncident.priority_score.toFixed(2)}</strong>
                  </span>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                  <span>Quy mô</span>
                  <span className="mono">
                    {formatNumber(activeIncident.flow_count)} flows · {activeIncident.distinct_ports} ports · {formatBytes(activeIncident.total_bytes)}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: "#fbbf24", marginTop: 4 }}>
                  Hành động chính: <strong>{activeIncident.recommended_action}</strong>
                </div>
              </div>

              {activePlaybook && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <div className="card-sub" style={{ textTransform: "uppercase", letterSpacing: "0.05em" }}>
                    Checklist ứng cứu (Mức S{activePlaybook.severity} · {activePlaybook.label})
                  </div>
                  {activePlaybook.steps.map((step, idx) => {
                    const cKey = `${activeIncident.incident_key}-${idx}`;
                    return (
                      <label
                        key={cKey}
                        style={{
                          display: "flex",
                          gap: 8,
                          alignItems: "flex-start",
                          fontSize: 12,
                          color: checkedSteps[cKey] ? "var(--text-muted)" : "var(--text-primary)",
                          textDecoration: checkedSteps[cKey] ? "line-through" : "none",
                          cursor: "pointer",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={Boolean(checkedSteps[cKey])}
                          onChange={() => setCheckedSteps((prev) => ({ ...prev, [cKey]: !prev[cKey] }))}
                          style={{ marginTop: 2 }}
                        />
                        <span>{step}</span>
                      </label>
                    );
                  })}
                </div>
              )}

              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div className="card-sub" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                  <Terminal size={12} /> Lệnh cô lập / chặn nguồn gợi ý (copy chạy trên firewall)
                </div>
                {blockCommands.map((b) => (
                  <div
                    key={b.label}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: "6px 8px",
                      background: "var(--bg-canvas)",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: 6,
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: 10, color: "var(--text-muted)" }}>{b.label}</div>
                      <code className="mono" style={{ fontSize: 11, color: "#7dd3fc", wordBreak: "break-all" }}>{b.cmd}</code>
                    </div>
                    <button type="button" className="btn" style={{ padding: "4px 8px" }} onClick={() => handleCopy(b.label, b.cmd)}>
                      {copiedCmd === b.label ? <Check size={12} color="#22c55e" /> : <Copy size={12} />}
                    </button>
                  </div>
                ))}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--border-subtle)", paddingTop: 12 }}>
                <input
                  className="control"
                  placeholder="Người phụ trách (vd: analyst-1)"
                  value={assigneeDraft}
                  onChange={(e) => setAssigneeDraft(e.target.value)}
                />
                <textarea
                  className="control"
                  rows={2}
                  placeholder="Ghi chú điều tra / xử lý..."
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  style={{ resize: "vertical" }}
                />
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  <button type="button" className="btn" disabled={mutation.isPending} onClick={() => handleAction("investigating")}>
                    Đang xử lý
                  </button>
                  <button type="button" className="btn btn-primary" disabled={mutation.isPending} onClick={() => handleAction("contained")}>
                    Đã cô lập
                  </button>
                  <button type="button" className="btn" disabled={mutation.isPending} onClick={() => handleAction("resolved")}>
                    Đánh dấu Đã đóng
                  </button>
                  <button type="button" className="btn" disabled={mutation.isPending} onClick={() => handleAction("false_positive")}>
                    Báo động giả
                  </button>
                </div>
                {mutation.isError && (
                  <div style={{ fontSize: 12, color: "#fb7185" }}>
                    Lưu thất bại: {mutation.error?.response?.data?.message || mutation.error?.message}
                  </div>
                )}
                {mutation.isSuccess && (
                  <div style={{ fontSize: 12, color: "#4ade80" }}>Đã lưu trạng thái xử lý vào PostgreSQL (`soc.incident_response`).</div>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Khung Playbook 4 mức theo tài liệu an ninh</h2>
          <span className="card-sub">docs/04_PHAN_TICH_AN_NINH.md</span>
        </div>
        <div className="grid-2">
          {(playbookQuery.data || []).map((tier) => (
            <div key={tier.severity} className="rule-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>Mức {tier.severity} · {tier.label}</strong>
                <span className="card-sub">{tier.categories.join(", ")}</span>
              </div>
              <div style={{ fontSize: 12, color: "#fbbf24" }}>{tier.summary_action}</div>
              <ul style={{ margin: "4px 0 0", paddingLeft: 18, fontSize: 12, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 3 }}>
                {tier.steps.map((s) => <li key={s}>{s}</li>)}
              </ul>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}
