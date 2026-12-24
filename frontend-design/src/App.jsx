import React, { useState } from "react";
import {
  ArrowRight,
  Check,
  CheckCircle2,
  Code2,
  Compass,
  Copy,
  Database,
  ExternalLink,
  GitBranch,
  Home,
  Layers,
  ShieldCheck,
} from "lucide-react";
import { ANALYSIS_DOMAINS, CLEANING_ROWS, DASHBOARD_URL, ETL_STEPS, MART_OBJECTS, MART_ROLLUP_SQL, SQL_EXPLANATIONS, TABLES } from "./data.js";

const GROUP_STYLE = {
  dim: { fill: "#13294b", stroke: "#3b82f6", text: "#bfdbfe" },
  obs: { fill: "#1e293b", stroke: "#94a3b8", text: "#e2e8f0" },
  sec: { fill: "#3b1d12", stroke: "#f97316", text: "#fed7aa" },
  ref: { fill: "#29220e", stroke: "#eab308", text: "#fef08a", dash: "5 4" },
};

const NODES = [
  { id: "dim_date", x: 18, y: 18, w: 108, h: 36 },
  { id: "dim_time", x: 136, y: 18, w: 108, h: 36 },
  { id: "dim_host", x: 254, y: 18, w: 108, h: 36 },
  { id: "dim_protocol", x: 372, y: 18, w: 112, h: 36 },
  { id: "dim_service", x: 494, y: 18, w: 108, h: 36 },
  { id: "dim_state", x: 612, y: 18, w: 100, h: 36 },
  { id: "fact_connection", x: 280, y: 112, w: 170, h: 48 },
  { id: "fact_traffic_volume", x: 18, y: 214, w: 162, h: 40 },
  { id: "fact_transport_behavior", x: 192, y: 214, w: 176, h: 40 },
  { id: "fact_app_activity", x: 380, y: 214, w: 152, h: 40 },
  { id: "fact_threat_context", x: 544, y: 214, w: 168, h: 40 },
  { id: "fact_security_event", x: 118, y: 312, w: 174, h: 42 },
  { id: "fact_temporal_detection", x: 326, y: 312, w: 190, h: 42 },
  { id: "dim_attack_category", x: 118, y: 404, w: 174, h: 38 },
  { id: "ref_attack_event", x: 538, y: 356, w: 174, h: 44 },
];

const EDGES = [
  ["dim_date", "fact_connection"],
  ["dim_time", "fact_connection"],
  ["dim_host", "fact_connection"],
  ["dim_protocol", "fact_connection"],
  ["dim_service", "fact_connection"],
  ["dim_state", "fact_connection"],
  ["fact_connection", "fact_traffic_volume"],
  ["fact_connection", "fact_transport_behavior"],
  ["fact_connection", "fact_app_activity"],
  ["fact_connection", "fact_threat_context"],
  ["fact_connection", "fact_security_event"],
  ["fact_connection", "fact_temporal_detection"],
  ["dim_attack_category", "fact_security_event"],
  ["dim_attack_category", "fact_temporal_detection"],
];

function nodeCenter(id) {
  const n = NODES.find((item) => item.id === id);
  return { x: n.x + n.w / 2, y: n.y + n.h / 2 };
}

const PAGES = [
  { id: "overview", label: "Tổng quan thiết kế", icon: Home },
  { id: "schema", label: "1. Galaxy Schema", icon: Database },
  { id: "mart", label: "2. Mart & truy vấn", icon: Layers },
  { id: "etl", label: "3. Pipeline ETL", icon: GitBranch },
  { id: "domains", label: "4. Miền phân tích", icon: Compass },
];

export default function App() {
  const [page, setPage] = useState("overview");
  const [selectedTable, setSelectedTable] = useState("fact_connection");
  const [activeStep, setActiveStep] = useState(1);
  const [copiedId, setCopiedId] = useState("");

  const copySql = (id, sql) => {
    navigator.clipboard?.writeText(sql).then(() => {
      setCopiedId(id);
      setTimeout(() => setCopiedId(""), 1600);
    });
  };

  const info = TABLES[selectedTable];
  const stepInfo = ETL_STEPS.find((s) => s.id === activeStep) || ETL_STEPS[0];

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={19} /></div>
          <div>
            <div className="brand-title">UNSW-NB15 Design</div>
            <div className="brand-sub">Thiết kế hệ thống</div>
          </div>
        </div>

        <div>
          <div className="nav-section-label">Kiến trúc & Tài liệu</div>
          <nav className="nav-list">
            {PAGES.map((p) => {
              const Icon = p.icon;
              return (
                <button
                  key={p.id}
                  type="button"
                  className={`nav-btn${page === p.id ? " active" : ""}`}
                  onClick={() => setPage(p.id)}
                >
                  <Icon size={16} />
                  <span>{p.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <a className="btn btn-primary" href={DASHBOARD_URL} target="_blank" rel="noreferrer">
            Mở Dashboard chính <ExternalLink size={13} />
          </a>
          <div style={{ fontSize: 11, color: "var(--text-muted)", textAlign: "center" }}>
            Trang tĩnh · Không truy vấn DB trực tiếp
          </div>
        </div>
      </aside>

      <main className="main">
        {page === "overview" && (
          <>
            <div className="page-header">
              <h1>Thiết kế hệ thống phân tích an ninh mạng (UNSW-NB15)</h1>
              <p>Giúp người xem hiểu nhanh: dữ liệu được tổ chức ra sao, xử lý thế nào, và trả lời những câu hỏi an ninh gì.</p>
            </div>

            <div className="kpi-grid">
              <div className="card">
                <div className="kpi-label">Tổng số luồng mạng</div>
                <div className="kpi-value" style={{ color: "#38bdf8" }}>2,54M</div>
                <div className="kpi-foot mono">2.540.047 flows (321.283 tấn công)</div>
              </div>
              <div className="card">
                <div className="kpi-label">Số thuộc tính dữ liệu</div>
                <div className="kpi-value">49</div>
                <div className="kpi-foot">7 bảng fact & 7 dimension</div>
              </div>
              <div className="card">
                <div className="kpi-label">Loại tấn công</div>
                <div className="kpi-value" style={{ color: "#fb7185" }}>9</div>
                <div className="kpi-foot">Generic, Exploits, Fuzzers, DoS, Worms...</div>
              </div>
            </div>

            <div className="pipeline-strip">
              <span className="pipe-node">Nguồn CSV</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">pandas ETL</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">PostgreSQL (stg → dw → mart)</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">Phân tích &amp; Temporal TCN</span>
            </div>

            <div className="quick-grid">
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <Database size={20} color="#3b82f6" />
                <h3 style={{ margin: 0 }}>1. Galaxy Schema</h3>
                <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13, flex: 1 }}>
                  Nhiều bảng fact chia sẻ dimension và liên kết qua flow_id. Sơ đồ tương tác cho phép bấm vào từng bảng để xem cột tiêu biểu và liên kết.
                </p>
                <button type="button" className="btn btn-primary" onClick={() => setPage("schema")}>
                  Xem Schema <ArrowRight size={14} />
                </button>
              </div>
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <Layers size={20} color="#38bdf8" />
                <h3 style={{ margin: 0 }}>2. Mart & truy vấn</h3>
                <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13, flex: 1 }}>
                  View thống nhất flow và materialized view tổng hợp để dashboard truy vấn đúng grain, giảm join và scan lặp.
                </p>
                <button type="button" className="btn btn-primary" onClick={() => setPage("mart")}>
                  Xem Mart <ArrowRight size={14} />
                </button>
              </div>
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <GitBranch size={20} color="#22c55e" />
                <h3 style={{ margin: 0 }}>3. Pipeline ETL</h3>
                <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13, flex: 1 }}>
                  Làm sạch và tạo file processed; xem chi tiết COPY helper, SQL load sang DW và đối soát.
                </p>
                <button type="button" className="btn btn-primary" onClick={() => setPage("etl")}>
                  Xem ETL <ArrowRight size={14} />
                </button>
              </div>
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <Compass size={20} color="#f97316" />
                <h3 style={{ margin: 0 }}>4. Năm miền phân tích</h3>
                <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13, flex: 1 }}>
                  5 thẻ Attack, Temporal, Network Traffic, Source & Destination, Behavior nối thẳng sang từng trang Dashboard.
                </p>
                <button type="button" className="btn btn-primary" onClick={() => setPage("domains")}>
                  Xem 5 thẻ miền <ArrowRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}

        {page === "schema" && (
          <>
            <div className="page-header">
              <h1>1. Một kết nối, nhiều góc nhìn nghiệp vụ</h1>
              <p>Mỗi nhóm nghiệp vụ có một bảng fact riêng, nối với nhau bằng <code className="mono">flow_id</code>. Bấm vào bảng để tô sáng liên kết.</p>
            </div>

            <div className="schema-grid">
              <div className="card">
                <div className="legend">
                  <span className="legend-item"><span className="swatch" style={{ background: "#3b82f6" }} /> Dimension (xanh dương)</span>
                  <span className="legend-item"><span className="swatch" style={{ background: "#94a3b8" }} /> Fact quan sát (xám)</span>
                  <span className="legend-item"><span className="swatch" style={{ background: "#f97316" }} /> Fact an ninh & phát hiện (đỏ cam)</span>
                  <span className="legend-item"><span className="swatch" style={{ border: "1.5px dashed #eab308", background: "transparent" }} /> Tham chiếu đứng riêng</span>
                </div>

                <svg viewBox="0 0 730 460" className="schema-svg" role="img" aria-label="Sơ đồ Galaxy Schema UNSW-NB15">
                  {EDGES.map(([from, to]) => {
                    const a = nodeCenter(from);
                    const b = nodeCenter(to);
                    const isHl = from === selectedTable || to === selectedTable;
                    return (
                      <line
                        key={`${from}-${to}`}
                        x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                        stroke={isHl ? "#38bdf8" : "#273754"}
                        strokeWidth={isHl ? 2.6 : 1.3}
                        strokeOpacity={isHl ? 1 : 0.7}
                      />
                    );
                  })}
                  {NODES.map((n) => {
                    const meta = TABLES[n.id];
                    const st = GROUP_STYLE[meta.group];
                    const isSel = n.id === selectedTable;
                    const isRel = info.links.includes(n.id);
                    return (
                      <g key={n.id} className="node-box" onClick={() => setSelectedTable(n.id)}>
                        <rect
                          x={n.x} y={n.y} width={n.w} height={n.h} rx={8}
                          fill={st.fill}
                          stroke={isSel ? "#38bdf8" : isRel ? "#7dd3fc" : st.stroke}
                          strokeWidth={isSel ? 2.8 : isRel ? 2 : 1.4}
                          strokeDasharray={st.dash || undefined}
                        />
                        <text
                          x={n.x + n.w / 2} y={n.y + n.h / 2 + 4}
                          textAnchor="middle"
                          fill={isSel ? "#ffffff" : st.text}
                          fontSize={n.id === "fact_connection" ? 12.5 : 10.5}
                          fontFamily="JetBrains Mono, monospace"
                          fontWeight={isSel || n.id === "fact_connection" ? 700 : 500}
                        >
                          {n.id}
                        </text>
                      </g>
                    );
                  })}
                </svg>

                <div className="note-box">
                  <strong>Ghi chú:</strong> Nhãn tấn công tách khỏi dữ liệu quan sát để giảm rò rỉ nhãn khi huấn luyện. <code className="mono">ref_attack_event</code> là bảng tham chiếu đứng riêng, dùng để đối soát.
                </div>
              </div>

              <div className="card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span className={`detail-badge ${info.group}`}>{info.role}</span>
                  <Database size={16} color="#6c82a6" />
                </div>
                <h2 className="mono" style={{ margin: "10px 0 6px", fontSize: 19 }}>{info.label}</h2>
                <p style={{ margin: "0 0 14px", color: "var(--text-sec)" }}>{info.meaning}</p>
                <div style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: "0.06em", color: "var(--text-muted)", fontWeight: 700 }}>
                  Cột tiêu biểu
                </div>
                <div className="col-list">
                  {info.columns.map((c) => <span key={c} className="col-chip">{c}</span>)}
                </div>
                <div style={{ marginTop: 16, fontSize: 11, textTransform: "uppercase", letterSpacing: "0.06em", color: "var(--text-muted)", fontWeight: 700 }}>
                  Bảng liên kết ({info.links.length})
                </div>
                <div className="col-list">
                  {info.links.length === 0 ? (
                    <span style={{ fontSize: 12, color: "var(--text-muted)" }}>Đứng độc lập — không JOIN vào fact.</span>
                  ) : (
                    info.links.map((lk) => (
                      <button key={lk} type="button" className="col-chip" style={{ cursor: "pointer", color: "#7dd3fc" }} onClick={() => setSelectedTable(lk)}>
                        {lk}
                      </button>
                    ))
                  )}
                </div>
                <div style={{ marginTop: 16, paddingTop: 12, borderTop: "1px solid var(--border)", fontSize: 12.5, color: "var(--text-sec)" }}>
                  {info.note}
                </div>
              </div>
            </div>
          </>
        )}

        {page === "mart" && (
          <>
            <div className="page-header">
              <h1>2. Mart — Từ fact đến câu hỏi phân tích</h1>
              <p>Mart đóng gói join và phép tổng hợp phổ biến thành giao diện truy vấn ổn định cho API và dashboard.</p>
            </div>

            <div className="pipeline-strip">
              <span className="pipe-node">dw.fact_* + dw.dim_*</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">mart view / materialized view</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">API query theo bộ lọc</span>
              <ArrowRight size={16} color="#38bdf8" />
              <span className="pipe-node">KPI · biểu đồ · drill-through</span>
            </div>

            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Grain và vai trò của các Mart chính</h2>
                <span className="card-sub">Chọn đúng grain trước khi cộng hoặc so sánh measures</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th>Object</th><th>Kiểu & grain</th><th>Nguồn DW</th><th>Đóng góp cho truy vấn</th></tr>
                  </thead>
                  <tbody>
                    {MART_OBJECTS.map((item) => (
                      <tr key={item.object}>
                        <td className="mono" style={{ color: "#7dd3fc", minWidth: 210 }}>{item.object}</td>
                        <td style={{ minWidth: 240 }}>{item.kind}</td>
                        <td className="mono" style={{ minWidth: 230 }}>{item.source}</td>
                        <td>{item.use}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Ví dụ roll-up theo thời gian</h2>
                <span className="card-sub">Đọc bảng đã tổng hợp thay vì join và group toàn bộ fact mỗi lần</span>
              </div>
              <pre className="mono" style={{ margin: 0, padding: "12px 14px", borderRadius: 8, background: "var(--bg)", border: "1px solid var(--border)", color: "#7dd3fc", fontSize: 12, overflowX: "auto", lineHeight: 1.6 }}>{MART_ROLLUP_SQL}</pre>
              <p style={{ margin: "10px 0 0", color: "var(--text-sec)", fontSize: 12.5 }}>
                `sum(flows)` và `sum(bytes)` là measures cộng được. Tỷ lệ tấn công cần tính lại từ tổng attacks chia tổng flows, không cộng các tỷ lệ phần trăm theo giờ.
              </p>
            </div>

            <div className="note-box">
              <strong>Logical view</strong> như <code className="mono">mart.v_flow</code> tính kết quả khi query và giữ chi tiết để lọc/drill-through. <strong>Materialized view</strong> lưu kết quả tổng hợp để truy vấn lặp nhanh hơn; sau khi nạp lại fact, các script mart phải được chạy lại để dựng dữ liệu tổng hợp mới.
            </div>
          </>
        )}

        {page === "etl" && (
          <>
            <div className="page-header">
              <h1>3. ETL và nạp dữ liệu vào DW</h1>
              <p>Luồng xử lý từ CSV đến staging, cách COPY truyền dữ liệu và SQL tạo dimensions/facts.</p>
            </div>

            <div className="etl-steps">
              {ETL_STEPS.map((st) => (
                <button
                  key={st.id}
                  type="button"
                  className={`etl-step${activeStep === st.id ? " active" : ""}`}
                  onClick={() => setActiveStep(st.id)}
                >
                  <div className="etl-num">Bước {st.id}</div>
                  <div className="etl-name">{st.title.replace(/^\d+\.\s*/, "")}</div>
                  <div className="etl-tool">{st.tool}</div>
                </button>
              ))}
            </div>

            <div className="card">
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <Layers size={16} color="#38bdf8" />
                <strong style={{ fontSize: 15 }}>{stepInfo.title} ({stepInfo.tool})</strong>
                <span className="detail-badge dim mono">{stepInfo.source}</span>
              </div>
              <p style={{ margin: "0 0 6px", fontWeight: 500 }}>{stepInfo.summary}</p>
              <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13 }}>{stepInfo.detail}</p>
              <pre className="mono" style={{ margin: "12px 0 0", padding: "12px 14px", borderRadius: 8, background: "var(--bg)", border: "1px solid var(--border)", color: "#7dd3fc", fontSize: 12, overflowX: "auto", lineHeight: 1.6 }}>{stepInfo.code}</pre>
            </div>

            <div className="note-box">
              <strong>Trạng thái kết nối hiện tại:</strong> <code className="mono">etl.load.copy_frame()</code> đã có code COPY, nhưng <code className="mono">etl.run_etl</code> chưa gọi helper này. Runner hiện ghi các file processed ra <code className="mono">data/processed</code>; <code className="mono">sql/03_load_dw.sql</code> lại đọc từ <code className="mono">stg.flow_clean</code>. Muốn nạp database tự động từ đầu đến cuối, hai phần này cần được nối lại.
            </div>

            <div className="card">
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10, marginBottom: 12 }}>
                <h3 style={{ margin: 0, fontSize: 15 }}>Trước và sau làm sạch</h3>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5, color: "#4ade80" }}>
                  <CheckCircle2 size={15} />
                  <span className="mono">Kỳ vọng: 2.540.047 luồng · 321.283 tấn công</span>
                </div>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th>Dữ liệu thô</th><th>Sau xử lý</th></tr>
                  </thead>
                  <tbody>
                    {CLEANING_ROWS.map(([raw, clean]) => (
                      <tr key={raw}>
                        <td className="mono" style={{ color: "#fda4af" }}>{raw}</td>
                        <td className="mono" style={{ color: "#86efac" }}>{clean}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {page === "domains" && (
          <>
            <div className="page-header">
              <h1>4. Hệ thống trả lời những câu hỏi nào?</h1>
              <p>
                5 miền phân tích cốt lõi — mỗi miền kèm sẵn <strong>lệnh SQL thực thi</strong>, <strong>giải thích kỹ thuật</strong> và nút mở trực tiếp trên Dashboard chính.
              </p>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {ANALYSIS_DOMAINS.map((d) => {
                const sqlItems = SQL_EXPLANATIONS.filter((q) => q.route === d.route);
                return (
                  <article key={d.route} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
                      <div style={{ flex: 1, minWidth: 260 }}>
                        <div className="domain-code">{d.code} · <span className="mono" style={{ color: "var(--text-muted)" }}>{d.tables}</span></div>
                        <h3 style={{ margin: "4px 0 4px", fontSize: 18 }}>{d.title}</h3>
                        <div className="domain-question">{d.question}</div>
                        <p className="domain-desc" style={{ marginTop: 4 }}>{d.desc}</p>
                      </div>
                      <a className="btn btn-primary" href={`${DASHBOARD_URL}${d.route}`} target="_blank" rel="noreferrer">
                        Xem trên dashboard <ExternalLink size={13} />
                      </a>
                    </div>

                    {sqlItems.map((item) => (
                      <div
                        key={item.id}
                        style={{
                          background: "var(--bg)",
                          border: "1px solid var(--border)",
                          borderRadius: 10,
                          padding: "12px 14px",
                          display: "flex",
                          flexDirection: "column",
                          gap: 8,
                        }}
                      >
                        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                            <Code2 size={14} color="#38bdf8" />
                            <strong style={{ fontSize: 13.5 }}>{item.title}</strong>
                            <span className="detail-badge dim">{item.source}</span>
                          </div>
                          <button type="button" className="btn" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copySql(item.id, item.sql)}>
                            {copiedId === item.id ? <Check size={13} color="#4ade80" /> : <Copy size={13} />}
                            {copiedId === item.id ? "Đã copy" : "Copy SQL"}
                          </button>
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--text-sec)" }}>
                          <strong style={{ color: "#eab308" }}>Giải thích kỹ thuật:</strong> {item.why}
                        </div>
                        <pre
                          className="mono"
                          style={{
                            margin: 0,
                            padding: "10px 12px",
                            borderRadius: 8,
                            background: "var(--surface)",
                            border: "1px solid var(--border)",
                            color: "#7dd3fc",
                            fontSize: 12,
                            overflowX: "auto",
                            lineHeight: 1.55,
                          }}
                        >
                          {item.sql}
                        </pre>
                      </div>
                    ))}
                  </article>
                );
              })}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
