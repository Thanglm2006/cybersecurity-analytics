import React, { useEffect, useState } from "react";
import { ArrowRight, CheckCircle2, Database, ExternalLink, Layers, ShieldCheck } from "lucide-react";
import { ANALYSIS_DOMAINS, CLEANING_ROWS, DASHBOARD_URL, ETL_STEPS, TABLES } from "./data.js";

const GROUP_STYLE = {
  dim: { fill: "#13294b", stroke: "#3b82f6", text: "#bfdbfe" },
  obs: { fill: "#1e293b", stroke: "#94a3b8", text: "#e2e8f0" },
  sec: { fill: "#3b1d12", stroke: "#f97316", text: "#fed7aa" },
  ref: { fill: "#29220e", stroke: "#eab308", text: "#fef08a", dash: "5 4" },
};

const NODES = [
  // Dimensions row (top)
  { id: "dim_date", x: 18, y: 18, w: 108, h: 36 },
  { id: "dim_time", x: 136, y: 18, w: 108, h: 36 },
  { id: "dim_host", x: 254, y: 18, w: 108, h: 36 },
  { id: "dim_protocol", x: 372, y: 18, w: 112, h: 36 },
  { id: "dim_service", x: 494, y: 18, w: 108, h: 36 },
  { id: "dim_state", x: 612, y: 18, w: 100, h: 36 },

  // Central Fact
  { id: "fact_connection", x: 280, y: 112, w: 170, h: 48 },

  // Observation Facts row
  { id: "fact_traffic_volume", x: 18, y: 214, w: 162, h: 40 },
  { id: "fact_transport_behavior", x: 192, y: 214, w: 176, h: 40 },
  { id: "fact_app_activity", x: 380, y: 214, w: 152, h: 40 },
  { id: "fact_threat_context", x: 544, y: 214, w: 168, h: 40 },

  // Security & Detection Facts + right dimensions
  { id: "fact_security_event", x: 118, y: 312, w: 174, h: 42 },
  { id: "fact_detection", x: 344, y: 312, w: 154, h: 42 },
  { id: "dim_attack_category", x: 118, y: 404, w: 174, h: 38 },
  { id: "dim_model", x: 344, y: 404, w: 154, h: 38 },

  // Standalone reference table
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
  ["fact_connection", "fact_detection"],
  ["dim_attack_category", "fact_security_event"],
  ["dim_attack_category", "fact_detection"],
  ["dim_model", "fact_detection"],
];

function nodeCenter(id) {
  const n = NODES.find((item) => item.id === id);
  return { x: n.x + n.w / 2, y: n.y + n.h / 2 };
}

export default function App() {
  const [selectedTable, setSelectedTable] = useState("fact_connection");
  const [activeStep, setActiveStep] = useState(1);
  const [activeTab, setActiveTab] = useState("schema");

  useEffect(() => {
    const sections = ["schema", "etl", "domains"];
    const onScroll = () => {
      for (const id of [...sections].reverse()) {
        const el = document.getElementById(id);
        if (el && el.getBoundingClientRect().top <= 130) {
          setActiveTab(id);
          break;
        }
      }
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const info = TABLES[selectedTable];
  const stepInfo = ETL_STEPS.find((s) => s.id === activeStep) || ETL_STEPS[0];

  return (
    <div>
      <header className="hero">
        <div className="container">
          <div className="hero-top">
            <div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 8, color: "#38bdf8", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
                <ShieldCheck size={16} /> TRANG THIẾT KẾ HỆ THỐNG
              </div>
              <h1>Thiết kế hệ thống phân tích an ninh mạng (UNSW-NB15)</h1>
              <div className="hero-metrics mono">
                <span className="metric-pill">2,54 triệu luồng</span>
                <span className="metric-pill">49 thuộc tính</span>
                <span className="metric-pill">9 loại tấn công</span>
              </div>
            </div>
            <a className="btn btn-primary" href={DASHBOARD_URL} target="_blank" rel="noreferrer">
              Mở Dashboard chính <ExternalLink size={14} />
            </a>
          </div>
        </div>
      </header>

      <nav className="sticky-tabs">
        <div className="container tabs-inner">
          <div className="tab-group">
            <a className={`tab-btn${activeTab === "schema" ? " active" : ""}`} href="#schema">1. Schema</a>
            <a className={`tab-btn${activeTab === "etl" ? " active" : ""}`} href="#etl">2. ETL</a>
            <a className={`tab-btn${activeTab === "domains" ? " active" : ""}`} href="#domains">3. Miền phân tích</a>
          </div>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>Trang tĩnh · Không truy vấn DB trực tiếp</span>
        </div>
      </nav>

      <main className="container">
        <div className="pipeline-strip">
          <span className="pipe-node">Nguồn CSV</span>
          <ArrowRight size={16} color="#38bdf8" />
          <span className="pipe-node">pandas</span>
          <ArrowRight size={16} color="#38bdf8" />
          <span className="pipe-node">PostgreSQL</span>
          <ArrowRight size={16} color="#38bdf8" />
          <span className="pipe-node">Phân tích &amp; mô hình</span>
        </div>

        {/* SECTION 1: SCHEMA */}
        <section id="schema" className="section">
          <h2 className="section-title">1. Một kết nối, nhiều góc nhìn nghiệp vụ</h2>
          <p className="section-sub">
            Mỗi nhóm nghiệp vụ có một bảng fact riêng, nối với nhau bằng <code className="mono">flow_id</code>. Bấm vào bất kỳ bảng nào để tô sáng liên kết và xem chi tiết.
          </p>

          <div className="schema-grid">
            <div className="card">
              <div className="legend">
                <span className="legend-item"><span className="swatch" style={{ background: "#3b82f6" }} /> Dimension (xanh dương)</span>
                <span className="legend-item"><span className="swatch" style={{ background: "#94a3b8" }} /> Fact quan sát (xám)</span>
                <span className="legend-item"><span className="swatch" style={{ background: "#f97316" }} /> Fact an ninh &amp; phát hiện (đỏ cam)</span>
                <span className="legend-item"><span className="swatch" style={{ border: "1.5px dashed #eab308", background: "transparent" }} /> Tham chiếu đứng riêng</span>
              </div>

              <svg viewBox="0 0 730 460" className="schema-svg" role="img" aria-label="Sơ đồ Star Schema UNSW-NB15">
                {EDGES.map(([from, to]) => {
                  const a = nodeCenter(from);
                  const b = nodeCenter(to);
                  const isHl = from === selectedTable || to === selectedTable;
                  return (
                    <line
                      key={`${from}-${to}`}
                      x1={a.x}
                      y1={a.y}
                      x2={b.x}
                      y2={b.y}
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
                        x={n.x}
                        y={n.y}
                        width={n.w}
                        height={n.h}
                        rx={8}
                        fill={st.fill}
                        stroke={isSel ? "#38bdf8" : isRel ? "#7dd3fc" : st.stroke}
                        strokeWidth={isSel ? 2.8 : isRel ? 2 : 1.4}
                        strokeDasharray={st.dash || undefined}
                      />
                      <text
                        x={n.x + n.w / 2}
                        y={n.y + n.h / 2 + 4}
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
                <strong>Ghi chú thiết kế:</strong> Nhãn tấn công tách khỏi dữ liệu quan sát để giảm rò rỉ nhãn khi huấn luyện. <code className="mono">ref_attack_event</code> là bảng tham chiếu đứng riêng, dùng để đối soát.
              </div>
            </div>

            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span className={`detail-badge ${info.group}`}>{info.role}</span>
                <Database size={16} color="#6c82a6" />
              </div>
              <h3 className="mono" style={{ margin: "10px 0 6px", fontSize: 18 }}>{info.label}</h3>
              <p style={{ margin: "0 0 14px", color: "var(--text-sec)", fontSize: 13.5 }}>{info.meaning}</p>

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
                    <button
                      key={lk}
                      type="button"
                      className="col-chip"
                      style={{ cursor: "pointer", color: "#7dd3fc" }}
                      onClick={() => setSelectedTable(lk)}
                    >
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
        </section>

        {/* SECTION 2: ETL */}
        <section id="etl" className="section">
          <h2 className="section-title">2. Từ CSV thô đến kho dữ liệu</h2>
          <p className="section-sub">5 bước xử lý ETL theo lô. Bấm vào từng bước để xem chi tiết kỹ thuật.</p>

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

          <div className="card" style={{ marginBottom: 16 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <Layers size={16} color="#38bdf8" />
              <strong style={{ fontSize: 15 }}>{stepInfo.title} ({stepInfo.tool})</strong>
            </div>
            <p style={{ margin: "0 0 6px", color: "var(--text)", fontWeight: 500 }}>{stepInfo.summary}</p>
            <p style={{ margin: 0, color: "var(--text-sec)", fontSize: 13 }}>{stepInfo.detail}</p>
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
                  <tr>
                    <th>Dữ liệu thô</th>
                    <th>Sau xử lý</th>
                  </tr>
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
        </section>

        {/* SECTION 3: 5 ANALYSIS DOMAINS */}
        <section id="domains" className="section">
          <h2 className="section-title">3. Hệ thống trả lời những câu hỏi nào?</h2>
          <p className="section-sub">5 miền phân tích cốt lõi liên kết trực tiếp sang các mục A–E trên Dashboard chính.</p>

          <div className="domain-grid">
            {ANALYSIS_DOMAINS.map((d) => (
              <article key={d.anchor} className="domain-card">
                <div className="domain-code">{d.code}</div>
                <h3>{d.title}</h3>
                <div className="domain-question">{d.question}</div>
                <p className="domain-desc">{d.desc}</p>
                <div className="domain-tables">{d.tables}</div>
                <a className="btn btn-primary" style={{ justifyContent: "center" }} href={`${DASHBOARD_URL}/#${d.anchor}`} target="_blank" rel="noreferrer">
                  Xem trên dashboard <ExternalLink size={13} />
                </a>
              </article>
            ))}
          </div>
        </section>

        <footer className="footer">
          UNSW-NB15 Cybersecurity Analytics · Trang thiết kế hệ thống độc lập (<code className="mono">frontend-design/</code>)
        </footer>
      </main>
    </div>
  );
}
