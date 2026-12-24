export const DASHBOARD_URL = import.meta.env.VITE_DASHBOARD_URL || "https://dw.caelestial.cv";

export const TABLES = {
  dim_date: {
    group: "dim",
    label: "dim_date",
    role: "Dimension",
    meaning: "Quản lý ngày lịch (UTC) và đợt thu thập dữ liệu (capture_session 1 hoặc 2).",
    columns: ["date_key", "full_date", "capture_session"],
    links: ["fact_connection"],
    note: "Hai đợt thu thập cách nhau gần 26 ngày (22–23/01/2015 và 17–18/02/2015).",
  },
  dim_time: {
    group: "dim",
    label: "dim_time",
    role: "Dimension",
    meaning: "Quản lý giờ và phút trong ngày (UTC) để phân tích giờ cao điểm.",
    columns: ["time_key", "hour", "minute"],
    links: ["fact_connection"],
    note: "Phối hợp với dim_date để khoan sâu theo cấp Đợt → Ngày → Giờ → Phút.",
  },
  dim_host: {
    group: "dim",
    label: "dim_host",
    role: "Dimension",
    meaning: "Danh sách địa chỉ IP duy nhất (nguồn hoặc đích) và cờ mạng nội bộ.",
    columns: ["host_key", "ip (inet)", "is_private"],
    links: ["fact_connection"],
    note: "is_private xác định lưu lượng Ingress, East-West (nội bộ), Egress hay External.",
  },
  dim_protocol: {
    group: "dim",
    label: "dim_protocol",
    role: "Dimension",
    meaning: "Chuẩn hóa tên giao thức mạng ở dạng chữ thường.",
    columns: ["protocol_key", "proto"],
    links: ["fact_connection"],
    note: "TCP chiếm 58,86% và UDP chiếm 38,99% tổng lưu lượng.",
  },
  dim_service: {
    group: "dim",
    label: "dim_service",
    role: "Dimension",
    meaning: "Chuẩn hóa dịch vụ tầng ứng dụng; '-' được đổi thành 'none'.",
    columns: ["service_key", "service"],
    links: ["fact_connection"],
    note: "Dùng để phân tích dịch vụ bị nhắm và phát hiện lệch cổng bất thường.",
  },
  dim_state: {
    group: "dim",
    label: "dim_state",
    role: "Dimension",
    meaning: "Trạng thái kết nối viết hoa chuẩn (FIN, INT, CON, REQ, RST...).",
    columns: ["state_key", "state"],
    links: ["fact_connection"],
    note: "Giúp phát hiện các kết nối dở dang hoặc bị từ chối.",
  },
  dim_attack_category: {
    group: "dim",
    label: "dim_attack_category",
    role: "Dimension",
    meaning: "Danh mục 9 nhóm tấn công, ánh xạ tactic MITRE ATT&CK gần đúng và mức độ nghiêm trọng (1–4).",
    columns: ["attack_key", "attack_cat", "tactic", "severity"],
    links: ["fact_security_event", "fact_temporal_detection"],
    note: "Severity là giả định nghiệp vụ SOC: 4 (Worms/Backdoors/Shellcode) → 1 (Recon/Analysis).",
  },
  fact_connection: {
    group: "obs",
    label: "fact_connection",
    role: "Fact (Quan sát)",
    meaning: "Bảng trung tâm: ai kết nối tới ai, khi nào, qua cổng/giao thức/dịch vụ nào và kéo dài bao lâu.",
    columns: ["flow_id (PK)", "src_host_key", "dst_host_key", "src_port", "dst_port", "start_ts", "end_ts", "duration_s", "is_duplicate", "dq_flags"],
    links: ["dim_date", "dim_time", "dim_host", "dim_protocol", "dim_service", "dim_state", "fact_traffic_volume", "fact_transport_behavior", "fact_app_activity", "fact_threat_context", "fact_security_event", "fact_temporal_detection"],
    note: "Các fact flow liên kết qua flow_id; fact TCN có thể lưu kết quả của nhiều phiên bản model cho cùng flow.",
  },
  fact_traffic_volume: {
    group: "obs",
    label: "fact_traffic_volume",
    role: "Fact (Quan sát)",
    meaning: "Đo lường khối lượng truyền tải: số byte, gói tin, tốc độ và mất gói mỗi luồng.",
    columns: ["flow_id (PK/FK)", "sbytes", "dbytes", "spkts", "dpkts", "sload", "dload", "sloss", "dloss", "smeansz", "dmeansz"],
    links: ["fact_connection"],
    note: "Nền tảng phát hiện DoS, rò rỉ dữ liệu và hồ sơ hành vi (median/p95).",
  },
  fact_transport_behavior: {
    group: "obs",
    label: "fact_transport_behavior",
    role: "Fact (Quan sát)",
    meaning: "Đặc tính tầng giao vận TCP/IP: TTL, cửa sổ TCP, độ trễ RTT và jitter.",
    columns: ["flow_id (PK/FK)", "sttl", "dttl", "swin", "dwin", "tcprtt", "synack", "ackdat", "sjit", "djit", "sintpkt", "dintpkt"],
    links: ["fact_connection"],
    note: "Các thuộc tính giao vận là một phần đầu vào chuỗi thời gian của Temporal TCN.",
  },
  fact_app_activity: {
    group: "obs",
    label: "fact_app_activity",
    role: "Fact (Quan sát)",
    meaning: "Hoạt động tầng ứng dụng đối với các phiên HTTP/FTP (chỉ lưu phần có hoạt động).",
    columns: ["flow_id (PK/FK)", "trans_depth", "res_bdy_len", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd"],
    links: ["fact_connection"],
    note: "Cần LEFT JOIN khi đọc từ fact_connection; giá trị thiếu được điền 0 ở ETL/mart.",
  },
  fact_threat_context: {
    group: "obs",
    label: "fact_threat_context",
    role: "Fact (Quan sát)",
    meaning: "Ngữ cảnh 100 kết nối gần nhất thể hiện dấu hiệu lặp lại, quét, dò hoặc dồn dập.",
    columns: ["flow_id (PK/FK)", "is_sm_ips_ports", "ct_state_ttl", "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm"],
    links: ["fact_connection"],
    note: "Không chứa nhãn tấn công; toàn bộ chỉ là hành vi quan sát được.",
  },
  fact_security_event: {
    group: "sec",
    label: "fact_security_event",
    role: "Fact (An ninh — nhãn thật)",
    meaning: "Chỉ chứa các luồng tấn công theo nhãn ground-truth (321.283 dòng).",
    columns: ["flow_id (PK/FK)", "date_key", "time_key", "src_host_key", "dst_host_key", "attack_key"],
    links: ["fact_connection", "dim_attack_category"],
    note: "Lưu ground-truth riêng để đánh giá dự đoán Temporal TCN.",
  },
  fact_temporal_detection: {
    group: "sec",
    label: "fact_temporal_detection",
    role: "Fact (Temporal TCN)",
    meaning: "Một dòng cho mỗi flow và phiên bản TCN; dự đoán dùng cửa sổ flow kết thúc tại flow đó.",
    columns: ["flow_id (PK/FK)", "model_version (PK)", "sequence_length", "attack_probability", "decision_threshold", "predicted_label", "predicted_attack_key", "category_confidence", "scored_at"],
    links: ["fact_connection", "dim_attack_category"],
    note: "Cho phép đánh giá dự đoán nhị phân với fact_security_event và xem nhóm tấn công TCN dự đoán.",
  },
  ref_attack_event: {
    group: "ref",
    label: "ref_attack_event",
    role: "Bảng tham chiếu đứng riêng",
    meaning: "Nạp từ UNSW-NB15_LIST_EVENTS.csv dùng để đối soát tổng số sự kiện theo nhóm.",
    columns: ["attack_cat", "subcategory", "number_of_events"],
    links: [],
    note: "Không có khóa nối trực tiếp tới từng flow nên tuyệt đối không JOIN vào fact.",
  },
};

export const ETL_STEPS = [
  {
    id: 1,
    title: "1. Extract",
    tool: "pandas",
    source: "etl/extract.py",
    summary: "Đọc 4 file CSV không header, lấy 49 tên cột từ metadata rồi gán capture_session theo file.",
    detail: "extract_raw_files dùng read_csv với dtype=str, keep_default_na=False và encoding=utf-8-sig, giữ nguyên chuỗi để bước transform xử lý thống nhất các giá trị cổng và timestamp.",
    code: `columns = canonical_columns(metadata_path)
frame = pd.read_csv(
    path,
    header=None,
    names=columns,
    dtype=str,
    keep_default_na=False,
    encoding="utf-8-sig",
)`,
  },
  {
    id: 2,
    title: "2. Transform",
    tool: "pandas",
    source: "etl/transform.py",
    summary: "Chuẩn hóa text, protocol/state/service, chuyển cổng hex sang số và đánh dấu flow trùng.",
    detail: "Cổng lỗi/không có được chuẩn hóa thành -1; service rỗng thành none; attack category Backdoor đổi thành Backdoors. Hash tổ hợp IP/cổng/protocol/thời gian dùng để đánh dấu duplicate. Flow vẫn được giữ lại.",
    code: `out["dsport"] = out["dsport"].map(parse_port)
out["proto"] = out["proto"].str.lower()
out["state"] = out["state"].str.upper()
out["is_duplicate"] = duplicate_flags
out["flow_id"] = range(1, len(out) + 1)`,
  },
  {
    id: 3,
    title: "3. Sort & split",
    tool: "pandas",
    source: "etl/run_etl.py",
    summary: "Sắp xếp theo start_ts, gán sequence_index rồi ghi CSV full/train/validation/test vào data/processed.",
    detail: "Sắp xếp ổn định theo start_ts và flow_id để giữ thứ tự thời gian cho chuỗi TCN; sequence_index xác định vị trí flow sau sắp xếp. Các tập train/validation/test được chia theo mốc thời gian, không shuffle ngẫu nhiên.",
    code: `ordered = clean.sort_values(["start_ts", "flow_id"], kind="stable")
ordered["sequence_index"] = range(len(ordered))
ordered.to_csv("data/processed/UNSW_NB15_features.csv", index=False)`,
  },
  {
    id: 4,
    title: "4. COPY helper",
    tool: "psycopg",
    source: "etl/load.py",
    summary: "etl.load.copy_frame serialize DataFrame thành CSV trong memory rồi stream vào PostgreSQL qua COPY FROM STDIN.",
    detail: "Tên cột COPY lấy trực tiếp từ frame.columns. Psycopg gửi payload CSV qua STDIN để PostgreSQL nạp vào stg.flow_clean; không cần tạo file trung gian trên database server.",
    code: `columns = ",".join(f'"{column}"' for column in frame.columns)
payload = frame.to_csv(index=False, header=False, na_rep="")
with connection.cursor() as cursor:
    with cursor.copy(
        f"COPY {table} ({columns}) FROM STDIN WITH (FORMAT csv)"
    ) as copy:
        copy.write(payload)`,
  },
  {
    id: 5,
    title: "5. SQL load & reconcile",
    tool: "SQL",
    source: "sql/03_load_dw.sql · sql/06_reconcile.sql",
    summary: "03_load_dw.sql đọc stg.flow_clean để nạp dimensions rồi các fact; 06_reconcile.sql đối chiếu sau nạp.",
    detail: "SQL load dùng surrogate keys để tạo fact_connection, rồi tách traffic, transport, app, threat context và ground-truth attack events. `fact_temporal_detection` được ghi riêng khi scoring TCN.",
    code: `INSERT INTO dw.fact_connection
SELECT s.flow_id,
       to_char(s.stime AT TIME ZONE 'UTC', 'YYYYMMDD')::int,
       extract(hour FROM s.stime AT TIME ZONE 'UTC')::int * 100
         + extract(minute FROM s.stime AT TIME ZONE 'UTC')::int,
       s.stime, s.ltime, hs.host_key, hd.host_key, s.sport, s.dsport,
       p.protocol_key, sv.service_key, st.state_key, s.dur,
       s.is_duplicate, s.dq_flags
FROM stg.flow_clean s
JOIN dw.dim_host hs ON hs.ip = s.srcip::inet
JOIN dw.dim_host hd ON hd.ip = s.dstip::inet
JOIN dw.dim_protocol p ON p.proto = s.proto
JOIN dw.dim_service sv ON sv.service = s.service
JOIN dw.dim_state st ON st.state = s.state;`,
  },
];

export const MART_OBJECTS = [
  {
    object: "mart.v_flow",
    kind: "VIEW · 1 dòng / flow",
    source: "fact_connection + traffic_volume + security_event + dimensions",
    use: "Chuẩn hóa một hàng flow có IP, protocol, bytes và nhãn Normal/Attack; dùng cho lọc chi tiết và drill-through.",
  },
  {
    object: "mart.mv_flow_hourly",
    kind: "MATERIALIZED VIEW · session × ngày × giờ × protocol × service × category",
    source: "fact_connection + fact_traffic_volume + fact_security_event",
    use: "Đã cộng flows, attacks và bytes theo giờ; dùng cho KPI, xu hướng thời gian và biểu đồ protocol.",
  },
  {
    object: "mart.mv_flow_minute",
    kind: "MATERIALIZED VIEW · session × phút",
    source: "fact_connection + fact_traffic_volume + fact_security_event",
    use: "Lưu flows, bytes, attacks và z-score theo phút để xem các đỉnh traffic bất thường.",
  },
  {
    object: "mart.mv_behavior_profile",
    kind: "MATERIALIZED VIEW · attack category",
    source: "fact_connection + fact_traffic_volume + dimensions",
    use: "Tính median/P95 và protocol/service phổ biến trước; dashboard không phải quét lại toàn bộ flow cho mỗi lần mở.",
  },
  {
    object: "mart.mv_olap_cube",
    kind: "MATERIALIZED VIEW · session × ngày × giờ × protocol × service × category × severity",
    source: "connection + traffic_volume + security_event + dimensions",
    use: "Cung cấp measures ở grain đa chiều cho roll-up, drill-down, slice, dice và pivot.",
  },
  {
    object: "mart.mv_attack_peak_hours",
    kind: "MATERIALIZED VIEW · session × giờ × attack category",
    source: "fact_security_event + fact_connection + fact_traffic_volume",
    use: "Tổng hợp giờ cao điểm, số attacker/victim và bytes cho phân tích thời điểm tấn công.",
  },
  {
    object: "mart.mv_incidents",
    kind: "MATERIALIZED VIEW · session × cửa sổ 5 phút × source × destination × category",
    source: "fact_security_event + fact_connection + fact_traffic_volume + dimensions",
    use: "Gom nhiều flow tấn công thành incident có first/last seen, số cổng và khuyến nghị xử lý.",
  },
  {
    object: "mart.mv_system_attack_profile",
    kind: "MATERIALIZED VIEW · destination host",
    source: "fact_security_event + fact_connection + fact_traffic_volume + host/service/category",
    use: "Tạo hồ sơ host bị nhắm: tổng attack flows, attacker, loại tấn công chính và giờ cao điểm.",
  },
  {
    object: "mart.v_temporal_tcn_alert_queue",
    kind: "VIEW · flow × model version",
    source: "fact_temporal_detection + fact_connection + fact_security_event",
    use: "Ghép score TCN với thời gian, IP và nhãn thật để hiển thị alert và đối chiếu kết quả.",
  },
  {
    object: "mart.v_temporal_tcn_evaluation",
    kind: "VIEW · model version × sequence length × threshold",
    source: "fact_temporal_detection + fact_connection + fact_security_event",
    use: "Tính scored/alerts, TP/FP/TN/FN, precision, recall và FPR từ score đã lưu trong DW.",
  },
];

export const MART_ROLLUP_SQL = `SELECT capture_session,
       full_date,
       hour,
       sum(flows) AS flows,
       sum(flows) FILTER (WHERE is_attack) AS attacks,
       sum(bytes) AS bytes
FROM mart.mv_flow_hourly
GROUP BY capture_session, full_date, hour
ORDER BY capture_session, full_date, hour;`;

export const CLEANING_ROWS = [
  ["Không có header", "Có 49 tên cột chuẩn (ct_src_ltm)"],
  ["0x000b ở cột cổng", "11 (số nguyên thập phân)"],
  ["Cổng '-' hoặc ngoài dải", "-1 và gắn cờ dq_flags"],
  ['" Fuzzers "', "Fuzzers (strip khoảng trắng)"],
  ["Backdoor, Backdoors", "Backdoors (thống nhất số nhiều)"],
  ["Cờ HTTP/FTP trống", "0 và gắn cờ dq_flags"],
  ['service = "-"', "none"],
  ["Dòng trùng 100%", "Giữ lại, đánh dấu is_duplicate = true"],
];

export const ANALYSIS_DOMAINS = [
  {
    code: "Mục A",
    route: "/attack",
    title: "Attack Analysis",
    question: "Bị tấn công loại gì, chiếm bao nhiêu?",
    desc: "So sánh lưu lượng bình thường với tấn công, phân bố 9 loại (chuyển đổi giữa số luồng và dung lượng).",
    tables: "security_event, attack_category",
  },
  {
    code: "Mục B",
    route: "/temporal",
    title: "Temporal Analysis",
    question: "Tấn công diễn ra khi nào?",
    desc: "Độ phủ hai đợt dữ liệu (UTC), xu hướng theo giờ có đánh dấu đỉnh bất thường, heatmap ngày × giờ và giờ cao điểm.",
    tables: "connection, date, time",
  },
  {
    code: "Mục C",
    route: "/network",
    title: "Network Traffic Analysis",
    question: "Tấn công đi qua đâu?",
    desc: "Tỷ lệ tấn công theo giao thức (thanh chồng) và xếp hạng Top 15 destination port bị nhắm nhiều nhất.",
    tables: "connection, protocol",
  },
  {
    code: "Mục D",
    route: "/hosts",
    title: "Source & Destination Analysis",
    question: "Ai tấn công, máy nào bị nhắm?",
    desc: "Xếp hạng Top 10 source IP và destination IP. Bấm vào bất kỳ IP nào để lọc toàn bộ dashboard theo IP đó.",
    tables: "security_event, host",
  },
  {
    code: "Mục E",
    route: "/behavior",
    title: "Behavior Analysis",
    question: "Mỗi loại tấn công trông ra sao?",
    desc: "Đặc trưng lưu lượng bằng trung vị & p95 (so với Normal) và các phút có traffic cao bất thường (> mean + 3σ).",
    tables: "traffic_volume, security_event",
  },
];

export const SQL_EXPLANATIONS = [
  {
    id: "A",
    route: "/attack",
    title: "A. Attack Analysis — Phân bố Normal vs Attack & 9 loại tấn công",
    source: "mart.mv_flow_hourly / mart.v_flow",
    question: "Hệ thống bị tấn công loại gì, chiếm bao nhiêu % theo số luồng và dung lượng?",
    why: "Dùng COALESCE(a.attack_cat, 'Normal') vì luồng bình thường không có dòng trong fact_security_event. Cộng cả flows và bytes giúp phát hiện nhóm ít luồng nhưng tốn băng thông.",
    sql: `SELECT attack_cat,
       is_attack,
       sum(flows) AS flows,
       sum(bytes) AS bytes
FROM mart.mv_flow_hourly
GROUP BY attack_cat, is_attack
ORDER BY flows DESC;`,
  },
  {
    id: "B",
    route: "/temporal",
    title: "B. Temporal Analysis — Độ phủ thời gian & giờ cao điểm",
    source: "mart.mv_flow_hourly",
    question: "Tấn công xảy ra khi nào? Đợt 1 và Đợt 2 có khung giờ cao điểm nào?",
    why: "Tách riêng capture_session để không nối liền khoảng trống gần 26 ngày giữa 2 đợt. Dùng FILTER (WHERE is_attack) tính đồng thời số lượng và tỷ lệ % tấn công trong 1 lần quét.",
    sql: `SELECT capture_session,
       full_date,
       hour,
       sum(flows) AS flows,
       sum(flows) FILTER (WHERE is_attack) AS attacks,
       round(100.0 * sum(flows) FILTER (WHERE is_attack) / nullif(sum(flows), 0), 2) AS attack_pct
FROM mart.mv_flow_hourly
GROUP BY capture_session, full_date, hour
ORDER BY capture_session, full_date, hour;`,
  },
  {
    id: "C",
    route: "/network",
    title: "C. Network Traffic — Giao thức & Top 15 Destination Port bị tấn công",
    source: "mart.mv_flow_hourly / mart.mv_dst_port_attacks / mart.v_flow",
    question: "Tấn công đi qua giao thức và cổng đích nào nhiều nhất?",
    why: "Loại dst_port <= 0 (-1 là cổng không xác định/ICMP/ARP, 0 là placeholder) vì không đại diện cho dịch vụ mục tiêu cụ thể.",
    sql: `SELECT dst_port,
       proto,
       count(*) AS attacks,
       count(DISTINCT attack_cat) AS types
FROM mart.v_flow
WHERE is_attack AND dst_port > 0
GROUP BY dst_port, proto
ORDER BY attacks DESC
LIMIT 15;`,
  },
  {
    id: "D",
    route: "/hosts",
    title: "D. Source & Destination — Xếp hạng IP tấn công & bị nhắm",
    source: "mart.mv_host_attacks / mart.v_flow",
    question: "IP nào tấn công nhiều nhất, IP đích nào chịu nhiều luồng/bytes tấn công nhất?",
    why: "COUNT(DISTINCT dst_ip) đo độ lan rộng của một nguồn; COUNT(DISTINCT attack_cat) đo mức độ đa dạng chiến thuật tấn công.",
    sql: `SELECT src_ip,
       count(*) AS attacks,
       count(DISTINCT dst_ip) AS targets,
       count(DISTINCT attack_cat) AS types
FROM mart.v_flow
WHERE is_attack
GROUP BY src_ip
ORDER BY attacks DESC
LIMIT 10;`,
  },
  {
    id: "E1",
    route: "/behavior",
    title: "E1. Behavior Profile — Trung vị (Median) & P95 theo loại tấn công",
    source: "mart.mv_behavior_profile",
    question: "Mỗi loại tấn công có đặc trưng thời lượng, dung lượng và số gói khác Normal thế nào?",
    why: "Lưu lượng mạng lệch phải rất mạnh (outliers tới hàng chục MB), nên dùng percentile_cont(0.5) và percentile_cont(0.95) chính xác hơn trung bình cộng (AVG). Luôn giữ dòng Normal làm mốc.",
    sql: `SELECT attack_cat,
       count(*) AS flows,
       percentile_cont(0.5)  WITHIN GROUP (ORDER BY duration_s) AS dur_median,
       percentile_cont(0.5)  WITHIN GROUP (ORDER BY bytes)      AS bytes_median,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY bytes)      AS bytes_p95,
       percentile_cont(0.5)  WITHIN GROUP (ORDER BY pkts)       AS pkts_median,
       sum(sbytes)::numeric / NULLIF(sum(dbytes), 0)            AS src_dst_ratio,
       mode() WITHIN GROUP (ORDER BY proto)                     AS top_proto,
       mode() WITHIN GROUP (ORDER BY service)                   AS top_service
FROM mart.v_flow
GROUP BY attack_cat;`,
  },
  {
    id: "E2",
    route: "/behavior",
    title: "E2. Traffic Spike Detection — Phát hiện phút bất thường (> mean + 3σ)",
    source: "mart.mv_flow_minute",
    question: "Khoảng thời gian nào có số luồng hoặc dung lượng tăng đột biến?",
    why: "Tính z-score riêng trong từng capture_session bằng Window Function OVER (PARTITION BY capture_session) để không bị sai lệch bởi quy mô khác nhau giữa 2 đợt. Traffic cao chưa chắc là tấn công nên phải hiện kèm cột attacks.",
    sql: `WITH m AS (
  SELECT capture_session, date_trunc('minute', start_ts AT TIME ZONE 'UTC') AS minute,
         count(*) AS flows, sum(bytes) AS bytes,
         count(*) FILTER (WHERE is_attack) AS attacks
  FROM mart.v_flow GROUP BY 1, 2
), s AS (
  SELECT *, avg(flows) OVER w AS af, stddev_samp(flows) OVER w AS sf,
         avg(bytes) OVER w AS ab, stddev_samp(bytes) OVER w AS sb
  FROM m WINDOW w AS (PARTITION BY capture_session)
)
SELECT capture_session, minute, flows, bytes, attacks,
       round(((flows - af) / NULLIF(sf, 0))::numeric, 2) AS z_flows,
       round(((bytes - ab) / NULLIF(sb, 0))::numeric, 2) AS z_bytes
FROM s
WHERE flows > af + 3*sf OR bytes > ab + 3*sb
ORDER BY minute;`,
  },
  {
    id: "F",
    route: "/olap-main",
    title: "F. OLAP — ROLLUP, Drill-down, Slice, Dice & Pivot",
    source: "mart.mv_olap_cube",
    question: "Làm sao gộp/khoan sâu dữ liệu đa chiều và xem subtotal/grand total?",
    why: "GROUP BY ROLLUP sinh đồng thời dòng chi tiết giờ, tổng con theo ngày, theo đợt và tổng toàn bộ trong 1 truy vấn. Hàm GROUPING() giúp phân biệt rõ NULL do gộp tổng với NULL dữ liệu.",
    sql: `-- ROLLUP (Giờ -> Ngày -> Đợt -> Grand Total)
SELECT CASE
         WHEN GROUPING(capture_session) = 1 THEN 'GRAND_TOTAL'
         WHEN GROUPING(full_date) = 1 THEN 'SESSION_SUBTOTAL'
         WHEN GROUPING(hour_utc) = 1 THEN 'DATE_SUBTOTAL'
         ELSE 'HOUR_DETAIL'
       END AS rollup_level,
       capture_session, full_date, hour_utc,
       sum(flow_count) AS total_flows,
       sum(attack_flows) AS attack_flows
FROM mart.mv_olap_cube
GROUP BY ROLLUP (capture_session, full_date, hour_utc);

-- SLICE (cắt 1 chiều): WHERE severity = 4
-- DICE  (nhiều chiều): WHERE capture_session IN (1,2) AND proto IN ('tcp','udp') AND severity >= 3`,
  },
  {
    id: "W",
    route: "/olap",
    title: "Analytical SQL — Window Functions (ROW_NUMBER, LAG, NTILE, Pareto)",
    source: "mart.mv_olap_cube / mart.mv_multi_stage_attackers",
    question: "Tấn công tăng/giảm bao nhiêu % so với giờ trước? Nhóm IP nào gây ra 80% sự cố?",
    why: "LAG() đối chiếu giờ trước; AVG() OVER (ROWS 2 PRECEDING) làm mượt xu hướng 3 giờ; SUM() OVER cộng dồn Pareto 80/20; NTILE(4) chia 4 nhóm rủi ro host đích.",
    sql: `-- Tăng trưởng giờ trước & trung bình trượt 3 giờ
SELECT capture_session, full_date, hour_utc, attack_flows,
       LAG(attack_flows) OVER w AS prev_hour,
       AVG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc
                               ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) AS moving_avg_3h,
       SUM(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc) AS cumulative
FROM hourly
WINDOW w AS (PARTITION BY capture_session ORDER BY full_date, hour_utc);`,
  },
];
