# Thiết kế schema Data Warehouse (PostgreSQL)

## 1. Ý tưởng: một kết nối, nhiều góc nhìn nghiệp vụ

Thay vì một bảng "network flow" 49 cột, mỗi nhóm nghiệp vụ có một fact riêng. Tất cả nối với nhau bằng `flow_id`.

| Fact | Câu hỏi nghiệp vụ | Grain (1 dòng là) | Số dòng |
|---|---|---|---|
| `fact_connection` | Ai kết nối tới ai, khi nào, qua dịch vụ gì? | 1 luồng | ~2,54 triệu |
| `fact_traffic_volume` | Truyền bao nhiêu? Có dấu hiệu DoS, rò rỉ dữ liệu? | 1 luồng | ~2,54 triệu |
| `fact_transport_behavior` | TCP/IP có hành xử bất thường? | 1 luồng | ~2,54 triệu |
| `fact_app_activity` | Phiên HTTP/FTP làm gì? | 1 luồng HTTP/FTP | Một phần |
| `fact_threat_context` | Có lặp lại kiểu quét, dò, dồn dập? | 1 luồng | ~2,54 triệu |
| `fact_security_event` | Sự cố tấn công đã xác nhận (nhãn thật) | 1 luồng tấn công | 321.283 |
| `fact_detection` | Mô hình cảnh báo gì? | 1 luồng × 1 mô hình | Tuỳ lần chạy |

```mermaid
flowchart TB
  subgraph DIM["Dimension dùng chung"]
    D1[dim_date] ~~~ D2[dim_time] ~~~ D3[dim_host] ~~~ D4[dim_protocol] ~~~ D5[dim_service] ~~~ D6[dim_state]
  end
  DIM --> FC[fact_connection]
  FC ---|flow_id| FV[fact_traffic_volume]
  FC ---|flow_id| FT[fact_transport_behavior]
  FC ---|flow_id| FA[fact_app_activity]
  FC ---|flow_id| FX[fact_threat_context]
  FC ---|flow_id| FS[fact_security_event]
  FC ---|flow_id| FD[fact_detection]
  AC[dim_attack_category] --> FS
  AC --> FD
  M[dim_model] --> FD
```

Quyết định thiết kế:

- Mỗi fact luồng đều mang `date_key`, `src_host_key`, `dst_host_key`, nên truy vấn theo ngày hoặc theo máy không phải join qua fact khác.
- `label` và `attack_cat` **chỉ nằm ở `fact_security_event`**. Dữ liệu quan sát và kết luận tách rời, giảm nguy cơ rò rỉ nhãn khi huấn luyện.
- Luồng bình thường không có dòng trong `fact_security_event`.
- `UNSW-NB15_LIST_EVENTS.csv` chỉ chứa số lượng theo nhóm và phân nhóm, **không có khoá nối tới từng luồng**. Vì vậy nó là bảng tham chiếu `ref_attack_event`, dùng để đối soát, không gán subcategory cho flow.

## 2. DDL: dimension

```sql
CREATE SCHEMA IF NOT EXISTS stg;
CREATE SCHEMA IF NOT EXISTS dw;
CREATE SCHEMA IF NOT EXISTS mart;

CREATE TABLE dw.dim_date (
  date_key int PRIMARY KEY,          -- yyyymmdd (UTC)
  full_date date NOT NULL,
  capture_session smallint NOT NULL  -- 1: 22-23/01, 2: 17-18/02
);
CREATE TABLE dw.dim_time (
  time_key int PRIMARY KEY,          -- hhmm
  hour smallint, minute smallint
);
CREATE TABLE dw.dim_host (
  host_key serial PRIMARY KEY,
  ip inet UNIQUE NOT NULL,
  is_private boolean
);
CREATE TABLE dw.dim_protocol (protocol_key serial PRIMARY KEY, proto text UNIQUE NOT NULL);
CREATE TABLE dw.dim_service  (service_key  serial PRIMARY KEY, service text UNIQUE NOT NULL);
CREATE TABLE dw.dim_state    (state_key    serial PRIMARY KEY, state text UNIQUE NOT NULL);

CREATE TABLE dw.dim_attack_category (
  attack_key smallint PRIMARY KEY,
  attack_cat text UNIQUE NOT NULL,
  tactic text,                       -- ánh xạ gần đúng, do nhóm đề xuất
  severity smallint NOT NULL         -- 1 thấp .. 4 nghiêm trọng
);
INSERT INTO dw.dim_attack_category VALUES
 (1,'Reconnaissance','Reconnaissance',1),
 (2,'Analysis','Reconnaissance',1),
 (3,'Fuzzers','Reconnaissance / Initial Access',2),
 (4,'Generic','Credential Access',2),
 (5,'DoS','Impact',3),
 (6,'Exploits','Initial Access / Execution',3),
 (7,'Shellcode','Execution',4),
 (8,'Backdoors','Persistence',4),
 (9,'Worms','Lateral Movement',4),
 (99,'Unknown',NULL,2);

CREATE TABLE dw.dim_model (
  model_key serial PRIMARY KEY,
  name text, version text, task text,  -- binary | multiclass | anomaly
  trained_at timestamptz,
  threshold double precision
);
CREATE TABLE dw.ref_attack_event (
  attack_cat text, subcategory text, number_of_events bigint
);
```

`tactic` mượn tên tactic của MITRE ATT&CK để dễ trình bày. Đây không phải ánh xạ chính thức của bộ dữ liệu; `severity` cũng là giả định, có thể điều chỉnh.

## 3. DDL: fact

Cổng được giữ trực tiếp trong fact (`-1` là không xác định).

```sql
CREATE TABLE dw.fact_connection (
  flow_id bigint PRIMARY KEY,
  date_key int REFERENCES dw.dim_date,
  time_key int REFERENCES dw.dim_time,
  start_ts timestamptz NOT NULL,
  end_ts timestamptz,
  src_host_key int REFERENCES dw.dim_host,
  dst_host_key int REFERENCES dw.dim_host,
  src_port int, dst_port int,
  protocol_key int REFERENCES dw.dim_protocol,
  service_key int REFERENCES dw.dim_service,
  state_key int REFERENCES dw.dim_state,
  duration_s double precision,
  is_duplicate boolean NOT NULL DEFAULT false,
  dq_flags int NOT NULL DEFAULT 0
);

CREATE TABLE dw.fact_traffic_volume (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection,
  date_key int, src_host_key int, dst_host_key int,
  sbytes bigint, dbytes bigint, spkts int, dpkts int,
  sload double precision, dload double precision,
  sloss int, dloss int, smeansz int, dmeansz int
);

CREATE TABLE dw.fact_transport_behavior (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection,
  date_key int, src_host_key int, dst_host_key int,
  sttl smallint, dttl smallint,
  swin int, dwin int, stcpb bigint, dtcpb bigint,
  tcprtt double precision, synack double precision, ackdat double precision,
  sjit double precision, djit double precision,
  sintpkt double precision, dintpkt double precision
);

CREATE TABLE dw.fact_app_activity (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection,
  date_key int, src_host_key int, dst_host_key int,
  trans_depth int, res_bdy_len bigint,
  ct_flw_http_mthd int, is_ftp_login smallint, ct_ftp_cmd int
);

CREATE TABLE dw.fact_threat_context (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection,
  date_key int, src_host_key int, dst_host_key int,
  is_sm_ips_ports boolean, ct_state_ttl int,
  ct_srv_src int, ct_srv_dst int, ct_dst_ltm int, ct_src_ltm int,
  ct_src_dport_ltm int, ct_dst_sport_ltm int, ct_dst_src_ltm int
);

CREATE TABLE dw.fact_security_event (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection,
  date_key int, time_key int, src_host_key int, dst_host_key int,
  attack_key smallint NOT NULL REFERENCES dw.dim_attack_category
);

CREATE TABLE dw.fact_detection (
  flow_id bigint REFERENCES dw.fact_connection,
  model_key int REFERENCES dw.dim_model,
  scored_at timestamptz DEFAULT now(),
  attack_score double precision,
  anomaly_score double precision,
  predicted_attack_key smallint REFERENCES dw.dim_attack_category,
  is_alert boolean,
  priority smallint,
  PRIMARY KEY (flow_id, model_key)
);

CREATE INDEX ON dw.fact_connection (start_ts);
CREATE INDEX ON dw.fact_connection (src_host_key, start_ts);
CREATE INDEX ON dw.fact_connection (dst_host_key, start_ts);
CREATE INDEX ON dw.fact_security_event (attack_key, date_key);
CREATE INDEX ON dw.fact_detection (model_key, is_alert);
```

## 4. Lưu ý khi truy vấn

- Join nhiều fact theo `flow_id` là quan hệ 1-1 (hoặc 1-0..1), không làm nhân dòng.
- `fact_detection` có nhiều dòng cho một flow, nên luôn lọc theo `model_key`.
- `fact_app_activity` và `fact_security_event` cần `LEFT JOIN`.
