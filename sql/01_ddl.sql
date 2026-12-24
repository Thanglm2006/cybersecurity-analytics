CREATE SCHEMA IF NOT EXISTS stg;
CREATE SCHEMA IF NOT EXISTS dw;
CREATE SCHEMA IF NOT EXISTS mart;

DROP TABLE IF EXISTS dw.fact_detection CASCADE;
DROP TABLE IF EXISTS dw.dim_model CASCADE;

CREATE TABLE IF NOT EXISTS stg.flow_clean (
  flow_id bigint PRIMARY KEY,
  srcip text NOT NULL,
  sport int NOT NULL,
  dstip text NOT NULL,
  dsport int NOT NULL,
  proto text NOT NULL,
  state text NOT NULL,
  dur double precision,
  sbytes bigint,
  dbytes bigint,
  sttl int,
  dttl int,
  sloss int,
  dloss int,
  service text,
  sload double precision,
  dload double precision,
  spkts int,
  dpkts int,
  swin int,
  dwin int,
  stcpb bigint,
  dtcpb bigint,
  smeansz int,
  dmeansz int,
  trans_depth int,
  res_bdy_len bigint,
  sjit double precision,
  djit double precision,
  stime timestamptz NOT NULL,
  ltime timestamptz,
  sintpkt double precision,
  dintpkt double precision,
  tcprtt double precision,
  synack double precision,
  ackdat double precision,
  is_sm_ips_ports int,
  ct_state_ttl int,
  ct_flw_http_mthd int,
  is_ftp_login int,
  ct_ftp_cmd int,
  ct_srv_src int,
  ct_srv_dst int,
  ct_dst_ltm int,
  ct_src_ltm int,
  ct_src_dport_ltm int,
  ct_dst_sport_ltm int,
  ct_dst_src_ltm int,
  attack_cat text,
  label int NOT NULL,
  capture_session smallint NOT NULL,
  is_duplicate boolean NOT NULL,
  dq_flags int NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.dim_date (
  date_key int PRIMARY KEY,
  full_date date NOT NULL UNIQUE,
  capture_session smallint NOT NULL CHECK (capture_session IN (1, 2))
);

CREATE TABLE IF NOT EXISTS dw.dim_time (
  time_key int PRIMARY KEY,
  hour smallint NOT NULL CHECK (hour BETWEEN 0 AND 23),
  minute smallint NOT NULL CHECK (minute BETWEEN 0 AND 59),
  UNIQUE (hour, minute)
);

CREATE TABLE IF NOT EXISTS dw.dim_host (
  host_key serial PRIMARY KEY,
  ip inet UNIQUE NOT NULL,
  is_private boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.dim_protocol (
  protocol_key serial PRIMARY KEY,
  proto text UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.dim_service (
  service_key serial PRIMARY KEY,
  service text UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.dim_state (
  state_key serial PRIMARY KEY,
  state text UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.dim_attack_category (
  attack_key smallint PRIMARY KEY,
  attack_cat text UNIQUE NOT NULL,
  tactic text,
  severity smallint NOT NULL CHECK (severity BETWEEN 1 AND 4)
);

CREATE TABLE IF NOT EXISTS dw.ref_attack_event (
  attack_cat text NOT NULL,
  subcategory text,
  number_of_events bigint NOT NULL CHECK (number_of_events >= 0)
);

CREATE TABLE IF NOT EXISTS dw.fact_connection (
  flow_id bigint PRIMARY KEY REFERENCES stg.flow_clean(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  time_key int NOT NULL REFERENCES dw.dim_time(time_key),
  start_ts timestamptz NOT NULL,
  end_ts timestamptz,
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  src_port int NOT NULL CHECK (src_port BETWEEN -1 AND 65535),
  dst_port int NOT NULL CHECK (dst_port BETWEEN -1 AND 65535),
  protocol_key int NOT NULL REFERENCES dw.dim_protocol(protocol_key),
  service_key int NOT NULL REFERENCES dw.dim_service(service_key),
  state_key int NOT NULL REFERENCES dw.dim_state(state_key),
  duration_s double precision,
  is_duplicate boolean NOT NULL,
  dq_flags int NOT NULL
);

CREATE TABLE IF NOT EXISTS dw.fact_traffic_volume (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  sbytes bigint, dbytes bigint, spkts int, dpkts int,
  sload double precision, dload double precision,
  sloss int, dloss int, smeansz int, dmeansz int
);

CREATE TABLE IF NOT EXISTS dw.fact_transport_behavior (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  sttl int, dttl int, swin int, dwin int, stcpb bigint, dtcpb bigint,
  tcprtt double precision, synack double precision, ackdat double precision,
  sjit double precision, djit double precision,
  sintpkt double precision, dintpkt double precision
);

CREATE TABLE IF NOT EXISTS dw.fact_app_activity (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  trans_depth int, res_bdy_len bigint, ct_flw_http_mthd int,
  is_ftp_login int, ct_ftp_cmd int
);

CREATE TABLE IF NOT EXISTS dw.fact_threat_context (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  is_sm_ips_ports boolean, ct_state_ttl int, ct_srv_src int, ct_srv_dst int,
  ct_dst_ltm int, ct_src_ltm int, ct_src_dport_ltm int,
  ct_dst_sport_ltm int, ct_dst_src_ltm int
);

CREATE TABLE IF NOT EXISTS dw.fact_security_event (
  flow_id bigint PRIMARY KEY REFERENCES dw.fact_connection(flow_id),
  date_key int NOT NULL REFERENCES dw.dim_date(date_key),
  time_key int NOT NULL REFERENCES dw.dim_time(time_key),
  src_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  dst_host_key int NOT NULL REFERENCES dw.dim_host(host_key),
  attack_key smallint NOT NULL REFERENCES dw.dim_attack_category(attack_key)
);

CREATE TABLE IF NOT EXISTS dw.fact_temporal_detection (
  flow_id bigint NOT NULL REFERENCES dw.fact_connection(flow_id),
  model_version text NOT NULL,
  scored_at timestamptz NOT NULL DEFAULT now(),
  sequence_length int NOT NULL CHECK (sequence_length > 0),
  attack_probability double precision NOT NULL CHECK (attack_probability BETWEEN 0 AND 1),
  decision_threshold double precision NOT NULL CHECK (decision_threshold BETWEEN 0 AND 1),
  predicted_label boolean NOT NULL,
  predicted_attack_key smallint REFERENCES dw.dim_attack_category(attack_key),
  category_confidence double precision CHECK (category_confidence BETWEEN 0 AND 1),
  PRIMARY KEY (flow_id, model_version)
);

CREATE INDEX IF NOT EXISTS ix_fact_connection_start_ts ON dw.fact_connection (start_ts);
CREATE INDEX IF NOT EXISTS ix_fact_connection_src_ts ON dw.fact_connection (src_host_key, start_ts);
CREATE INDEX IF NOT EXISTS ix_fact_connection_dst_ts ON dw.fact_connection (dst_host_key, start_ts);
CREATE INDEX IF NOT EXISTS ix_fact_security_event_category ON dw.fact_security_event (attack_key, date_key);
CREATE INDEX IF NOT EXISTS ix_fact_temporal_detection_alert ON dw.fact_temporal_detection (model_version, predicted_label);
