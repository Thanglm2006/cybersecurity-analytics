-- ============================================================================
-- Dashboard v2 shared views & materialized views (per docs/DASHBOARD_CHINH.md)
-- ============================================================================
SET max_parallel_workers_per_gather = 0;

DROP MATERIALIZED VIEW IF EXISTS
  mart.mv_behavior_profile,
  mart.mv_flow_minute,
  mart.mv_flow_hourly,
  mart.mv_dst_port_attacks,
  mart.mv_host_attacks
CASCADE;

DROP VIEW IF EXISTS mart.v_flow CASCADE;

-- 1. Shared logical view matching docs/DASHBOARD_CHINH.md Section 2
CREATE OR REPLACE VIEW mart.v_flow AS
SELECT c.flow_id,
       c.start_ts,
       c.end_ts,
       d.capture_session,
       d.full_date,
       t.hour,
       host(hs.ip) AS src_ip,
       hs.ip AS src_inet,
       host(hd.ip) AS dst_ip,
       hd.ip AS dst_inet,
       c.dst_port,
       p.proto,
       sv.service,
       st.state,
       c.duration_s,
       coalesce(v.sbytes, 0)::bigint AS sbytes,
       coalesce(v.dbytes, 0)::bigint AS dbytes,
       (coalesce(v.sbytes, 0) + coalesce(v.dbytes, 0))::bigint AS bytes,
       (coalesce(v.spkts, 0) + coalesce(v.dpkts, 0))::bigint AS pkts,
       coalesce(a.attack_cat, 'Normal') AS attack_cat,
       coalesce(a.severity, 0)::smallint AS severity,
       (e.flow_id IS NOT NULL) AS is_attack
FROM dw.fact_connection c
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_time t ON t.time_key = c.time_key
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.dim_protocol p ON p.protocol_key = c.protocol_key
JOIN dw.dim_service sv ON sv.service_key = c.service_key
JOIN dw.dim_state st ON st.state_key = c.state_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
LEFT JOIN dw.fact_security_event e ON e.flow_id = c.flow_id
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key;

-- 2. Hourly cube materialized view for fast sub-20ms Sections A, B, C, F queries
CREATE MATERIALIZED VIEW mart.mv_flow_hourly AS
SELECT d.capture_session,
       d.full_date,
       t.hour,
       p.proto,
       sv.service,
       coalesce(a.attack_cat, 'Normal') AS attack_cat,
       (e.flow_id IS NOT NULL) AS is_attack,
       count(*)::bigint AS flows,
       coalesce(sum(v.sbytes), 0)::bigint AS sbytes,
       coalesce(sum(v.dbytes), 0)::bigint AS dbytes,
       coalesce(sum(coalesce(v.sbytes, 0) + coalesce(v.dbytes, 0)), 0)::bigint AS bytes,
       coalesce(sum(coalesce(v.spkts, 0) + coalesce(v.dpkts, 0)), 0)::bigint AS pkts,
       min(c.start_ts) AS min_ts,
       max(c.start_ts) AS max_ts
FROM dw.fact_connection c
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_time t ON t.time_key = c.time_key
JOIN dw.dim_protocol p ON p.protocol_key = c.protocol_key
JOIN dw.dim_service sv ON sv.service_key = c.service_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
LEFT JOIN dw.fact_security_event e ON e.flow_id = c.flow_id
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
GROUP BY d.capture_session,
         d.full_date,
         t.hour,
         p.proto,
         sv.service,
         coalesce(a.attack_cat, 'Normal'),
         (e.flow_id IS NOT NULL);

CREATE INDEX IF NOT EXISTS ix_mv_flow_hourly_time ON mart.mv_flow_hourly (capture_session, full_date, hour);
CREATE INDEX IF NOT EXISTS ix_mv_flow_hourly_dims ON mart.mv_flow_hourly (attack_cat, proto, service);

-- 3. Per-minute anomaly detection (mean + 3 * stddev within each capture_session)
CREATE MATERIALIZED VIEW mart.mv_flow_minute AS
WITH m AS (
  SELECT d.capture_session,
         date_trunc('minute', c.start_ts AT TIME ZONE 'UTC') AS minute,
         d.full_date,
         t.hour,
         count(*)::bigint AS flows,
         coalesce(sum(coalesce(v.sbytes, 0) + coalesce(v.dbytes, 0)), 0)::bigint AS bytes,
         count(e.flow_id)::bigint AS attacks
  FROM dw.fact_connection c
  JOIN dw.dim_date d ON d.date_key = c.date_key
  JOIN dw.dim_time t ON t.time_key = c.time_key
  JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
  LEFT JOIN dw.fact_security_event e ON e.flow_id = c.flow_id
  GROUP BY d.capture_session, date_trunc('minute', c.start_ts AT TIME ZONE 'UTC'), d.full_date, t.hour
),
s AS (
  SELECT m.*,
         avg(m.flows) OVER w AS af,
         stddev_samp(m.flows) OVER w AS sf,
         avg(m.bytes) OVER w AS ab,
         stddev_samp(m.bytes) OVER w AS sb
  FROM m
  WINDOW w AS (PARTITION BY m.capture_session)
)
SELECT capture_session,
       minute,
       full_date,
       hour,
       flows,
       bytes,
       attacks,
       round(((flows - af) / nullif(sf, 0))::numeric, 2)::double precision AS z_flows,
       round(((bytes - ab) / nullif(sb, 0))::numeric, 2)::double precision AS z_bytes,
       (flows > af + 3 * coalesce(sf, 0) OR bytes > ab + 3 * coalesce(sb, 0)) AS is_anomaly
FROM s
ORDER BY minute;

CREATE INDEX IF NOT EXISTS ix_mv_flow_minute_session ON mart.mv_flow_minute (capture_session, full_date, hour);
CREATE INDEX IF NOT EXISTS ix_mv_flow_minute_anom ON mart.mv_flow_minute (is_anomaly, minute DESC);

-- 4. Behavior profile per attack_cat (including Normal) using median & p95
CREATE MATERIALIZED VIEW mart.mv_behavior_profile AS
WITH base AS (
  SELECT coalesce(a.attack_cat, 'Normal') AS attack_cat,
         coalesce(c.duration_s, 0)::double precision AS duration_s,
         coalesce(v.sbytes, 0)::bigint AS sbytes,
         coalesce(v.dbytes, 0)::bigint AS dbytes,
         (coalesce(v.sbytes, 0) + coalesce(v.dbytes, 0))::bigint AS bytes,
         (coalesce(v.spkts, 0) + coalesce(v.dpkts, 0))::bigint AS pkts,
         p.proto,
         sv.service
  FROM dw.fact_connection c
  JOIN dw.dim_protocol p ON p.protocol_key = c.protocol_key
  JOIN dw.dim_service sv ON sv.service_key = c.service_key
  JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
  LEFT JOIN dw.fact_security_event e ON e.flow_id = c.flow_id
  LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
)
SELECT attack_cat,
       count(*)::bigint AS flows,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_s))::numeric, 4)::double precision AS dur_median,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY bytes))::numeric, 1)::double precision AS bytes_median,
       round((percentile_cont(0.95) WITHIN GROUP (ORDER BY bytes))::numeric, 1)::double precision AS bytes_p95,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY pkts))::numeric, 1)::double precision AS pkts_median,
       round((sum(sbytes)::numeric / nullif(sum(dbytes), 0)), 2)::double precision AS src_dst_ratio,
       mode() WITHIN GROUP (ORDER BY proto) AS top_proto,
       mode() WITHIN GROUP (ORDER BY service) AS top_service
FROM base
GROUP BY attack_cat
ORDER BY flows DESC;

-- 5. Fast destination port attacks (excluding -1 and 0 per spec)
CREATE MATERIALIZED VIEW mart.mv_dst_port_attacks AS
SELECT d.capture_session,
       c.dst_port,
       p.proto,
       count(*)::bigint AS attacks,
       count(DISTINCT e.attack_key)::int AS types
FROM dw.fact_security_event e
JOIN dw.fact_connection c ON c.flow_id = e.flow_id
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_protocol p ON p.protocol_key = c.protocol_key
WHERE c.dst_port > 0
GROUP BY d.capture_session, c.dst_port, p.proto;

-- 6. Fast host attack summary for unfiltered Section D loads
CREATE MATERIALIZED VIEW mart.mv_host_attacks AS
SELECT d.capture_session,
       host(hs.ip) AS src_ip,
       host(hd.ip) AS dst_ip,
       a.attack_cat,
       count(*)::bigint AS attacks,
       coalesce(sum(coalesce(v.sbytes, 0) + coalesce(v.dbytes, 0)), 0)::bigint AS attack_bytes
FROM dw.fact_security_event e
JOIN dw.fact_connection c ON c.flow_id = e.flow_id
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_host hs ON hs.host_key = e.src_host_key
JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
JOIN dw.fact_traffic_volume v ON v.flow_id = e.flow_id
GROUP BY d.capture_session, hs.ip, hd.ip, a.attack_cat;
