-- Deep Security Analytics Mart (Materialized Views for sub-50ms dashboard queries)
SET max_parallel_workers_per_gather = 0;

DROP MATERIALIZED VIEW IF EXISTS
  mart.mv_system_hourly_attacks,
  mart.mv_system_attack_profile,
  mart.mv_attack_peak_hours,
  mart.mv_incidents,
  mart.mv_service_port_mismatch,
  mart.mv_protocol_profile,
  mart.mv_network_direction,
  mart.mv_multi_stage_attackers,
  mart.mv_mitre_tactics
CASCADE;

-- 1. MITRE ATT&CK Tactics coverage split by capture_session
CREATE MATERIALIZED VIEW mart.mv_mitre_tactics AS
SELECT d.capture_session,
       coalesce(a.tactic, 'Unmapped') AS tactic,
       a.attack_cat,
       a.severity,
       count(*)::int AS attack_flows,
       count(DISTINCT e.src_host_key)::int AS unique_attackers,
       count(DISTINCT e.dst_host_key)::int AS unique_victims,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes
FROM dw.fact_security_event e
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_attack_category a USING (attack_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
GROUP BY d.capture_session, a.tactic, a.attack_cat, a.severity;

-- 2. Multi-stage (Kill-Chain) attackers using >= 2 distinct MITRE tactics
CREATE MATERIALIZED VIEW mart.mv_multi_stage_attackers AS
SELECT host(hs.ip) AS src_ip,
       hs.ip AS src_inet,
       hs.is_private AS src_is_private,
       count(*)::int AS attack_flows,
       count(DISTINCT a.tactic)::int AS tactic_count,
       count(DISTINCT a.attack_key)::int AS category_count,
       count(DISTINCT e.dst_host_key)::int AS victim_count,
       max(a.severity)::int AS max_severity,
       array_agg(DISTINCT coalesce(a.tactic, 'Unmapped') ORDER BY coalesce(a.tactic, 'Unmapped')) AS tactics,
       array_agg(DISTINCT a.attack_cat ORDER BY a.attack_cat) AS categories,
       min(c.start_ts) AS first_seen,
       max(c.start_ts) AS last_seen,
       round((
         count(DISTINCT a.tactic) * 20
         + count(DISTINCT a.attack_key) * 10
         + max(a.severity) * 15
         + ln(greatest(count(*), 1)) * 6
       )::numeric, 1)::double precision AS risk_score
FROM dw.fact_security_event e
JOIN dw.fact_connection c USING (flow_id)
JOIN dw.dim_host hs ON hs.host_key = e.src_host_key
JOIN dw.dim_attack_category a USING (attack_key)
GROUP BY hs.ip, hs.is_private
ORDER BY risk_score DESC;

-- 3. Traffic direction posture (Ingress, East-West Lateral, Egress, External)
CREATE MATERIALIZED VIEW mart.mv_network_direction AS
SELECT d.capture_session,
       CASE
         WHEN NOT hs.is_private AND hd.is_private THEN 'Ingress (External -> Internal)'
         WHEN hs.is_private AND hd.is_private THEN 'East-West (Internal -> Internal)'
         WHEN hs.is_private AND NOT hd.is_private THEN 'Egress (Internal -> External)'
         ELSE 'External Transit (External -> External)'
       END AS direction,
       count(*)::int AS total_flows,
       count(e.flow_id)::int AS attack_flows,
       count(*) FILTER (WHERE a.severity = 4)::int AS critical_flows,
       count(*) FILTER (WHERE a.severity = 3)::int AS high_flows,
       coalesce(sum(v.sbytes), 0)::bigint AS total_sbytes,
       coalesce(sum(v.dbytes), 0)::bigint AS total_dbytes
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.fact_traffic_volume v USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
GROUP BY d.capture_session, direction;

-- 4. Protocol & service behavioral profile (Normal vs Attack comparison)
CREATE MATERIALIZED VIEW mart.mv_protocol_profile AS
SELECT d.capture_session,
       p.proto,
       sv.service,
       (e.flow_id IS NOT NULL)::int AS is_attack,
       count(*)::int AS flow_count,
       round(avg(coalesce(c.duration_s, 0))::numeric, 4)::double precision AS avg_duration_s,
       round(avg(coalesce(v.sbytes, 0))::numeric, 1)::double precision AS avg_sbytes,
       round(avg(coalesce(v.dbytes, 0))::numeric, 1)::double precision AS avg_dbytes,
       round(avg(coalesce(v.spkts + v.dpkts, 0))::numeric, 2)::double precision AS avg_packets,
       round(avg(coalesce(v.sloss + v.dloss, 0))::numeric, 3)::double precision AS avg_loss,
       round(avg(coalesce(v.sbytes, 0)::double precision / greatest(coalesce(v.dbytes, 0), 1))::numeric, 2)::double precision AS avg_byte_ratio
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_protocol p USING (protocol_key)
JOIN dw.dim_service sv USING (service_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id)
GROUP BY d.capture_session, p.proto, sv.service, (e.flow_id IS NOT NULL);

-- 5. Evasion detector: known application services running on non-standard ports
CREATE MATERIALIZED VIEW mart.mv_service_port_mismatch AS
SELECT d.capture_session,
       sv.service,
       c.dst_port,
       count(*)::int AS flow_count,
       count(e.flow_id)::int AS attack_flows,
       round((count(e.flow_id)::double precision / greatest(count(*), 1) * 100)::numeric, 2)::double precision AS attack_rate_pct,
       coalesce(max(a.severity), 0)::int AS max_severity
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_service sv USING (service_key)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
WHERE c.dst_port >= 0
  AND (
    (sv.service = 'http' AND c.dst_port NOT IN (80, 443, 8080, 8000, 8443))
    OR (sv.service = 'ssh' AND c.dst_port <> 22)
    OR (sv.service = 'ftp' AND c.dst_port NOT IN (20, 21))
    OR (sv.service = 'dns' AND c.dst_port <> 53)
    OR (sv.service = 'smtp' AND c.dst_port NOT IN (25, 465, 587))
    OR (sv.service = 'ssl' AND c.dst_port NOT IN (443, 8443, 993, 995))
    OR (sv.service = 'pop3' AND c.dst_port NOT IN (110, 995))
    OR (sv.service = 'snmp' AND c.dst_port NOT IN (161, 162))
  )
GROUP BY d.capture_session, sv.service, c.dst_port
HAVING count(*) >= 5;

-- 6. Correlated 5-minute Incidents (reduces alert fatigue per docs/04_PHAN_TICH_AN_NINH.md)
CREATE MATERIALIZED VIEW mart.mv_incidents AS
SELECT d.capture_session,
       date_trunc('hour', c.start_ts)
         + floor(extract(minute FROM c.start_ts) / 5) * interval '5 minutes' AS window_5m,
       host(hs.ip) AS src_ip,
       hs.ip AS src_inet,
       host(hd.ip) AS dst_ip,
       hd.ip AS dst_inet,
       a.attack_cat,
       a.tactic,
       a.severity,
       count(*)::int AS flow_count,
       count(DISTINCT c.dst_port)::int AS distinct_ports,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes,
       min(c.start_ts) AS first_seen,
       max(c.start_ts) AS last_seen,
       CASE a.severity
         WHEN 4 THEN 'Cô lập máy đích, điều tra ngay'
         WHEN 3 THEN 'Chặn nguồn, kiểm tra bản vá, giới hạn tốc độ'
         WHEN 2 THEN 'Theo dõi, rà soát cấu hình dịch vụ'
         ELSE 'Ghi nhận, đưa vào danh sách giám sát'
       END AS recommended_action
FROM dw.fact_security_event e
JOIN dw.fact_connection c ON c.flow_id = e.flow_id
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_host hs ON hs.host_key = e.src_host_key
JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
GROUP BY d.capture_session, window_5m, hs.ip, hd.ip, a.attack_cat, a.tactic, a.severity;

CREATE INDEX IF NOT EXISTS ix_mv_incidents_severity ON mart.mv_incidents (severity DESC, flow_count DESC);
CREATE INDEX IF NOT EXISTS ix_mv_incidents_session ON mart.mv_incidents (capture_session, window_5m DESC);
CREATE INDEX IF NOT EXISTS ix_mv_multi_stage_risk ON mart.mv_multi_stage_attackers (risk_score DESC);

-- 7. Peak attack timing: Hour of day (UTC 0..23) x Attack Category x Session
CREATE MATERIALIZED VIEW mart.mv_attack_peak_hours AS
SELECT d.capture_session,
       extract(hour FROM c.start_ts AT TIME ZONE 'UTC')::smallint AS hour_utc,
       a.attack_cat,
       a.severity,
       count(*)::int AS attack_flows,
       count(DISTINCT e.src_host_key)::int AS unique_attackers,
       count(DISTINCT e.dst_host_key)::int AS unique_victims,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes
FROM dw.fact_security_event e
JOIN dw.fact_connection c ON c.flow_id = e.flow_id
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
GROUP BY d.capture_session, hour_utc, a.attack_cat, a.severity;

-- 8. Per-system (destination host) hourly attack timeline by category
CREATE MATERIALIZED VIEW mart.mv_system_hourly_attacks AS
SELECT host(hd.ip) AS dst_ip,
       hd.ip AS dst_inet,
       d.capture_session,
       date_trunc('hour', c.start_ts AT TIME ZONE 'UTC') AS hour_bucket,
       extract(hour FROM c.start_ts AT TIME ZONE 'UTC')::smallint AS hour_utc,
       a.attack_cat,
       a.severity,
       count(*)::int AS attack_flows,
       count(DISTINCT e.src_host_key)::int AS unique_attackers,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes
FROM dw.fact_security_event e
JOIN dw.fact_connection c ON c.flow_id = e.flow_id
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
GROUP BY hd.ip, d.capture_session, hour_bucket, hour_utc, a.attack_cat, a.severity;

-- 9. Per-system summary profile: when each system is attacked most & what hits it
CREATE MATERIALIZED VIEW mart.mv_system_attack_profile AS
WITH base AS (
  SELECT hd.ip AS dst_inet,
         hd.is_private AS dst_is_private,
         count(*)::int AS attack_flows,
         count(DISTINCT e.src_host_key)::int AS unique_attackers,
         count(DISTINCT a.attack_key)::int AS attack_types,
         max(a.severity)::int AS max_severity,
         coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes,
         min(c.start_ts) AS first_seen,
         max(c.start_ts) AS last_seen
  FROM dw.fact_security_event e
  JOIN dw.fact_connection c ON c.flow_id = e.flow_id
  JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
  JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
  JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
  GROUP BY hd.ip, hd.is_private
),
peak_hr AS (
  SELECT DISTINCT ON (dst_inet)
         dst_inet,
         hour_utc AS peak_hour_utc,
         sum(attack_flows)::int AS peak_hour_flows
  FROM mart.mv_system_hourly_attacks
  GROUP BY dst_inet, hour_utc
  ORDER BY dst_inet, sum(attack_flows) DESC, hour_utc ASC
),
dom_cat AS (
  SELECT DISTINCT ON (hd.ip)
         hd.ip AS dst_inet,
         a.attack_cat AS dominant_attack_cat,
         count(*)::int AS dominant_cat_flows
  FROM dw.fact_security_event e
  JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
  JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
  GROUP BY hd.ip, a.attack_cat
  ORDER BY hd.ip, count(*) DESC, a.attack_cat ASC
),
dom_svc AS (
  SELECT DISTINCT ON (hd.ip)
         hd.ip AS dst_inet,
         sv.service AS dominant_service
  FROM dw.fact_security_event e
  JOIN dw.fact_connection c ON c.flow_id = e.flow_id
  JOIN dw.dim_host hd ON hd.host_key = e.dst_host_key
  JOIN dw.dim_service sv ON sv.service_key = c.service_key
  GROUP BY hd.ip, sv.service
  ORDER BY hd.ip, count(*) DESC, sv.service ASC
)
SELECT host(b.dst_inet) AS dst_ip,
       b.dst_inet,
       b.dst_is_private,
       b.attack_flows,
       b.unique_attackers,
       b.attack_types,
       b.max_severity,
       b.total_bytes,
       b.first_seen,
       b.last_seen,
       ph.peak_hour_utc,
       ph.peak_hour_flows,
       dc.dominant_attack_cat,
       dc.dominant_cat_flows,
       ds.dominant_service
FROM base b
JOIN peak_hr ph ON ph.dst_inet = b.dst_inet
JOIN dom_cat dc ON dc.dst_inet = b.dst_inet
JOIN dom_svc ds ON ds.dst_inet = b.dst_inet
ORDER BY b.attack_flows DESC;

CREATE INDEX IF NOT EXISTS ix_mv_sys_hourly_ip ON mart.mv_system_hourly_attacks (dst_inet, capture_session, hour_bucket);
CREATE INDEX IF NOT EXISTS ix_mv_sys_profile_flows ON mart.mv_system_attack_profile (attack_flows DESC);
