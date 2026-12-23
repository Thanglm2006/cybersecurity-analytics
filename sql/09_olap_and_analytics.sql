-- OLAP Cube Materialized View for fast interactive Roll-up, Drill-down, Slice, Dice
SET max_parallel_workers_per_gather = 0;

DROP MATERIALIZED VIEW IF EXISTS mart.mv_olap_cube CASCADE;

CREATE MATERIALIZED VIEW mart.mv_olap_cube AS
SELECT d.capture_session,
       d.full_date,
       extract(hour FROM c.start_ts AT TIME ZONE 'UTC')::smallint AS hour_utc,
       p.proto,
       sv.service,
       coalesce(a.attack_cat, 'Normal') AS attack_cat,
       coalesce(a.tactic, 'Normal') AS tactic,
       coalesce(a.severity, 0)::smallint AS severity,
       (e.flow_id IS NOT NULL)::int AS is_attack,
       count(*)::int AS flow_count,
       count(e.flow_id)::int AS attack_flows,
       coalesce(sum(v.sbytes), 0)::bigint AS total_sbytes,
       coalesce(sum(v.dbytes), 0)::bigint AS total_dbytes,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes,
       coalesce(sum(v.spkts + v.dpkts), 0)::bigint AS total_packets,
       coalesce(sum(c.duration_s), 0)::double precision AS sum_duration_s
FROM dw.fact_connection c
JOIN dw.dim_date d ON d.date_key = c.date_key
JOIN dw.dim_protocol p ON p.protocol_key = c.protocol_key
JOIN dw.dim_service sv ON sv.service_key = c.service_key
JOIN dw.fact_traffic_volume v ON v.flow_id = c.flow_id
LEFT JOIN dw.fact_security_event e ON e.flow_id = c.flow_id
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
GROUP BY d.capture_session,
         d.full_date,
         hour_utc,
         p.proto,
         sv.service,
         coalesce(a.attack_cat, 'Normal'),
         coalesce(a.tactic, 'Normal'),
         coalesce(a.severity, 0)::smallint,
         (e.flow_id IS NOT NULL)::int;

CREATE INDEX IF NOT EXISTS ix_mv_olap_session_date_hr
  ON mart.mv_olap_cube (capture_session, full_date, hour_utc);
CREATE INDEX IF NOT EXISTS ix_mv_olap_proto_service
  ON mart.mv_olap_cube (proto, service);
CREATE INDEX IF NOT EXISTS ix_mv_olap_attack_sev
  ON mart.mv_olap_cube (is_attack, attack_cat, severity);
