-- Phase 3 Reconciliation Gate Queries for UNSW-NB15 Data Warehouse

-- 1. Row count parity: staging vs fact_connection vs fact_security_event
SELECT
  (SELECT count(*) FROM stg.flow_clean) AS staging_rows,
  (SELECT count(*) FROM dw.fact_connection) AS fact_connection_rows,
  (SELECT count(*) FROM stg.flow_clean WHERE label = 1) AS staging_attack_rows,
  (SELECT count(*) FROM dw.fact_security_event) AS fact_security_event_rows,
  (SELECT count(*) FROM stg.flow_clean WHERE label = 0) AS normal_rows,
  (SELECT count(*) FROM dw.fact_connection WHERE is_duplicate = TRUE) AS duplicate_rows_flagged;

-- 2. Invalid ports check (expected: 0)
SELECT count(*) AS invalid_ports
FROM dw.fact_connection
WHERE src_port NOT BETWEEN -1 AND 65535
   OR dst_port NOT BETWEEN -1 AND 65535;

-- 3. Duplicate flow_id check (expected: 0)
SELECT count(*) AS duplicate_flow_ids
FROM (
  SELECT flow_id
  FROM dw.fact_connection
  GROUP BY flow_id
  HAVING count(*) > 1
) d;

-- 4. Orphan fact rows check (expected: 0 across every fact table)
SELECT 'fact_traffic_volume' AS table_name, count(*) AS orphans
FROM dw.fact_traffic_volume f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL
UNION ALL
SELECT 'fact_transport_behavior', count(*)
FROM dw.fact_transport_behavior f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL
UNION ALL
SELECT 'fact_app_activity', count(*)
FROM dw.fact_app_activity f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL
UNION ALL
SELECT 'fact_threat_context', count(*)
FROM dw.fact_threat_context f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL
UNION ALL
SELECT 'fact_security_event', count(*)
FROM dw.fact_security_event f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL
UNION ALL
SELECT 'fact_temporal_detection', count(*)
FROM dw.fact_temporal_detection f LEFT JOIN dw.fact_connection c USING (flow_id) WHERE c.flow_id IS NULL;

-- 5. Attack category distribution vs reference LIST_EVENTS (when loaded)
SELECT a.attack_cat,
       a.severity,
       count(e.flow_id) AS warehouse_events,
       coalesce(r.ref_events, 0) AS list_events_expected,
       count(e.flow_id) - coalesce(r.ref_events, 0) AS diff
FROM dw.dim_attack_category a
LEFT JOIN dw.fact_security_event e USING (attack_key)
LEFT JOIN (
  SELECT CASE WHEN attack_cat = 'Backdoor' THEN 'Backdoors' ELSE attack_cat END AS attack_cat,
         sum(number_of_events) AS ref_events
  FROM dw.ref_attack_event
  GROUP BY 1
) r ON r.attack_cat = a.attack_cat
GROUP BY a.attack_cat, a.severity, r.ref_events
ORDER BY warehouse_events DESC;

-- 6. Capture session split check (session 1 = Jan 2015, session 2 = Feb 2015)
SELECT d.capture_session,
       min(c.start_ts) AS min_ts,
       max(c.start_ts) AS max_ts,
       count(*) AS flows,
       count(e.flow_id) AS attacks
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
LEFT JOIN dw.fact_security_event e USING (flow_id)
GROUP BY d.capture_session
ORDER BY d.capture_session;
