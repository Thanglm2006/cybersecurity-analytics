DROP VIEW IF EXISTS
  mart.v_model_evaluation,
  mart.v_worm_spread,
  mart.v_beaconing,
  mart.v_data_exfiltration,
  mart.v_brute_force,
  mart.v_dos_alerts,
  mart.v_top_services,
  mart.v_flow_timeline,
  mart.v_flow_explorer,
  mart.v_alert_queue,
  mart.v_flow_features,
  mart.v_target_risk,
  mart.v_port_scan
CASCADE;

-- 1. Baseline SOC rule: Port scan (>20 distinct destination ports per minute from one source)
CREATE OR REPLACE VIEW mart.v_port_scan AS
SELECT c.src_host_key,
       host(hs.ip) AS src_ip,
       c.dst_host_key,
       host(hd.ip) AS dst_ip,
       d.capture_session,
       date_trunc('minute', c.start_ts) AS minute,
       count(DISTINCT c.dst_port)::int AS ports,
       count(*)::int AS flows
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
WHERE c.dst_port >= 0
GROUP BY c.src_host_key, hs.ip, c.dst_host_key, hd.ip, d.capture_session, date_trunc('minute', c.start_ts)
HAVING count(DISTINCT c.dst_port) > 20;

-- 2. Baseline SOC rule: DoS burst (high connection burst into a single destination per minute)
CREATE OR REPLACE VIEW mart.v_dos_alerts AS
SELECT c.dst_host_key,
       host(hd.ip) AS dst_ip,
       d.capture_session,
       date_trunc('minute', c.start_ts) AS minute,
       count(*)::int AS flows,
       count(DISTINCT c.src_host_key)::int AS unique_sources,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes,
       coalesce(sum(v.spkts + v.dpkts), 0)::bigint AS total_packets
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.fact_traffic_volume v USING (flow_id)
GROUP BY c.dst_host_key, hd.ip, d.capture_session, date_trunc('minute', c.start_ts)
HAVING count(*) >= 500;

-- 3. Baseline SOC rule: Brute force (many short SSH/FTP sessions from one source per 5 minutes)
CREATE OR REPLACE VIEW mart.v_brute_force AS
SELECT c.src_host_key,
       host(hs.ip) AS src_ip,
       c.dst_host_key,
       host(hd.ip) AS dst_ip,
       sv.service,
       d.capture_session,
       date_trunc('hour', c.start_ts)
         + floor(extract(minute FROM c.start_ts) / 5) * interval '5 minutes' AS window_5m,
       count(*)::int AS attempts,
       round(avg(coalesce(c.duration_s, 0))::numeric, 4)::double precision AS avg_duration_s
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.dim_service sv USING (service_key)
WHERE (sv.service IN ('ssh', 'ftp', 'ftp-data') OR c.dst_port IN (21, 22))
  AND coalesce(c.duration_s, 0) <= 5.0
GROUP BY c.src_host_key, hs.ip, c.dst_host_key, hd.ip, sv.service, d.capture_session, window_5m
HAVING count(*) >= 10;

-- 4. Baseline SOC rule: Outbound data exfiltration (large sbytes from private host to external host)
CREATE OR REPLACE VIEW mart.v_data_exfiltration AS
SELECT c.flow_id,
       c.start_ts,
       d.capture_session,
       host(hs.ip) AS src_ip,
       host(hd.ip) AS dst_ip,
       c.dst_port,
       sv.service,
       v.sbytes,
       v.dbytes,
       round((v.sbytes::double precision / greatest(v.dbytes, 1))::numeric, 2)::double precision AS byte_ratio
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.dim_service sv USING (service_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
WHERE hs.is_private = TRUE
  AND hd.is_private = FALSE
  AND coalesce(v.sbytes, 0) >= 1000000
  AND v.sbytes >= 10 * greatest(coalesce(v.dbytes, 0), 1);

-- 5. Baseline SOC rule: Beaconing / backdoor (regular repeated connections to same destination per hour)
CREATE OR REPLACE VIEW mart.v_beaconing AS
SELECT c.src_host_key,
       host(hs.ip) AS src_ip,
       c.dst_host_key,
       host(hd.ip) AS dst_ip,
       c.dst_port,
       d.capture_session,
       date_trunc('hour', c.start_ts) AS hour_bucket,
       count(*)::int AS flows,
       round(avg(coalesce(t.sintpkt, 0))::numeric, 4)::double precision AS avg_sintpkt,
       round(stddev_pop(coalesce(t.sintpkt, 0))::numeric, 4)::double precision AS std_sintpkt
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.fact_transport_behavior t USING (flow_id)
WHERE c.is_duplicate = FALSE
  AND c.dst_port >= 0
GROUP BY c.src_host_key, hs.ip, c.dst_host_key, hd.ip, c.dst_port, d.capture_session, date_trunc('hour', c.start_ts)
HAVING count(*) >= 20
   AND avg(coalesce(t.sintpkt, 0)) > 0
   AND stddev_pop(coalesce(t.sintpkt, 0)) / avg(coalesce(t.sintpkt, 0)) < 0.15;

-- 6. Baseline SOC rule: Worm-like spread (one source hitting many destination hosts on the same port)
CREATE OR REPLACE VIEW mart.v_worm_spread AS
SELECT c.src_host_key,
       host(hs.ip) AS src_ip,
       c.dst_port,
       d.capture_session,
       date_trunc('minute', c.start_ts)
         + floor(extract(minute FROM c.start_ts) / 5) * interval '5 minutes' AS window_5m,
       count(DISTINCT c.dst_host_key)::int AS target_hosts,
       count(*)::int AS flows
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
WHERE c.dst_port >= 0
GROUP BY c.src_host_key, hs.ip, c.dst_port, d.capture_session, window_5m
HAVING count(DISTINCT c.dst_host_key) >= 10;

-- 7. Target risk summary
CREATE OR REPLACE VIEW mart.v_target_risk AS
SELECT host(h.ip) AS ip,
       count(*)::int AS attack_flows,
       count(DISTINCT e.attack_key)::int AS attack_types,
       count(DISTINCT e.src_host_key)::int AS attackers,
       max(a.severity)::int AS max_severity
FROM dw.fact_security_event e
JOIN dw.dim_host h ON h.host_key = e.dst_host_key
JOIN dw.dim_attack_category a USING (attack_key)
GROUP BY h.ip;

-- 8. Top targeted services
CREATE OR REPLACE VIEW mart.v_top_services AS
SELECT sv.service,
       d.capture_session,
       count(*)::int AS total_flows,
       count(e.flow_id)::int AS attack_flows,
       coalesce(max(a.severity), 0)::int AS max_severity
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_service sv USING (service_key)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
GROUP BY sv.service, d.capture_session;

-- 9. Hourly timeline strictly separated by capture_session (never bridging 26-day gap)
CREATE OR REPLACE VIEW mart.v_flow_timeline AS
SELECT d.capture_session,
       date_trunc('hour', c.start_ts) AS hour_bucket,
       count(*)::int AS total_flows,
       count(e.flow_id)::int AS attack_flows,
       count(*) FILTER (WHERE a.severity = 4)::int AS severity_critical,
       count(*) FILTER (WHERE a.severity = 3)::int AS severity_high,
       count(*) FILTER (WHERE a.severity = 2)::int AS severity_medium,
       count(*) FILTER (WHERE a.severity = 1)::int AS severity_low,
       coalesce(sum(v.sbytes + v.dbytes), 0)::bigint AS total_bytes
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category a ON a.attack_key = e.attack_key
GROUP BY d.capture_session, date_trunc('hour', c.start_ts);

-- 10. Read-only flow explorer view so the API role only needs SELECT on mart.*
CREATE OR REPLACE VIEW mart.v_flow_explorer AS
SELECT c.flow_id,
       c.start_ts,
       d.capture_session,
       c.is_duplicate,
       host(hs.ip) AS src_ip,
       hs.ip AS src_inet,
       host(hd.ip) AS dst_ip,
       hd.ip AS dst_inet,
       c.src_port,
       c.dst_port,
       p.proto,
       sv.service,
       st.state,
       c.duration_s,
       v.sbytes,
       v.dbytes,
       v.spkts,
       v.dpkts,
       (e.flow_id IS NOT NULL)::int AS label,
       e.attack_key,
       ac.attack_cat,
       ac.severity
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.dim_protocol p USING (protocol_key)
JOIN dw.dim_service sv USING (service_key)
JOIN dw.dim_state st USING (state_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = e.attack_key;

-- 11. ML feature view (labels kept strictly for training split separation)
CREATE OR REPLACE VIEW mart.v_flow_features AS
SELECT c.flow_id,
       c.start_ts,
       d.capture_session,
       c.is_duplicate,
       p.proto,
       sv.service,
       st.state,
       c.src_host_key,
       c.dst_host_key,
       c.src_port,
       c.dst_port,
       c.duration_s,
       v.sbytes,
       v.dbytes,
       v.spkts,
       v.dpkts,
       v.sload,
       v.dload,
       v.sloss,
       v.dloss,
       v.smeansz,
       v.dmeansz,
       t.sttl,
       t.dttl,
       t.swin,
       t.dwin,
       t.tcprtt,
       t.synack,
       t.ackdat,
       t.sjit,
       t.djit,
       t.sintpkt,
       t.dintpkt,
       coalesce(a.trans_depth, 0) AS trans_depth,
       coalesce(a.res_bdy_len, 0) AS res_bdy_len,
       coalesce(a.ct_flw_http_mthd, 0) AS ct_flw_http_mthd,
       coalesce(a.is_ftp_login, 0) AS is_ftp_login,
       coalesce(a.ct_ftp_cmd, 0) AS ct_ftp_cmd,
       x.is_sm_ips_ports,
       x.ct_state_ttl,
       x.ct_srv_src,
       x.ct_srv_dst,
       x.ct_dst_ltm,
       x.ct_src_ltm,
       x.ct_src_dport_ltm,
       x.ct_dst_sport_ltm,
       x.ct_dst_src_ltm,
       (e.flow_id IS NOT NULL)::int AS label,
       e.attack_key
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_protocol p USING (protocol_key)
JOIN dw.dim_service sv USING (service_key)
JOIN dw.dim_state st USING (state_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
JOIN dw.fact_transport_behavior t USING (flow_id)
JOIN dw.fact_threat_context x USING (flow_id)
LEFT JOIN dw.fact_app_activity a USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id);

-- 12. Prioritized alert queue enriched with capture session and model metadata
CREATE OR REPLACE VIEW mart.v_alert_queue AS
SELECT det.flow_id,
       det.model_key,
       m.name AS model_name,
       m.version AS model_version,
       m.task AS model_task,
       det.scored_at,
       det.attack_score,
       det.anomaly_score,
       det.is_alert,
       det.priority,
       c.start_ts,
       dt.capture_session,
       host(hs.ip) AS src_ip,
       hs.ip AS src_inet,
       host(hd.ip) AS dst_ip,
       hd.ip AS dst_inet,
       ac.attack_cat,
       ac.severity,
       (e.flow_id IS NOT NULL)::int AS true_label,
       ta.attack_cat AS true_attack_cat
FROM dw.fact_detection det
JOIN dw.dim_model m ON m.model_key = det.model_key
JOIN dw.fact_connection c USING (flow_id)
JOIN dw.dim_date dt USING (date_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = det.predicted_attack_key
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category ta ON ta.attack_key = e.attack_key;

-- 13. Live model evaluation view comparing dw.fact_detection against ground truth
CREATE OR REPLACE VIEW mart.v_model_evaluation AS
WITH scored AS (
  SELECT det.model_key,
         m.name AS model_name,
         m.version AS model_version,
         m.task AS model_task,
         m.threshold,
         coalesce(det.is_alert, FALSE) AS is_alert,
         (e.flow_id IS NOT NULL) AS is_attack,
         c.start_ts
  FROM dw.fact_detection det
  JOIN dw.dim_model m ON m.model_key = det.model_key
  JOIN dw.fact_connection c USING (flow_id)
  LEFT JOIN dw.fact_security_event e USING (flow_id)
),
agg AS (
  SELECT model_key,
         model_name,
         model_version,
         model_task,
         threshold,
         count(*)::int AS scored_count,
         count(*) FILTER (WHERE is_alert)::int AS alert_count,
         count(*) FILTER (WHERE is_alert AND is_attack)::int AS tp,
         count(*) FILTER (WHERE is_alert AND NOT is_attack)::int AS fp,
         count(*) FILTER (WHERE NOT is_alert AND NOT is_attack)::int AS tn,
         count(*) FILTER (WHERE NOT is_alert AND is_attack)::int AS fn,
         greatest(extract(epoch FROM (max(start_ts) - min(start_ts))) / 3600.0, 1.0) AS span_hours
  FROM scored
  GROUP BY model_key, model_name, model_version, model_task, threshold
)
SELECT model_key,
       model_name,
       model_version,
       model_task,
       threshold,
       scored_count,
       alert_count,
       tp, fp, tn, fn,
       CASE WHEN (tp + fp) > 0 THEN round((tp::double precision / (tp + fp))::numeric, 6)::double precision ELSE 0.0 END AS precision,
       CASE WHEN (tp + fn) > 0 THEN round((tp::double precision / (tp + fn))::numeric, 6)::double precision ELSE 0.0 END AS recall,
       CASE WHEN (fp + tn) > 0 THEN round((fp::double precision / (fp + tn))::numeric, 6)::double precision ELSE 0.0 END AS fpr,
       round((fp::double precision / span_hours)::numeric, 2)::double precision AS false_alerts_per_hour
FROM agg;
