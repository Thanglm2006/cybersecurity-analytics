DROP VIEW IF EXISTS mart.v_alert_queue, mart.v_flow_features,
  mart.v_target_risk, mart.v_port_scan CASCADE;

CREATE OR REPLACE VIEW mart.v_port_scan AS
SELECT src_host_key, date_trunc('minute', start_ts) AS minute,
       count(DISTINCT dst_port) AS ports, count(*) AS flows
FROM dw.fact_connection
WHERE dst_port >= 0
GROUP BY src_host_key, date_trunc('minute', start_ts)
HAVING count(DISTINCT dst_port) > 20;

CREATE OR REPLACE VIEW mart.v_target_risk AS
SELECT host(h.ip) AS ip, count(*) AS attack_flows,
       count(DISTINCT e.attack_key) AS attack_types,
       count(DISTINCT e.src_host_key) AS attackers,
       max(a.severity) AS max_severity
FROM dw.fact_security_event e
JOIN dw.dim_host h ON h.host_key = e.dst_host_key
JOIN dw.dim_attack_category a USING (attack_key)
GROUP BY h.ip;

CREATE OR REPLACE VIEW mart.v_flow_features AS
SELECT c.flow_id, c.start_ts, d.capture_session, c.is_duplicate,
       p.proto, sv.service, st.state, c.src_host_key, c.dst_host_key,
       c.src_port, c.dst_port, c.duration_s,
       v.sbytes, v.dbytes, v.spkts, v.dpkts, v.sload, v.dload,
       v.sloss, v.dloss, v.smeansz, v.dmeansz,
       t.sttl, t.dttl, t.swin, t.dwin, t.tcprtt, t.synack, t.ackdat,
       t.sjit, t.djit, t.sintpkt, t.dintpkt,
       a.trans_depth, a.res_bdy_len, a.ct_flw_http_mthd,
       a.is_ftp_login, a.ct_ftp_cmd,
       x.is_sm_ips_ports, x.ct_state_ttl, x.ct_srv_src, x.ct_srv_dst,
       x.ct_dst_ltm, x.ct_src_ltm, x.ct_src_dport_ltm,
       x.ct_dst_sport_ltm, x.ct_dst_src_ltm,
       (e.flow_id IS NOT NULL)::int AS label, e.attack_key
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

CREATE OR REPLACE VIEW mart.v_alert_queue AS
SELECT d.flow_id, d.scored_at, d.attack_score, d.anomaly_score,
       d.is_alert, d.priority, c.start_ts, host(hs.ip) AS src_ip, host(hd.ip) AS dst_ip,
       ac.attack_cat, ac.severity
FROM dw.fact_detection d
JOIN dw.fact_connection c USING (flow_id)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = d.predicted_attack_key;
