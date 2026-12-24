TRUNCATE dw.fact_temporal_detection, dw.fact_security_event, dw.fact_threat_context,
  dw.fact_app_activity, dw.fact_transport_behavior, dw.fact_traffic_volume,
  dw.fact_connection RESTART IDENTITY;

INSERT INTO dw.dim_date (date_key, full_date, capture_session)
SELECT DISTINCT to_char(stime AT TIME ZONE 'UTC', 'YYYYMMDD')::int,
       (stime AT TIME ZONE 'UTC')::date, capture_session
FROM stg.flow_clean
ON CONFLICT (date_key) DO NOTHING;

INSERT INTO dw.dim_time (time_key, hour, minute)
SELECT DISTINCT extract(hour FROM stime AT TIME ZONE 'UTC')::int * 100
       + extract(minute FROM stime AT TIME ZONE 'UTC')::int,
       extract(hour FROM stime AT TIME ZONE 'UTC')::smallint,
       extract(minute FROM stime AT TIME ZONE 'UTC')::smallint
FROM stg.flow_clean
ON CONFLICT (time_key) DO NOTHING;

INSERT INTO dw.dim_host (ip, is_private)
SELECT ip::inet, ip::inet <<= '10.0.0.0/8'::inet
       OR ip::inet <<= '172.16.0.0/12'::inet
       OR ip::inet <<= '192.168.0.0/16'::inet
FROM (SELECT srcip AS ip FROM stg.flow_clean UNION SELECT dstip FROM stg.flow_clean) hosts
ON CONFLICT (ip) DO NOTHING;

INSERT INTO dw.dim_protocol (proto)
SELECT DISTINCT proto FROM stg.flow_clean ON CONFLICT (proto) DO NOTHING;
INSERT INTO dw.dim_service (service)
SELECT DISTINCT service FROM stg.flow_clean ON CONFLICT (service) DO NOTHING;
INSERT INTO dw.dim_state (state)
SELECT DISTINCT state FROM stg.flow_clean ON CONFLICT (state) DO NOTHING;

INSERT INTO dw.fact_connection
SELECT s.flow_id, to_char(s.stime AT TIME ZONE 'UTC', 'YYYYMMDD')::int,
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
JOIN dw.dim_state st ON st.state = s.state;

INSERT INTO dw.fact_traffic_volume
SELECT c.flow_id, c.date_key, c.src_host_key, c.dst_host_key,
       s.sbytes, s.dbytes, s.spkts, s.dpkts, s.sload, s.dload,
       s.sloss, s.dloss, s.smeansz, s.dmeansz
FROM stg.flow_clean s JOIN dw.fact_connection c USING (flow_id);

INSERT INTO dw.fact_transport_behavior
SELECT c.flow_id, c.date_key, c.src_host_key, c.dst_host_key,
       s.sttl, s.dttl, s.swin, s.dwin, s.stcpb, s.dtcpb, s.tcprtt,
       s.synack, s.ackdat, s.sjit, s.djit, s.sintpkt, s.dintpkt
FROM stg.flow_clean s JOIN dw.fact_connection c USING (flow_id);

INSERT INTO dw.fact_app_activity
SELECT c.flow_id, c.date_key, c.src_host_key, c.dst_host_key,
       s.trans_depth, s.res_bdy_len, s.ct_flw_http_mthd,
       s.is_ftp_login, s.ct_ftp_cmd
FROM stg.flow_clean s JOIN dw.fact_connection c USING (flow_id)
WHERE s.service IN ('http', 'ftp', 'ftp-data')
   OR s.trans_depth <> 0 OR s.res_bdy_len <> 0 OR s.ct_flw_http_mthd <> 0
   OR s.is_ftp_login <> 0 OR s.ct_ftp_cmd <> 0;

INSERT INTO dw.fact_threat_context
SELECT c.flow_id, c.date_key, c.src_host_key, c.dst_host_key,
       s.is_sm_ips_ports <> 0, s.ct_state_ttl, s.ct_srv_src, s.ct_srv_dst,
       s.ct_dst_ltm, s.ct_src_ltm, s.ct_src_dport_ltm,
       s.ct_dst_sport_ltm, s.ct_dst_src_ltm
FROM stg.flow_clean s JOIN dw.fact_connection c USING (flow_id);

INSERT INTO dw.fact_security_event
SELECT c.flow_id, c.date_key, c.time_key, c.src_host_key, c.dst_host_key,
       a.attack_key
FROM stg.flow_clean s
JOIN dw.fact_connection c USING (flow_id)
JOIN dw.dim_attack_category a ON a.attack_cat = coalesce(nullif(s.attack_cat, ''), 'Unknown')
WHERE s.label = 1;
