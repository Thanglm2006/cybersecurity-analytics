-- ============================================================================
-- UNSW-NB15 DATA WAREHOUSE: ANALYTICAL QUERIES & OLAP OPERATIONS
-- Chạy thử bằng:
--   docker exec -i unsw-nb15-postgres psql -U dw_user -d unsw_nb15 < sql/10_analytical_queries.sql
-- ============================================================================

SET max_parallel_workers_per_gather = 0;

-- ============================================================================
-- PHẦN A: ANALYTICAL QUERIES (Window Functions, CTE, Ranking, Moving Avg, Pareto)
-- ============================================================================

-- A1. Top 3 nhóm tấn công nhiều nhất trong từng capture_session (ROW_NUMBER / DENSE_RANK)
WITH ranked_categories AS (
  SELECT capture_session,
         attack_cat,
         severity,
         sum(attack_flows)::int AS attack_flows,
         round(
           (sum(attack_flows)::numeric / nullif(sum(sum(attack_flows)) OVER (PARTITION BY capture_session), 0) * 100),
           2
         ) AS share_pct,
         ROW_NUMBER() OVER (PARTITION BY capture_session ORDER BY sum(attack_flows) DESC) AS rn,
         DENSE_RANK() OVER (PARTITION BY capture_session ORDER BY sum(attack_flows) DESC) AS rank_in_session
  FROM mart.mv_olap_cube
  WHERE is_attack = 1
  GROUP BY capture_session, attack_cat, severity
)
SELECT capture_session, rank_in_session, attack_cat, severity, attack_flows, share_pct
FROM ranked_categories
WHERE rn <= 3
ORDER BY capture_session, rank_in_session;

-- A2. Tăng trưởng tấn công theo giờ (LAG), Running Total & Trung bình trượt 3 giờ (Moving Average)
WITH hourly AS (
  SELECT capture_session,
         full_date,
         hour_utc,
         sum(flow_count)::int AS total_flows,
         sum(attack_flows)::int AS attack_flows,
         sum(total_bytes)::bigint AS total_bytes
  FROM mart.mv_olap_cube
  GROUP BY capture_session, full_date, hour_utc
)
SELECT capture_session,
       full_date,
       hour_utc,
       total_flows,
       attack_flows,
       LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc) AS prev_hour_attacks,
       round(
         (
           (attack_flows - LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc))::numeric
           / nullif(LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc), 0) * 100
         ),
         2
       ) AS growth_pct,
       SUM(attack_flows) OVER (
         PARTITION BY capture_session
         ORDER BY full_date, hour_utc
         ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
       )::int AS cumulative_attacks,
       round(
         AVG(attack_flows) OVER (
           PARTITION BY capture_session
           ORDER BY full_date, hour_utc
           ROWS BETWEEN 2 PRECEDING AND CURRENT ROW
         )::numeric,
         1
       ) AS moving_avg_3h
FROM hourly
ORDER BY capture_session, full_date, hour_utc;

-- A3. Phân tích Pareto (80/20) các IP nguồn tấn công
WITH attacker_totals AS (
  SELECT host(hs.ip) AS src_ip,
         count(*)::int AS attack_flows,
         count(DISTINCT e.attack_key)::int AS attack_types
  FROM dw.fact_security_event e
  JOIN dw.dim_host hs ON hs.host_key = e.src_host_key
  GROUP BY hs.ip
),
pareto AS (
  SELECT src_ip,
         attack_flows,
         attack_types,
         round((attack_flows::numeric / nullif(SUM(attack_flows) OVER (), 0) * 100), 2) AS share_pct,
         round((SUM(attack_flows) OVER (ORDER BY attack_flows DESC, src_ip) ::numeric / nullif(SUM(attack_flows) OVER (), 0) * 100), 2) AS cumulative_pct
  FROM attacker_totals
)
SELECT src_ip,
       attack_flows,
       attack_types,
       share_pct,
       cumulative_pct,
       CASE WHEN cumulative_pct <= 80.0 THEN 'Top 80% Core Attackers' ELSE 'Long Tail' END AS pareto_group
FROM pareto
ORDER BY attack_flows DESC
LIMIT 20;

-- A4. Phân vị rủi ro hệ thống đích (NTILE(4) & PERCENT_RANK)
WITH target_stats AS (
  SELECT dst_ip,
         attack_flows,
         attack_types,
         unique_attackers,
         max_severity,
         total_bytes
  FROM mart.mv_system_attack_profile
)
SELECT dst_ip,
       attack_flows,
       attack_types,
       unique_attackers,
       max_severity,
       NTILE(4) OVER (ORDER BY attack_flows DESC) AS risk_quartile,
       round((PERCENT_RANK() OVER (ORDER BY attack_flows ASC) * 100)::numeric, 2) AS percentile_rank
FROM target_stats
ORDER BY attack_flows DESC
LIMIT 20;

-- A5. So sánh tỷ lệ tấn công từng dịch vụ với trung bình toàn cục (AVG() OVER ())
WITH service_rates AS (
  SELECT service,
         sum(flow_count)::int AS total_flows,
         sum(attack_flows)::int AS attack_flows,
         round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2) AS attack_rate_pct
  FROM mart.mv_olap_cube
  GROUP BY service
)
SELECT service,
       total_flows,
       attack_flows,
       attack_rate_pct,
       round((AVG(attack_rate_pct) OVER ())::numeric, 2) AS global_avg_rate_pct,
       round((attack_rate_pct - AVG(attack_rate_pct) OVER ())::numeric, 2) AS diff_from_avg_pct
FROM service_rates
ORDER BY attack_rate_pct DESC;

-- A6. Khoảng cách trung bình giữa 2 đợt tấn công liên tiếp của cùng 1 IP nguồn (Attack Burst Inter-arrival)
WITH event_gaps AS (
  SELECT host(hs.ip) AS src_ip,
         c.start_ts,
         extract(epoch FROM (c.start_ts - LAG(c.start_ts) OVER (PARTITION BY e.src_host_key ORDER BY c.start_ts))) AS gap_seconds
  FROM dw.fact_security_event e
  JOIN dw.fact_connection c ON c.flow_id = e.flow_id
  JOIN dw.dim_host hs ON hs.host_key = e.src_host_key
  WHERE c.is_duplicate = FALSE
)
SELECT src_ip,
       count(*)::int AS transitions,
       round(avg(gap_seconds)::numeric, 2) AS avg_gap_seconds,
       round(min(gap_seconds)::numeric, 2) AS min_gap_seconds
FROM event_gaps
WHERE gap_seconds IS NOT NULL AND gap_seconds >= 0
GROUP BY src_ip
HAVING count(*) >= 100
ORDER BY avg_gap_seconds ASC
LIMIT 15;

-- ============================================================================
-- PHẦN B: OLAP OPERATIONS (ROLL-UP, DRILL-DOWN, SLICE, DICE, CUBE / GROUPING SETS)
-- ============================================================================

-- B1. ROLL-UP: Gộp từ chi tiết giờ -> ngày -> capture_session -> TỔNG TOÀN BỘ
SELECT CASE
         WHEN GROUPING(capture_session) = 1 THEN 'GRAND_TOTAL'
         WHEN GROUPING(full_date) = 1 THEN 'SESSION_SUBTOTAL'
         WHEN GROUPING(hour_utc) = 1 THEN 'DATE_SUBTOTAL'
         ELSE 'HOUR_DETAIL'
       END AS rollup_level,
       capture_session,
       full_date,
       hour_utc,
       sum(flow_count)::bigint AS total_flows,
       sum(attack_flows)::bigint AS attack_flows,
       round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2) AS attack_rate_pct,
       sum(total_bytes)::bigint AS total_bytes
FROM mart.mv_olap_cube
GROUP BY ROLLUP (capture_session, full_date, hour_utc)
ORDER BY GROUPING(capture_session) ASC, capture_session NULLS LAST,
         GROUPING(full_date) ASC, full_date NULLS LAST,
         GROUPING(hour_utc) ASC, hour_utc NULLS LAST;

-- B2. DRILL-DOWN: Khoan sâu dần theo phân cấp (ví dụ: Session 2 -> ngày -> giờ -> attack_cat -> service)
-- Cấp 1: Tổng quan theo Session
SELECT capture_session,
       sum(flow_count)::bigint AS total_flows,
       sum(attack_flows)::bigint AS attack_flows
FROM mart.mv_olap_cube
GROUP BY capture_session
ORDER BY capture_session;

-- Cấp 2 (khoan vào Session 2 -> theo nhóm tấn công & dịch vụ)
SELECT capture_session,
       full_date,
       hour_utc,
       attack_cat,
       service,
       sum(attack_flows)::int AS attack_flows,
       round(
         (sum(attack_flows)::numeric / nullif(SUM(sum(attack_flows)) OVER (PARTITION BY capture_session, full_date, hour_utc), 0) * 100),
         2
       ) AS share_in_hour_pct
FROM mart.mv_olap_cube
WHERE capture_session = 2
  AND is_attack = 1
GROUP BY capture_session, full_date, hour_utc, attack_cat, service
ORDER BY attack_flows DESC
LIMIT 25;

-- B3. SLICE: Cắt 1 lát dữ liệu trên DUY NHẤT 1 chiều (vd: chỉ severity = 4 Critical)
SELECT capture_session,
       attack_cat,
       proto,
       service,
       sum(flow_count)::int AS flow_count,
       sum(attack_flows)::int AS attack_flows,
       sum(total_bytes)::bigint AS total_bytes
FROM mart.mv_olap_cube
WHERE severity = 4
GROUP BY capture_session, attack_cat, proto, service
ORDER BY attack_flows DESC;

-- B4. DICE: Cắt khối con trên NHIỀU chiều đồng thời
-- (Session 1 & 2, proto IN ('tcp','udp'), severity >= 3, khung giờ 0..12h UTC)
SELECT capture_session,
       proto,
       service,
       attack_cat,
       severity,
       sum(flow_count)::int AS flow_count,
       sum(attack_flows)::int AS attack_flows,
       sum(total_bytes)::bigint AS total_bytes
FROM mart.mv_olap_cube
WHERE capture_session IN (1, 2)
  AND proto IN ('tcp', 'udp')
  AND severity >= 3
  AND hour_utc BETWEEN 0 AND 12
GROUP BY capture_session, proto, service, attack_cat, severity
ORDER BY attack_flows DESC
LIMIT 30;

-- B5. CUBE & GROUPING SETS: Tổng hợp đa chiều (Session x Protocol x Severity)
SELECT CASE WHEN GROUPING(capture_session) = 1 THEN 'ALL' ELSE capture_session::text END AS session_dim,
       CASE WHEN GROUPING(proto) = 1 THEN 'ALL' ELSE proto END AS proto_dim,
       CASE WHEN GROUPING(severity) = 1 THEN 'ALL' ELSE 'S' || severity::text END AS severity_dim,
       sum(flow_count)::bigint AS total_flows,
       sum(attack_flows)::bigint AS attack_flows,
       round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2) AS attack_rate_pct
FROM mart.mv_olap_cube
WHERE proto IN ('tcp', 'udp', 'unas', 'arp', 'ospf')
GROUP BY CUBE (capture_session, proto, severity)
ORDER BY GROUPING(capture_session), GROUPING(proto), GROUPING(severity), attack_flows DESC
LIMIT 40;
