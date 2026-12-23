from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.app.core.config import Settings, get_settings
from backend.app.repositories.mart_queries import where_clause
from backend.app.schemas.common import FilterParams

SEVERITY_LABELS = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
REPO_ROOT = Path(__file__).resolve().parents[3]
ML_EVAL_PATH = REPO_ROOT / "reports" / "ml_evaluation.json"

SOC_RULE_META = [
    ("port_scan", "Port Scan", "1 source touching > 20 distinct destination ports in 1 minute"),
    ("dos", "DoS Burst", ">= 500 flows into a single destination host in 1 minute"),
    ("brute_force", "SSH/FTP Brute Force", ">= 10 short SSH/FTP sessions from 1 source in 5 minutes"),
    ("data_exfiltration", "Outbound Data Exfiltration", "Private source sending >= 1 MB with >= 10x outbound/inbound ratio"),
    ("beaconing", "Beaconing / Backdoor", ">= 20 regular flows with low inter-packet jitter CV < 0.15 per hour"),
    ("worm_spread", "Worm-like Spread", "1 source contacting >= 10 destination hosts on the same port in 5 minutes"),
]

SOC_RULE_VIEWS = {
    "port_scan": ("mart.v_port_scan", "minute DESC", "src_ip, dst_ip, capture_session, minute, ports, flows"),
    "dos": ("mart.v_dos_alerts", "minute DESC", "dst_ip, capture_session, minute, flows, unique_sources, total_bytes"),
    "brute_force": ("mart.v_brute_force", "window_5m DESC", "src_ip, dst_ip, service, capture_session, window_5m, attempts, avg_duration_s"),
    "data_exfiltration": ("mart.v_data_exfiltration", "sbytes DESC", "flow_id, start_ts, capture_session, src_ip, dst_ip, dst_port, service, sbytes, dbytes, byte_ratio"),
    "beaconing": ("mart.v_beaconing", "flows DESC", "src_ip, dst_ip, dst_port, capture_session, hour_bucket, flows, avg_sintpkt, std_sintpkt"),
    "worm_spread": ("mart.v_worm_spread", "target_hosts DESC", "src_ip, dst_port, capture_session, window_5m, target_hosts, flows"),
}


def _load_offline_eval() -> dict | None:
    if not ML_EVAL_PATH.exists():
        return None
    try:
        return json.loads(ML_EVAL_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


class PostgresRepository:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.pool = None

    async def start(self) -> None:
        from psycopg.rows import dict_row
        from psycopg_pool import AsyncConnectionPool

        self.pool = AsyncConnectionPool(
            conninfo=self.settings.dw_dsn,
            min_size=1,
            max_size=5,
            kwargs={"row_factory": dict_row},
            open=False,
        )
        await self.pool.open(wait=True)

    async def close(self) -> None:
        if self.pool is not None:
            await self.pool.close()

    async def _fetch(self, query: str, params: list[Any] | None = None) -> list[dict]:
        if self.pool is None:
            await self.start()
        async with self.pool.connection() as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "SELECT set_config('statement_timeout', %s, true)",
                    (f"{self.settings.query_timeout_ms}ms",),
                )
                await cursor.execute("SET LOCAL max_parallel_workers_per_gather = 0")
                await cursor.execute(query, params or [])
                return await cursor.fetchall()

    async def ready(self) -> bool:
        try:
            rows = await self._fetch("SELECT 1 AS ready")
            return bool(rows and rows[0]["ready"] == 1)
        except Exception:
            return False

    async def overview(self, filters: FilterParams):
        where, params = where_clause(filters)
        rows = await self._fetch(
            f"""
            SELECT count(*)::int AS total_flows,
                   count(*) FILTER (WHERE f.label = 1)::int AS attack_flows
            FROM mart.v_flow_explorer f
            WHERE {where}
            """,
            params,
        )
        summary = rows[0] if rows else {"total_flows": 0, "attack_flows": 0}
        session_rows = await self._fetch(
            f"""
            SELECT f.capture_session,
                   count(*)::int AS flow_count,
                   count(*) FILTER (WHERE f.label = 1)::int AS attack_count
            FROM mart.v_flow_explorer f
            WHERE {where}
            GROUP BY f.capture_session
            ORDER BY f.capture_session
            """,
            params,
        )
        sev_rows = await self._fetch(
            f"""
            SELECT f.severity::int AS severity,
                   count(*)::int AS flow_count
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND f.severity IS NOT NULL AND {where}
            GROUP BY f.severity
            ORDER BY f.severity
            """,
            params,
        )
        total = summary["total_flows"]
        return {
            "total_flows": total,
            "attack_flows": summary["attack_flows"],
            "attack_rate": (summary["attack_flows"] / total) if total else 0.0,
            "sessions": session_rows,
            "severity_breakdown": [
                {
                    "severity": row["severity"],
                    "label": SEVERITY_LABELS.get(row["severity"], "Unknown"),
                    "flow_count": row["flow_count"],
                }
                for row in sev_rows
            ],
        }

    async def timeline(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("t.capture_session = %s")
            params.append(filters.capture_session)
        if filters.start_ts is not None:
            clauses.append("t.hour_bucket >= %s")
            params.append(filters.start_ts)
        if filters.end_ts is not None:
            clauses.append("t.hour_bucket <= %s")
            params.append(filters.end_ts)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT t.capture_session,
                   t.hour_bucket,
                   t.total_flows,
                   t.attack_flows,
                   t.severity_critical,
                   t.severity_high,
                   t.severity_medium,
                   t.severity_low,
                   t.total_bytes
            FROM mart.v_flow_timeline t
            WHERE {where}
            ORDER BY t.capture_session, t.hour_bucket
            """,
            params,
        )

    async def threats_by_category(self, filters: FilterParams):
        where, params = where_clause(filters)
        return await self._fetch(
            f"""
            SELECT f.attack_cat AS attack_category,
                   count(*)::int AS flow_count,
                   f.severity::int AS severity
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND f.attack_cat IS NOT NULL AND {where}
            GROUP BY f.attack_cat, f.severity
            ORDER BY flow_count DESC
            """,
            params,
        )

    async def sources_targets(self, filters: FilterParams):
        where, params = where_clause(filters)
        return await self._fetch(
            f"""
            SELECT f.src_ip AS source_ip,
                   f.dst_ip AS destination_ip,
                   count(*)::int AS attack_flows,
                   coalesce(max(f.severity), 0)::int AS max_severity
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND {where}
            GROUP BY f.src_ip, f.dst_ip
            ORDER BY attack_flows DESC
            LIMIT %s OFFSET %s
            """,
            params + [filters.limit, filters.offset],
        )

    async def sources_targets_summary(self, filters: FilterParams):
        where, params = where_clause(filters)
        top_sources = await self._fetch(
            f"""
            SELECT f.src_ip AS ip,
                   count(*)::int AS attack_flows,
                   count(DISTINCT f.attack_cat)::int AS attack_types,
                   count(DISTINCT f.dst_ip)::int AS counterparts,
                   coalesce(max(f.severity), 0)::int AS max_severity
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND {where}
            GROUP BY f.src_ip
            ORDER BY attack_flows DESC
            LIMIT 10
            """,
            params,
        )
        top_targets = await self._fetch(
            f"""
            SELECT f.dst_ip AS ip,
                   count(*)::int AS attack_flows,
                   count(DISTINCT f.attack_cat)::int AS attack_types,
                   count(DISTINCT f.src_ip)::int AS counterparts,
                   coalesce(max(f.severity), 0)::int AS max_severity
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND {where}
            GROUP BY f.dst_ip
            ORDER BY attack_flows DESC
            LIMIT 10
            """,
            params,
        )
        svc_clauses: list[str] = []
        svc_params: list[Any] = []
        if filters.capture_session is not None:
            svc_clauses.append("capture_session = %s")
            svc_params.append(filters.capture_session)
        svc_where = " AND ".join(svc_clauses) or "TRUE"
        top_services = await self._fetch(
            f"""
            SELECT service,
                   capture_session,
                   total_flows,
                   attack_flows,
                   max_severity
            FROM mart.v_top_services
            WHERE {svc_where}
            ORDER BY attack_flows DESC, total_flows DESC
            LIMIT 12
            """,
            svc_params,
        )
        matrix = await self._fetch(
            f"""
            SELECT f.src_ip AS source_ip,
                   f.dst_ip AS destination_ip,
                   count(*)::int AS attack_flows,
                   coalesce(max(f.severity), 0)::int AS max_severity
            FROM mart.v_flow_explorer f
            WHERE f.label = 1 AND {where}
            GROUP BY f.src_ip, f.dst_ip
            ORDER BY attack_flows DESC
            LIMIT 40
            """,
            params,
        )
        return {
            "top_sources": top_sources,
            "top_targets": top_targets,
            "top_services": top_services,
            "matrix": matrix,
        }

    async def investigation(self, ip: str, filters: FilterParams):
        where, extra = where_clause(filters)
        base_params: list[Any] = [ip, ip, *extra]
        stats_rows = await self._fetch(
            f"""
            SELECT count(*)::int AS total,
                   count(*) FILTER (WHERE f.label = 1)::int AS attack_flows,
                   coalesce(sum(f.sbytes), 0)::bigint AS total_sbytes,
                   coalesce(sum(f.dbytes), 0)::bigint AS total_dbytes
            FROM mart.v_flow_explorer f
            WHERE (f.src_inet = %s::inet OR f.dst_inet = %s::inet) AND {where}
            """,
            base_params,
        )
        port_rows = await self._fetch(
            f"""
            SELECT f.dst_port AS port, count(*)::int AS count
            FROM mart.v_flow_explorer f
            WHERE (f.src_inet = %s::inet OR f.dst_inet = %s::inet)
              AND f.dst_port >= 0 AND {where}
            GROUP BY f.dst_port
            ORDER BY count DESC
            LIMIT 8
            """,
            base_params,
        )
        event_rows = await self._fetch(
            f"""
            SELECT f.flow_id,
                   f.start_ts,
                   f.capture_session,
                   f.src_ip AS source_ip,
                   f.dst_ip AS destination_ip,
                   f.src_port,
                   f.dst_port AS destination_port,
                   f.proto AS protocol,
                   f.service,
                   f.state,
                   f.duration_s,
                   f.sbytes,
                   f.dbytes,
                   f.label,
                   f.attack_cat AS attack_category,
                   f.severity
            FROM mart.v_flow_explorer f
            WHERE (f.src_inet = %s::inet OR f.dst_inet = %s::inet) AND {where}
            ORDER BY f.start_ts DESC
            LIMIT %s OFFSET %s
            """,
            base_params + [filters.limit, filters.offset],
        )
        stats = stats_rows[0] if stats_rows else {"total": 0, "attack_flows": 0, "total_sbytes": 0, "total_dbytes": 0}
        return {
            "ip": ip,
            "total": stats["total"],
            "attack_flows": stats["attack_flows"],
            "total_sbytes": stats["total_sbytes"],
            "total_dbytes": stats["total_dbytes"],
            "top_ports": port_rows,
            "events": event_rows,
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def alerts(self, filters: FilterParams):
        where, params = where_clause(filters, alias="a")
        count_rows = await self._fetch(
            f"""
            SELECT count(*)::int AS total
            FROM mart.v_alert_queue a
            WHERE a.is_alert = TRUE AND {where}
            """,
            params,
        )
        rows = await self._fetch(
            f"""
            SELECT a.flow_id,
                   a.model_key,
                   a.model_name,
                   a.scored_at,
                   a.attack_score,
                   a.anomaly_score,
                   a.is_alert,
                   a.priority,
                   a.start_ts,
                   a.capture_session,
                   a.src_ip AS source_ip,
                   a.dst_ip AS destination_ip,
                   a.attack_cat AS attack_category,
                   a.severity,
                   a.true_label,
                   a.true_attack_cat
            FROM mart.v_alert_queue a
            WHERE a.is_alert = TRUE AND {where}
            ORDER BY a.priority DESC NULLS LAST, a.attack_score DESC NULLS LAST, a.scored_at DESC
            LIMIT %s OFFSET %s
            """,
            params + [filters.limit, filters.offset],
        )
        total = count_rows[0]["total"] if count_rows else 0
        return {"items": rows, "total": total, "limit": filters.limit, "offset": filters.offset}

    async def soc_rules(self, filters: FilterParams):
        results = []
        session_filter = ""
        params: list[Any] = []
        if filters.capture_session is not None:
            session_filter = "WHERE capture_session = %s"
            params = [filters.capture_session]

        for rule_key, title, description in SOC_RULE_META:
            view_name, order_by, columns = SOC_RULE_VIEWS[rule_key]
            count_rows = await self._fetch(f"SELECT count(*)::int AS cnt FROM {view_name} {session_filter}", params)
            sample_rows = await self._fetch(
                f"SELECT {columns} FROM {view_name} {session_filter} ORDER BY {order_by} LIMIT 5",
                params,
            )
            results.append(
                {
                    "rule": rule_key,
                    "title": title,
                    "description": description,
                    "alert_count": count_rows[0]["cnt"] if count_rows else 0,
                    "sample_events": sample_rows,
                }
            )
        return results

    async def model_performance(self, filters: FilterParams):
        metrics = await self._fetch(
            """
            SELECT model_key,
                   model_name,
                   model_version,
                   model_task,
                   threshold,
                   scored_count,
                   alert_count,
                   tp, fp, tn, fn,
                   precision,
                   recall,
                   fpr,
                   false_alerts_per_hour
            FROM mart.v_model_evaluation
            ORDER BY model_key
            """
        )
        return {
            "metrics": metrics,
            "offline_evaluation": _load_offline_eval(),
        }

    async def mitre_tactics(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        if filters.severity is not None:
            clauses.append("severity = %s")
            params.append(filters.severity)
        if filters.attack_category is not None:
            clauses.append("attack_cat = %s")
            params.append(filters.attack_category)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT capture_session, tactic, attack_cat, severity,
                   attack_flows, unique_attackers, unique_victims, total_bytes
            FROM mart.mv_mitre_tactics
            WHERE {where}
            ORDER BY attack_flows DESC
            """,
            params,
        )

    async def multi_stage_attackers(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.src_ip is not None:
            clauses.append("src_inet = %s::inet")
            params.append(str(filters.src_ip))
        if filters.severity is not None:
            clauses.append("max_severity >= %s")
            params.append(filters.severity)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT src_ip, src_is_private, attack_flows, tactic_count,
                   category_count, victim_count, max_severity, tactics,
                   categories, first_seen, last_seen, risk_score
            FROM mart.mv_multi_stage_attackers
            WHERE {where}
            ORDER BY risk_score DESC
            LIMIT %s OFFSET %s
            """,
            params + [min(filters.limit, 100), filters.offset],
        )

    async def network_posture(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT capture_session, direction, total_flows, attack_flows,
                   critical_flows, high_flows, total_sbytes, total_dbytes
            FROM mart.mv_network_direction
            WHERE {where}
            ORDER BY attack_flows DESC
            """,
            params,
        )

    async def protocol_profile(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT capture_session, proto, service, is_attack, flow_count,
                   avg_duration_s, avg_sbytes, avg_dbytes, avg_packets,
                   avg_loss, avg_byte_ratio
            FROM mart.mv_protocol_profile
            WHERE {where}
            ORDER BY flow_count DESC
            LIMIT %s
            """,
            params + [min(filters.limit, 200)],
        )

    async def port_evasion(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        if filters.severity is not None:
            clauses.append("max_severity >= %s")
            params.append(filters.severity)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT capture_session, service, dst_port, flow_count,
                   attack_flows, attack_rate_pct, max_severity
            FROM mart.mv_service_port_mismatch
            WHERE {where}
            ORDER BY attack_flows DESC, attack_rate_pct DESC
            LIMIT %s
            """,
            params + [min(filters.limit, 100)],
        )

    async def incidents(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        if filters.src_ip is not None:
            clauses.append("src_inet = %s::inet")
            params.append(str(filters.src_ip))
        if filters.dst_ip is not None:
            clauses.append("dst_inet = %s::inet")
            params.append(str(filters.dst_ip))
        if filters.attack_category is not None:
            clauses.append("attack_cat = %s")
            params.append(filters.attack_category)
        if filters.severity is not None:
            clauses.append("severity = %s")
            params.append(filters.severity)
        where = " AND ".join(clauses) or "TRUE"
        count_rows = await self._fetch(f"SELECT count(*)::int AS total FROM mart.mv_incidents WHERE {where}", params)
        rows = await self._fetch(
            f"""
            SELECT capture_session, window_5m, src_ip, dst_ip, attack_cat, tactic,
                   severity, flow_count, distinct_ports, total_bytes,
                   first_seen, last_seen, recommended_action
            FROM mart.mv_incidents
            WHERE {where}
            ORDER BY severity DESC, flow_count DESC, window_5m DESC
            LIMIT %s OFFSET %s
            """,
            params + [filters.limit, filters.offset],
        )
        return {
            "items": rows,
            "total": count_rows[0]["total"] if count_rows else 0,
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def peak_hours(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        if filters.severity is not None:
            clauses.append("severity = %s")
            params.append(filters.severity)
        if filters.attack_category is not None:
            clauses.append("attack_cat = %s")
            params.append(filters.attack_category)
        where = " AND ".join(clauses) or "TRUE"
        items = await self._fetch(
            f"""
            SELECT capture_session, hour_utc, attack_cat, severity,
                   attack_flows, unique_attackers, unique_victims, total_bytes
            FROM mart.mv_attack_peak_hours
            WHERE {where}
            ORDER BY capture_session, hour_utc, attack_flows DESC
            """,
            params,
        )
        hour_totals: dict[int, int] = {}
        cat_totals: dict[str, int] = {}
        for row in items:
            hr = int(row["hour_utc"])
            cat = str(row["attack_cat"])
            cnt = int(row["attack_flows"])
            hour_totals[hr] = hour_totals.get(hr, 0) + cnt
            cat_totals[cat] = cat_totals.get(cat, 0) + cnt

        peak_hr = max(hour_totals.items(), key=lambda kv: kv[1]) if hour_totals else (None, 0)
        dom_cat = max(cat_totals.items(), key=lambda kv: kv[1]) if cat_totals else (None, 0)
        return {
            "peak_hour_utc": peak_hr[0],
            "peak_hour_flows": peak_hr[1],
            "dominant_category": dom_cat[0],
            "dominant_category_flows": dom_cat[1],
            "items": items,
        }

    async def system_profiles(self, filters: FilterParams):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.dst_ip is not None:
            clauses.append("dst_inet = %s::inet")
            params.append(str(filters.dst_ip))
        if filters.severity is not None:
            clauses.append("max_severity >= %s")
            params.append(filters.severity)
        if filters.attack_category is not None:
            clauses.append("dominant_attack_cat = %s")
            params.append(filters.attack_category)
        where = " AND ".join(clauses) or "TRUE"
        return await self._fetch(
            f"""
            SELECT dst_ip, dst_is_private, attack_flows, unique_attackers,
                   attack_types, max_severity, total_bytes, first_seen, last_seen,
                   peak_hour_utc, peak_hour_flows, dominant_attack_cat,
                   dominant_cat_flows, dominant_service
            FROM mart.mv_system_attack_profile
            WHERE {where}
            ORDER BY attack_flows DESC
            LIMIT %s OFFSET %s
            """,
            params + [min(filters.limit, 100), filters.offset],
        )

    async def system_timeline(self, ip: str, filters: FilterParams):
        profile_rows = await self._fetch(
            """
            SELECT dst_ip, dst_is_private, attack_flows, unique_attackers,
                   attack_types, max_severity, total_bytes, first_seen, last_seen,
                   peak_hour_utc, peak_hour_flows, dominant_attack_cat,
                   dominant_cat_flows, dominant_service
            FROM mart.mv_system_attack_profile
            WHERE dst_inet = %s::inet
            """,
            [ip],
        )
        clauses = ["dst_inet = %s::inet"]
        params: list[Any] = [ip]
        if filters.capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(filters.capture_session)
        if filters.attack_category is not None:
            clauses.append("attack_cat = %s")
            params.append(filters.attack_category)
        if filters.severity is not None:
            clauses.append("severity = %s")
            params.append(filters.severity)
        where = " AND ".join(clauses)
        timeline_rows = await self._fetch(
            f"""
            SELECT capture_session, hour_bucket, hour_utc, attack_cat,
                   severity, attack_flows, unique_attackers, total_bytes
            FROM mart.mv_system_hourly_attacks
            WHERE {where}
            ORDER BY capture_session, hour_bucket, attack_flows DESC
            """,
            params,
        )
        return {
            "ip": ip,
            "profile": profile_rows[0] if profile_rows else None,
            "timeline": timeline_rows,
        }

    async def _execute_write(self, query: str, params: list[Any]) -> dict | None:
        if self.pool is None:
            await self.start()
        async with self.pool.connection() as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "SELECT set_config('statement_timeout', %s, true)",
                    (f"{self.settings.query_timeout_ms}ms",),
                )
                await cursor.execute(query, params)
                row = await cursor.fetchone()
            await connection.commit()
            return row

    async def response_incidents(
        self,
        filters: FilterParams,
        *,
        status: str | None = None,
        asset_weight: float = 1.0,
    ):
        clauses: list[str] = []
        params: list[Any] = []
        if filters.capture_session is not None:
            clauses.append("i.capture_session = %s")
            params.append(filters.capture_session)
        if filters.src_ip is not None:
            clauses.append("i.src_inet = %s::inet")
            params.append(str(filters.src_ip))
        if filters.dst_ip is not None:
            clauses.append("i.dst_inet = %s::inet")
            params.append(str(filters.dst_ip))
        if filters.attack_category is not None:
            clauses.append("i.attack_cat = %s")
            params.append(filters.attack_category)
        if filters.severity is not None:
            clauses.append("i.severity = %s")
            params.append(filters.severity)
        if status:
            clauses.append("coalesce(r.status, 'new') = %s")
            params.append(status)
        where = " AND ".join(clauses) or "TRUE"

        key_expr = "md5(concat_ws('|', i.capture_session, i.window_5m, i.src_ip, i.dst_ip, i.attack_cat))"
        status_rows = await self._fetch(
            f"""
            SELECT coalesce(r.status, 'new') AS status, count(*)::int AS cnt
            FROM mart.mv_incidents i
            LEFT JOIN soc.incident_response r ON r.incident_key = {key_expr}
            GROUP BY 1
            """
        )
        status_counts = {row["status"]: row["cnt"] for row in status_rows}
        for key in ("new", "investigating", "contained", "resolved", "false_positive"):
            status_counts.setdefault(key, 0)

        count_rows = await self._fetch(
            f"""
            SELECT count(*)::int AS total
            FROM mart.mv_incidents i
            LEFT JOIN soc.incident_response r ON r.incident_key = {key_expr}
            WHERE {where}
            """,
            params,
        )
        rows = await self._fetch(
            f"""
            SELECT {key_expr} AS incident_key,
                   i.capture_session,
                   i.window_5m,
                   i.src_ip,
                   i.dst_ip,
                   i.attack_cat,
                   i.tactic,
                   i.severity,
                   i.flow_count,
                   i.distinct_ports,
                   i.total_bytes,
                   i.first_seen,
                   i.last_seen,
                   coalesce(r.status, 'new') AS status,
                   coalesce(r.asset_weight, %s)::double precision AS asset_weight,
                   r.assigned_to,
                   r.notes,
                   r.updated_at,
                   round(least(1.0, 0.55 + ln(greatest(i.flow_count, 1)) / 10.0)::numeric, 3)::double precision AS confidence,
                   round((least(1.0, 0.55 + ln(greatest(i.flow_count, 1)) / 10.0) * i.severity * coalesce(r.asset_weight, %s))::numeric, 2)::double precision AS priority_score,
                   i.recommended_action
            FROM mart.mv_incidents i
            LEFT JOIN soc.incident_response r ON r.incident_key = {key_expr}
            WHERE {where}
            ORDER BY priority_score DESC, i.flow_count DESC, i.window_5m DESC
            LIMIT %s OFFSET %s
            """,
            [asset_weight, asset_weight, *params, filters.limit, filters.offset],
        )
        return {
            "items": rows,
            "total": count_rows[0]["total"] if count_rows else 0,
            "status_counts": status_counts,
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def update_incident_triage(self, incident_key: str, payload):
        return await self._execute_write(
            """
            INSERT INTO soc.incident_response (
              incident_key, src_ip, dst_ip, attack_cat, window_5m,
              status, asset_weight, assigned_to, notes, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now())
            ON CONFLICT (incident_key) DO UPDATE SET
              status = EXCLUDED.status,
              asset_weight = EXCLUDED.asset_weight,
              assigned_to = EXCLUDED.assigned_to,
              notes = EXCLUDED.notes,
              updated_at = now()
            RETURNING incident_key, status, asset_weight, assigned_to, notes, updated_at
            """,
            [
                incident_key,
                payload.src_ip,
                payload.dst_ip,
                payload.attack_cat,
                payload.window_5m,
                payload.status,
                payload.asset_weight,
                payload.assigned_to,
                payload.notes,
            ],
        )

    async def olap_rollup(self):
        return await self._fetch(
            """
            SELECT CASE
                     WHEN GROUPING(capture_session) = 1 THEN 'GRAND_TOTAL'
                     WHEN GROUPING(full_date) = 1 THEN 'SESSION_SUBTOTAL'
                     WHEN GROUPING(hour_utc) = 1 THEN 'DATE_SUBTOTAL'
                     ELSE 'HOUR_DETAIL'
                   END AS rollup_level,
                   capture_session,
                   full_date::text AS full_date,
                   hour_utc,
                   sum(flow_count)::bigint AS total_flows,
                   sum(attack_flows)::bigint AS attack_flows,
                   round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2)::double precision AS attack_rate_pct,
                   sum(total_bytes)::bigint AS total_bytes
            FROM mart.mv_olap_cube
            GROUP BY ROLLUP (capture_session, full_date, hour_utc)
            ORDER BY GROUPING(capture_session) ASC, capture_session NULLS LAST,
                     GROUPING(full_date) ASC, full_date NULLS LAST,
                     GROUPING(hour_utc) ASC, hour_utc NULLS LAST
            """
        )

    async def olap_drilldown(
        self,
        *,
        level: str,
        session: int | None,
        full_date: str | None,
        hour_utc: int | None,
        attack_cat: str | None,
    ):
        hierarchy = ["capture_session", "full_date", "hour_utc", "attack_cat", "service"]
        col_map = {
            "capture_session": ("capture_session::text", "'Session ' || capture_session::text"),
            "full_date": ("full_date::text", "full_date::text"),
            "hour_utc": ("hour_utc::text", "lpad(hour_utc::text, 2, '0') || ':00 UTC'"),
            "attack_cat": ("attack_cat", "attack_cat"),
            "service": ("service", "service"),
        }
        key_expr, label_expr = col_map[level]
        clauses: list[str] = []
        params: list[Any] = []
        applied: dict[str, str] = {}

        if session is not None and level != "capture_session":
            clauses.append("capture_session = %s")
            params.append(session)
            applied["capture_session"] = str(session)
        if full_date is not None and level in {"hour_utc", "attack_cat", "service"}:
            clauses.append("full_date = %s::date")
            params.append(full_date)
            applied["full_date"] = full_date
        if hour_utc is not None and level in {"attack_cat", "service"}:
            clauses.append("hour_utc = %s")
            params.append(hour_utc)
            applied["hour_utc"] = str(hour_utc)
        if attack_cat is not None and level == "service":
            clauses.append("attack_cat = %s")
            params.append(attack_cat)
            applied["attack_cat"] = attack_cat

        where = " AND ".join(clauses) or "TRUE"
        rows = await self._fetch(
            f"""
            SELECT %s AS level,
                   {key_expr} AS key,
                   {label_expr} AS label,
                   sum(flow_count)::bigint AS total_flows,
                   sum(attack_flows)::bigint AS attack_flows,
                   round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2)::double precision AS attack_rate_pct,
                   round((sum(flow_count)::numeric / nullif(SUM(sum(flow_count)) OVER (), 0) * 100), 2)::double precision AS share_pct,
                   sum(total_bytes)::bigint AS total_bytes
            FROM mart.mv_olap_cube
            WHERE {where}
            GROUP BY {key_expr}, {label_expr}
            ORDER BY attack_flows DESC, total_flows DESC
            LIMIT 50
            """,
            [level, *params],
        )
        idx = hierarchy.index(level)
        next_level = hierarchy[idx + 1] if idx + 1 < len(hierarchy) else None
        return {
            "level": level,
            "next_level": next_level,
            "filters_applied": applied,
            "items": rows,
        }

    async def olap_slice(self, *, dimension: str, value: str, breakdown_by: str):
        allowed = {
            "capture_session": "capture_session::text",
            "proto": "proto",
            "service": "service",
            "attack_cat": "attack_cat",
            "tactic": "tactic",
            "severity": "severity::text",
        }
        dim_expr = allowed[dimension]
        brk_expr = allowed[breakdown_by]
        rows = await self._fetch(
            f"""
            SELECT {brk_expr} AS breakdown_key,
                   sum(flow_count)::bigint AS flow_count,
                   sum(attack_flows)::bigint AS attack_flows,
                   round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2)::double precision AS attack_rate_pct,
                   sum(total_bytes)::bigint AS total_bytes
            FROM mart.mv_olap_cube
            WHERE {dim_expr} = %s
            GROUP BY {brk_expr}
            ORDER BY attack_flows DESC, flow_count DESC
            LIMIT 30
            """,
            [value],
        )
        total_flows = sum(int(r["flow_count"]) for r in rows)
        total_attacks = sum(int(r["attack_flows"]) for r in rows)
        return {
            "dimension": dimension,
            "value": value,
            "breakdown_by": breakdown_by,
            "total_flows": total_flows,
            "total_attacks": total_attacks,
            "items": rows,
        }

    async def olap_dice(
        self,
        *,
        sessions: list[int] | None,
        protos: list[str] | None,
        services: list[str] | None,
        severities: list[int] | None,
        categories: list[str] | None,
        hour_min: int,
        hour_max: int,
        limit: int,
    ):
        clauses = ["hour_utc BETWEEN %s AND %s"]
        params: list[Any] = [hour_min, hour_max]
        if sessions:
            clauses.append("capture_session = ANY(%s)")
            params.append(sessions)
        if protos:
            clauses.append("proto = ANY(%s)")
            params.append([p.lower() for p in protos])
        if services:
            clauses.append("service = ANY(%s)")
            params.append([s.lower() for s in services])
        if severities:
            clauses.append("severity = ANY(%s)")
            params.append(severities)
        if categories:
            clauses.append("attack_cat = ANY(%s)")
            params.append(categories)
        where = " AND ".join(clauses)

        summary = await self._fetch(
            f"""
            SELECT coalesce(sum(flow_count), 0)::bigint AS total_flows,
                   coalesce(sum(attack_flows), 0)::bigint AS total_attacks
            FROM mart.mv_olap_cube
            WHERE {where}
            """,
            params,
        )
        rows = await self._fetch(
            f"""
            SELECT capture_session, proto, service, attack_cat, severity,
                   sum(flow_count)::bigint AS flow_count,
                   sum(attack_flows)::bigint AS attack_flows,
                   sum(total_bytes)::bigint AS total_bytes
            FROM mart.mv_olap_cube
            WHERE {where}
            GROUP BY capture_session, proto, service, attack_cat, severity
            ORDER BY attack_flows DESC, flow_count DESC
            LIMIT %s
            """,
            [*params, min(limit, 200)],
        )
        tf = int(summary[0]["total_flows"]) if summary else 0
        ta = int(summary[0]["total_attacks"]) if summary else 0
        return {
            "total_flows": tf,
            "total_attacks": ta,
            "attack_rate_pct": round((ta / tf * 100.0), 2) if tf else 0.0,
            "items": rows,
        }

    async def olap_analytics(self):
        top_cats = await self._fetch(
            """
            WITH ranked AS (
              SELECT capture_session,
                     attack_cat,
                     severity,
                     sum(attack_flows)::int AS attack_flows,
                     round((sum(attack_flows)::numeric / nullif(sum(sum(attack_flows)) OVER (PARTITION BY capture_session), 0) * 100), 2)::double precision AS share_pct,
                     ROW_NUMBER() OVER (PARTITION BY capture_session ORDER BY sum(attack_flows) DESC) AS rn,
                     DENSE_RANK() OVER (PARTITION BY capture_session ORDER BY sum(attack_flows) DESC) AS rank_in_session
              FROM mart.mv_olap_cube
              WHERE is_attack = 1
              GROUP BY capture_session, attack_cat, severity
            )
            SELECT capture_session, rank_in_session, attack_cat, severity, attack_flows, share_pct
            FROM ranked
            WHERE rn <= 3
            ORDER BY capture_session, rank_in_session
            """
        )
        hourly_growth = await self._fetch(
            """
            WITH hourly AS (
              SELECT capture_session, full_date, hour_utc,
                     sum(flow_count)::int AS total_flows,
                     sum(attack_flows)::int AS attack_flows
              FROM mart.mv_olap_cube
              GROUP BY capture_session, full_date, hour_utc
            )
            SELECT capture_session,
                   full_date::text AS full_date,
                   hour_utc,
                   total_flows,
                   attack_flows,
                   LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc) AS prev_hour_attacks,
                   round(((attack_flows - LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc))::numeric
                     / nullif(LAG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc), 0) * 100), 2)::double precision AS growth_pct,
                   SUM(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)::int AS cumulative_attacks,
                   round(AVG(attack_flows) OVER (PARTITION BY capture_session ORDER BY full_date, hour_utc ROWS BETWEEN 2 PRECEDING AND CURRENT ROW)::numeric, 1)::double precision AS moving_avg_3h
            FROM hourly
            ORDER BY capture_session, full_date, hour_utc
            """
        )
        pareto = await self._fetch(
            """
            WITH base AS (
              SELECT src_ip, attack_flows, category_count AS attack_types
              FROM mart.mv_multi_stage_attackers
            ),
            calc AS (
              SELECT src_ip, attack_flows, attack_types,
                     round((attack_flows::numeric / nullif(SUM(attack_flows) OVER (), 0) * 100), 2)::double precision AS share_pct,
                     round((SUM(attack_flows) OVER (ORDER BY attack_flows DESC, src_ip)::numeric / nullif(SUM(attack_flows) OVER (), 0) * 100), 2)::double precision AS cumulative_pct
              FROM base
            )
            SELECT src_ip, attack_flows, attack_types, share_pct, cumulative_pct,
                   CASE WHEN cumulative_pct <= 80.0 THEN 'Top 80%' ELSE 'Long Tail' END AS pareto_group
            FROM calc
            ORDER BY attack_flows DESC
            LIMIT 15
            """
        )
        quartiles = await self._fetch(
            """
            SELECT dst_ip, attack_flows, attack_types, unique_attackers, max_severity,
                   NTILE(4) OVER (ORDER BY attack_flows DESC) AS risk_quartile,
                   round((PERCENT_RANK() OVER (ORDER BY attack_flows ASC) * 100)::numeric, 2)::double precision AS percentile_rank
            FROM mart.mv_system_attack_profile
            ORDER BY attack_flows DESC
            LIMIT 20
            """
        )
        svc_vs_global = await self._fetch(
            """
            WITH service_rates AS (
              SELECT service,
                     sum(flow_count)::int AS total_flows,
                     sum(attack_flows)::int AS attack_flows,
                     round((sum(attack_flows)::numeric / nullif(sum(flow_count), 0) * 100), 2)::double precision AS attack_rate_pct
              FROM mart.mv_olap_cube
              GROUP BY service
            )
            SELECT service, total_flows, attack_flows, attack_rate_pct,
                   round((AVG(attack_rate_pct) OVER ())::numeric, 2)::double precision AS global_avg_rate_pct,
                   round((attack_rate_pct - AVG(attack_rate_pct) OVER ())::numeric, 2)::double precision AS diff_from_avg_pct
            FROM service_rates
            ORDER BY attack_rate_pct DESC
            """
        )
        return {
            "top_categories_by_session": top_cats,
            "hourly_growth": hourly_growth,
            "pareto_attackers": pareto,
            "host_quartiles": quartiles,
            "service_vs_global": svc_vs_global,
        }
