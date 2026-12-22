from __future__ import annotations

from typing import Any

from backend.app.core.config import Settings, get_settings
from backend.app.repositories.mart_queries import where_clause
from backend.app.schemas.common import FilterParams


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
        query = f"""
            SELECT count(*)::int AS total_flows,
                   count(*) FILTER (WHERE f.label = 1)::int AS attack_flows
            FROM mart.v_flow_features f
            JOIN dw.dim_host hs ON hs.host_key = f.src_host_key
            JOIN dw.dim_host hd ON hd.host_key = f.dst_host_key
            LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = f.attack_key
            WHERE {where}
        """
        rows = await self._fetch(query, params)
        summary = rows[0] if rows else {"total_flows": 0, "attack_flows": 0}
        session_rows = await self._fetch(
            f"""
            SELECT f.capture_session, count(*)::int AS flow_count,
                   count(*) FILTER (WHERE f.label = 1)::int AS attack_count
            FROM mart.v_flow_features f
            JOIN dw.dim_host hs ON hs.host_key = f.src_host_key
            JOIN dw.dim_host hd ON hd.host_key = f.dst_host_key
            LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = f.attack_key
            WHERE {where}
            GROUP BY f.capture_session ORDER BY f.capture_session
            """, params,
        )
        total = summary["total_flows"]
        return {
            "total_flows": total,
            "attack_flows": summary["attack_flows"],
            "attack_rate": (summary["attack_flows"] / total) if total else 0.0,
            "sessions": session_rows,
        }

    async def threats_by_category(self, filters: FilterParams):
        where, params = where_clause(filters)
        return await self._fetch(
            f"""
            SELECT ac.attack_cat AS attack_category, count(*)::int AS flow_count,
                   ac.severity
            FROM mart.v_flow_features f
            JOIN dw.dim_host hs ON hs.host_key = f.src_host_key
            JOIN dw.dim_host hd ON hd.host_key = f.dst_host_key
            JOIN dw.dim_attack_category ac ON ac.attack_key = f.attack_key
            WHERE f.label = 1 AND {where}
            GROUP BY ac.attack_cat, ac.severity ORDER BY flow_count DESC
            """, params,
        )

    async def sources_targets(self, filters: FilterParams):
        where, params = where_clause(filters)
        return await self._fetch(
            f"""
            SELECT host(hs.ip) AS source_ip, host(hd.ip) AS destination_ip,
                   count(*)::int AS attack_flows, max(ac.severity)::int AS max_severity
            FROM mart.v_flow_features f
            JOIN dw.dim_host hs ON hs.host_key = f.src_host_key
            JOIN dw.dim_host hd ON hd.host_key = f.dst_host_key
            JOIN dw.dim_attack_category ac ON ac.attack_key = f.attack_key
            WHERE f.label = 1 AND {where}
            GROUP BY hs.ip, hd.ip ORDER BY attack_flows DESC
            LIMIT %s OFFSET %s
            """, params + [filters.limit, filters.offset],
        )

    async def investigation(self, ip: str, filters: FilterParams):
        where, extra = where_clause(filters)
        params: list[Any] = [ip, ip, *extra, filters.limit, filters.offset]
        return_rows = await self._fetch(
            f"""
            SELECT f.flow_id, f.start_ts, host(hs.ip) AS source_ip, host(hd.ip) AS destination_ip,
                   f.dst_port AS destination_port, f.proto AS protocol, f.service,
                   f.label, ac.attack_cat AS attack_category
            FROM mart.v_flow_features f
            JOIN dw.dim_host hs ON hs.host_key = f.src_host_key
            JOIN dw.dim_host hd ON hd.host_key = f.dst_host_key
            LEFT JOIN dw.dim_attack_category ac ON ac.attack_key = f.attack_key
            WHERE (hs.ip = %s::inet OR hd.ip = %s::inet) AND {where}
            ORDER BY f.start_ts DESC LIMIT %s OFFSET %s
            """, params,
        )
        return {"ip": ip, "total": len(return_rows), "events": return_rows, "limit": filters.limit, "offset": filters.offset}

    async def alerts(self, filters: FilterParams):
        rows = await self._fetch(
            """
            SELECT flow_id, scored_at, attack_score, anomaly_score, is_alert, priority,
                   start_ts, src_ip AS source_ip, dst_ip AS destination_ip,
                   attack_cat AS attack_category, severity
            FROM mart.v_alert_queue
            WHERE is_alert = TRUE
            ORDER BY priority DESC NULLS LAST, scored_at DESC
            LIMIT %s OFFSET %s
            """, [filters.limit, filters.offset],
        )
        return {"items": rows, "total": len(rows), "limit": filters.limit, "offset": filters.offset}

    async def model_performance(self, filters: FilterParams):
        return {"metrics": await self._fetch(
            """
            SELECT model_key, count(*)::int AS scored_count,
                   count(*) FILTER (WHERE is_alert)::int AS alert_count
            FROM dw.fact_detection GROUP BY model_key ORDER BY model_key
            """
        )}
