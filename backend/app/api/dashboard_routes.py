from __future__ import annotations

import textwrap
import time
from typing import Any

from fastapi import APIRouter, Query, Request

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard-v2"])


def _hourly_where(
    *,
    capture_session: int | None = None,
    full_date: str | None = None,
    hour: int | None = None,
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    alias: str = "",
) -> tuple[str, list[Any]]:
    p = f"{alias}." if alias else ""
    clauses: list[str] = []
    params: list[Any] = []
    if capture_session is not None:
        clauses.append(f"{p}capture_session = %s")
        params.append(capture_session)
    if full_date:
        clauses.append(f"{p}full_date = %s::date")
        params.append(full_date)
    if hour is not None:
        clauses.append(f"{p}hour = %s")
        params.append(hour)
    if attack_cat:
        clauses.append(f"{p}attack_cat = %s")
        params.append(attack_cat)
    if proto:
        clauses.append(f"{p}proto = %s")
        params.append(proto.lower())
    if service:
        clauses.append(f"{p}service = %s")
        params.append(service.lower())
    return (" AND ".join(clauses) or "TRUE"), params


def _flow_where(
    *,
    capture_session: int | None = None,
    full_date: str | None = None,
    hour: int | None = None,
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    minute: str | None = None,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if capture_session is not None:
        clauses.append("capture_session = %s")
        params.append(capture_session)
    if full_date:
        clauses.append("full_date = %s::date")
        params.append(full_date)
    if hour is not None:
        clauses.append("hour = %s")
        params.append(hour)
    if attack_cat:
        clauses.append("attack_cat = %s")
        params.append(attack_cat)
    if proto:
        clauses.append("proto = %s")
        params.append(proto.lower())
    if service:
        clauses.append("service = %s")
        params.append(service.lower())
    if src_ip:
        clauses.append("src_inet = %s::inet")
        params.append(src_ip.strip())
    if dst_ip:
        clauses.append("dst_inet = %s::inet")
        params.append(dst_ip.strip())
    if minute:
        clauses.append("date_trunc('minute', start_ts AT TIME ZONE 'UTC') = %s::timestamp")
        params.append(minute)
    return (" AND ".join(clauses) or "TRUE"), params


def _repo(request: Request):
    return request.app.state.repository


async def _fetch(request: Request, query: str, params: list[Any] | None = None) -> list[dict]:
    repo = _repo(request)
    if not hasattr(repo, "_fetch"):
        return []
    started = time.perf_counter()
    rows = await repo._fetch(query, params)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    trace = getattr(request.state, "sql_trace", None)
    if trace is None:
        trace = []
        request.state.sql_trace = trace
    trace.append({
        "sql": textwrap.dedent(query).strip(),
        "params": [str(p) for p in (params or [])],
        "rows": len(rows),
        "elapsed_ms": elapsed_ms,
    })
    return rows


def _query_meta(request: Request) -> dict[str, Any]:
    trace = getattr(request.state, "sql_trace", [])
    total_ms = round(sum(t["elapsed_ms"] for t in trace), 2)
    return {
        "total_elapsed_ms": total_ms,
        "query_count": len(trace),
        "queries": trace,
    }


def _is_memory(request: Request) -> bool:
    return not hasattr(_repo(request), "_fetch")


@router.get("/filters")
async def dashboard_filters(request: Request):
    if _is_memory(request):
        return {
            "sessions": [1, 2],
            "dates": ["2015-01-22", "2015-02-18"],
            "hours": list(range(24)),
            "attack_cats": ["Normal", "Generic", "Exploits", "Fuzzers", "DoS", "Reconnaissance", "Analysis", "Backdoors", "Shellcode", "Worms"],
            "protos": ["tcp", "udp"],
            "services": ["none", "dns", "http", "ftp", "ssh"],
        }
    sessions = [r["capture_session"] for r in await _fetch(request, "SELECT DISTINCT capture_session FROM mart.mv_flow_hourly ORDER BY 1")]
    dates = [r["full_date"] for r in await _fetch(request, "SELECT DISTINCT full_date::text AS full_date FROM mart.mv_flow_hourly ORDER BY 1")]
    attack_cats = [r["attack_cat"] for r in await _fetch(request, "SELECT DISTINCT attack_cat FROM mart.mv_flow_hourly ORDER BY 1")]
    protos = [r["proto"] for r in await _fetch(request, "SELECT proto FROM mart.mv_flow_hourly GROUP BY proto ORDER BY sum(flows) DESC LIMIT 20")]
    services = [r["service"] for r in await _fetch(request, "SELECT service FROM mart.mv_flow_hourly GROUP BY service ORDER BY sum(flows) DESC LIMIT 20")]
    return {
        "sessions": sessions,
        "dates": dates,
        "hours": list(range(24)),
        "attack_cats": attack_cats,
        "protos": protos,
        "services": services,
    }


@router.get("/overview")
async def dashboard_overview(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
):
    if _is_memory(request):
        return {
            "kpi": {
                "total_flows": 2540047,
                "attack_flows": 321283,
                "normal_flows": 2218764,
                "attack_pct": 12.65,
                "unique_sources": 43,
                "unique_targets": 45,
                "total_bytes": 1234567890,
            },
            "attack_breakdown": [
                {"attack_cat": "Normal", "is_attack": False, "flows": 2218764, "bytes": 900000000},
                {"attack_cat": "Generic", "is_attack": True, "flows": 215481, "bytes": 150000000},
                {"attack_cat": "Exploits", "is_attack": True, "flows": 44525, "bytes": 90000000},
                {"attack_cat": "Worms", "is_attack": True, "flows": 174, "bytes": 500000},
            ],
            "coverage": [
                {"capture_session": 1, "min_ts": "2015-01-22T11:49:37Z", "max_ts": "2015-01-23T00:25:24Z", "span_hours": 12.6, "days": 2},
                {"capture_session": 2, "min_ts": "2015-02-18T00:23:28Z", "max_ts": "2015-02-18T12:21:08Z", "span_hours": 12.0, "days": 1},
            ],
            "peak_by_count": {"capture_session": 2, "full_date": "2015-02-18", "hour": 6, "attacks": 31000, "attack_pct": 21.4},
            "peak_by_pct": {"capture_session": 2, "full_date": "2015-02-18", "hour": 5, "attacks": 28000, "attack_pct": 24.8},
        }

    has_ip = bool(src_ip or dst_ip)
    if has_ip:
        where, params = _flow_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service, src_ip=src_ip, dst_ip=dst_ip,
        )
        kpi_rows = await _fetch(
            request,
            f"""
            SELECT count(*)::bigint AS total_flows,
                   count(*) FILTER (WHERE is_attack)::bigint AS attack_flows,
                   count(*) FILTER (WHERE NOT is_attack)::bigint AS normal_flows,
                   count(DISTINCT src_ip)::int AS unique_sources,
                   count(DISTINCT dst_ip)::int AS unique_targets,
                   coalesce(sum(bytes), 0)::bigint AS total_bytes
            FROM mart.v_flow WHERE {where}
            """,
            params,
        )
        breakdown = await _fetch(
            request,
            f"""
            SELECT attack_cat, is_attack, count(*)::bigint AS flows, coalesce(sum(bytes), 0)::bigint AS bytes
            FROM mart.v_flow WHERE {where}
            GROUP BY attack_cat, is_attack ORDER BY flows DESC
            """,
            params,
        )
        hourly_rows = await _fetch(
            request,
            f"""
            SELECT capture_session, full_date::text AS full_date, hour,
                   count(*)::bigint AS flows,
                   count(*) FILTER (WHERE is_attack)::bigint AS attacks,
                   round(100.0 * count(*) FILTER (WHERE is_attack) / nullif(count(*), 0), 2)::double precision AS attack_pct
            FROM mart.v_flow WHERE {where}
            GROUP BY capture_session, full_date, hour ORDER BY attacks DESC
            """,
            params,
        )
        coverage = await _fetch(
            request,
            f"""
            SELECT capture_session, min(start_ts) AS min_ts, max(start_ts) AS max_ts,
                   round((extract(epoch FROM (max(start_ts) - min(start_ts))) / 3600.0)::numeric, 2)::double precision AS span_hours,
                   count(DISTINCT full_date)::int AS days
            FROM mart.v_flow WHERE {where}
            GROUP BY capture_session ORDER BY capture_session
            """,
            params,
        )
    else:
        where, params = _hourly_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service,
        )
        kpi_rows = await _fetch(
            request,
            f"""
            SELECT coalesce(sum(flows), 0)::bigint AS total_flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attack_flows,
                   coalesce(sum(flows) FILTER (WHERE NOT is_attack), 0)::bigint AS normal_flows,
                   coalesce(sum(bytes), 0)::bigint AS total_bytes
            FROM mart.mv_flow_hourly WHERE {where}
            """,
            params,
        )
        host_clauses: list[str] = []
        host_params: list[Any] = []
        if capture_session is not None:
            host_clauses.append("capture_session = %s")
            host_params.append(capture_session)
        if attack_cat and attack_cat != "Normal":
            host_clauses.append("attack_cat = %s")
            host_params.append(attack_cat)
        h_where = " AND ".join(host_clauses) or "TRUE"
        h_rows = await _fetch(
            request,
            f"""
            SELECT count(DISTINCT src_ip)::int AS unique_sources,
                   count(DISTINCT dst_ip)::int AS unique_targets
            FROM mart.mv_host_attacks WHERE {h_where}
            """,
            host_params,
        )
        if kpi_rows and h_rows:
            kpi_rows[0]["unique_sources"] = h_rows[0]["unique_sources"]
            kpi_rows[0]["unique_targets"] = h_rows[0]["unique_targets"]
        breakdown = await _fetch(
            request,
            f"""
            SELECT attack_cat, is_attack, sum(flows)::bigint AS flows, sum(bytes)::bigint AS bytes
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY attack_cat, is_attack ORDER BY flows DESC
            """,
            params,
        )
        hourly_rows = await _fetch(
            request,
            f"""
            SELECT capture_session, full_date::text AS full_date, hour,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   round(100.0 * coalesce(sum(flows) FILTER (WHERE is_attack), 0) / nullif(sum(flows), 0), 2)::double precision AS attack_pct
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY capture_session, full_date, hour ORDER BY attacks DESC
            """,
            params,
        )
        coverage = await _fetch(
            request,
            f"""
            SELECT capture_session, min(min_ts) AS min_ts, max(max_ts) AS max_ts,
                   round((extract(epoch FROM (max(max_ts) - min(min_ts))) / 3600.0)::numeric, 2)::double precision AS span_hours,
                   count(DISTINCT full_date)::int AS days
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY capture_session ORDER BY capture_session
            """,
            params,
        )

    kpi = kpi_rows[0] if kpi_rows else {"total_flows": 0, "attack_flows": 0, "normal_flows": 0, "unique_sources": 0, "unique_targets": 0, "total_bytes": 0}
    total = int(kpi["total_flows"])
    attacks = int(kpi["attack_flows"])
    kpi["attack_pct"] = round((attacks / total * 100.0), 2) if total else 0.0
    peak_by_count = max(hourly_rows, key=lambda r: int(r["attacks"] or 0)) if hourly_rows else None
    peak_by_pct = max(hourly_rows, key=lambda r: float(r["attack_pct"] or 0)) if hourly_rows else None
    return {
        "kpi": kpi,
        "attack_breakdown": breakdown,
        "coverage": coverage,
        "peak_by_count": peak_by_count,
        "peak_by_pct": peak_by_pct,
        "query_meta": _query_meta(request),
    }


@router.get("/temporal")
async def dashboard_temporal(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
):
    if _is_memory(request):
        return {
            "hourly": [
                {"capture_session": 1, "full_date": "2015-01-22", "hour": 12, "flows": 100, "attacks": 20, "attack_pct": 20.0, "bytes": 50000, "is_partial": True},
                {"capture_session": 2, "full_date": "2015-02-18", "hour": 6, "flows": 200, "attacks": 45, "attack_pct": 22.5, "bytes": 90000, "is_partial": False},
            ],
            "anomaly_minutes": [
                {"capture_session": 2, "minute": "2015-02-18T06:15:00", "flows": 5000, "bytes": 80000000, "attacks": 1200, "z_flows": 4.2, "z_bytes": 3.5},
            ],
        }

    if src_ip or dst_ip or full_date or hour is not None or attack_cat or service:
        where, params = _flow_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service, src_ip=src_ip, dst_ip=dst_ip,
        )
        hourly = await _fetch(
            request,
            f"""
            SELECT capture_session, full_date::text AS full_date, hour,
                   count(*)::bigint AS flows,
                   count(*) FILTER (WHERE is_attack)::bigint AS attacks,
                   round(100.0 * count(*) FILTER (WHERE is_attack) / nullif(count(*), 0), 2)::double precision AS attack_pct,
                   coalesce(sum(bytes), 0)::bigint AS bytes,
                   min(start_ts) AS min_ts, max(start_ts) AS max_ts
            FROM mart.v_flow WHERE {where}
            GROUP BY capture_session, full_date, hour
            ORDER BY capture_session, full_date, hour
            """,
            params,
        )
    else:
        where, params = _hourly_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service,
        )
        hourly = await _fetch(
            request,
            f"""
            SELECT capture_session, full_date::text AS full_date, hour,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   round(100.0 * coalesce(sum(flows) FILTER (WHERE is_attack), 0) / nullif(sum(flows), 0), 2)::double precision AS attack_pct,
                   sum(bytes)::bigint AS bytes,
                   min(min_ts) AS min_ts, max(max_ts) AS max_ts
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY capture_session, full_date, hour
            ORDER BY capture_session, full_date, hour
            """,
            params,
        )

    # Mark partial first/last hours of each capture session
    by_session: dict[int, list[int]] = {}
    for idx, row in enumerate(hourly):
        by_session.setdefault(row["capture_session"], []).append(idx)
        row["is_partial"] = False
    for idxs in by_session.values():
        if idxs:
            hourly[idxs[0]]["is_partial"] = True
            hourly[idxs[-1]]["is_partial"] = True

    anom_clauses = ["is_anomaly = TRUE"]
    anom_params: list[Any] = []
    if capture_session is not None:
        anom_clauses.append("capture_session = %s")
        anom_params.append(capture_session)
    if full_date:
        anom_clauses.append("full_date = %s::date")
        anom_params.append(full_date)
    if hour is not None:
        anom_clauses.append("hour = %s")
        anom_params.append(hour)
    anom_where = " AND ".join(anom_clauses)
    anomaly_minutes = await _fetch(
        request,
        f"""
        SELECT capture_session, minute::text AS minute, flows, bytes, attacks, z_flows, z_bytes
        FROM mart.mv_flow_minute
        WHERE {anom_where}
        ORDER BY greatest(coalesce(z_flows, 0), coalesce(z_bytes, 0)) DESC
        LIMIT 30
        """,
        anom_params,
    )
    return {"hourly": hourly, "anomaly_minutes": anomaly_minutes, "query_meta": _query_meta(request)}


@router.get("/network")
async def dashboard_network(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
):
    if _is_memory(request):
        return {
            "protocols": [{"proto": "tcp", "flows": 100, "attacks": 25, "normal": 75, "attack_pct": 25.0}],
            "ports": [{"dst_port": 80, "proto": "tcp", "attacks": 20, "types": 3}],
        }

    if src_ip or dst_ip or full_date or hour is not None or attack_cat or service:
        where, params = _flow_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service, src_ip=src_ip, dst_ip=dst_ip,
        )
        protocols = await _fetch(
            request,
            f"""
            SELECT proto,
                   count(*)::bigint AS flows,
                   count(*) FILTER (WHERE is_attack)::bigint AS attacks,
                   count(*) FILTER (WHERE NOT is_attack)::bigint AS normal,
                   round(100.0 * count(*) FILTER (WHERE is_attack) / nullif(count(*), 0), 2)::double precision AS attack_pct
            FROM mart.v_flow WHERE {where}
            GROUP BY proto ORDER BY attacks DESC, flows DESC LIMIT 10
            """,
            params,
        )
        ports = await _fetch(
            request,
            f"""
            SELECT dst_port, proto, count(*)::bigint AS attacks, count(DISTINCT attack_cat)::int AS types
            FROM mart.v_flow WHERE is_attack AND dst_port > 0 AND {where}
            GROUP BY dst_port, proto ORDER BY attacks DESC LIMIT 15
            """,
            params,
        )
    else:
        where, params = _hourly_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service,
        )
        protocols = await _fetch(
            request,
            f"""
            SELECT proto,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   coalesce(sum(flows) FILTER (WHERE NOT is_attack), 0)::bigint AS normal,
                   round(100.0 * coalesce(sum(flows) FILTER (WHERE is_attack), 0) / nullif(sum(flows), 0), 2)::double precision AS attack_pct
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY proto ORDER BY attacks DESC, flows DESC LIMIT 10
            """,
            params,
        )
        p_clauses: list[str] = ["dst_port > 0"]
        p_params: list[Any] = []
        if capture_session is not None:
            p_clauses.append("capture_session = %s")
            p_params.append(capture_session)
        if proto:
            p_clauses.append("proto = %s")
            p_params.append(proto.lower())
        p_where = " AND ".join(p_clauses)
        ports = await _fetch(
            request,
            f"""
            SELECT dst_port, proto, sum(attacks)::bigint AS attacks, max(types)::int AS types
            FROM mart.mv_dst_port_attacks WHERE {p_where}
            GROUP BY dst_port, proto ORDER BY attacks DESC LIMIT 15
            """,
            p_params,
        )
    return {"protocols": protocols, "ports": ports, "query_meta": _query_meta(request)}


@router.get("/hosts")
async def dashboard_hosts(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    src_limit: int = Query(default=10, ge=1, le=500),
    dst_limit: int = Query(default=10, ge=1, le=500),
):
    if _is_memory(request):
        return {
            "top_sources": [{"src_ip": "175.45.176.1", "attacks": 500, "targets": 10, "types": 5}],
            "top_targets": [{"dst_ip": "149.171.126.10", "attacks": 400, "attack_bytes": 2500000, "sources": 4}],
        }

    if any([full_date, hour is not None, proto, service, src_ip, dst_ip]):
        where, params = _flow_where(
            capture_session=capture_session, full_date=full_date, hour=hour,
            attack_cat=attack_cat, proto=proto, service=service, src_ip=src_ip, dst_ip=dst_ip,
        )
        top_sources = await _fetch(
            request,
            f"""
            SELECT src_ip, count(*)::bigint AS attacks,
                   count(DISTINCT dst_ip)::int AS targets,
                   count(DISTINCT attack_cat)::int AS types
            FROM mart.v_flow WHERE is_attack AND {where}
            GROUP BY src_ip ORDER BY attacks DESC LIMIT %s
            """,
            [*params, src_limit],
        )
        top_targets = await _fetch(
            request,
            f"""
            SELECT dst_ip, count(*)::bigint AS attacks,
                   coalesce(sum(bytes), 0)::bigint AS attack_bytes,
                   count(DISTINCT src_ip)::int AS sources
            FROM mart.v_flow WHERE is_attack AND {where}
            GROUP BY dst_ip ORDER BY attacks DESC LIMIT %s
            """,
            [*params, dst_limit],
        )
    else:
        clauses: list[str] = []
        params = []
        if capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(capture_session)
        if attack_cat and attack_cat != "Normal":
            clauses.append("attack_cat = %s")
            params.append(attack_cat)
        where = " AND ".join(clauses) or "TRUE"
        top_sources = await _fetch(
            request,
            f"""
            SELECT src_ip, sum(attacks)::bigint AS attacks,
                   count(DISTINCT dst_ip)::int AS targets,
                   count(DISTINCT attack_cat)::int AS types
            FROM mart.mv_host_attacks WHERE {where}
            GROUP BY src_ip ORDER BY attacks DESC LIMIT %s
            """,
            [*params, src_limit],
        )
        top_targets = await _fetch(
            request,
            f"""
            SELECT dst_ip, sum(attacks)::bigint AS attacks,
                   sum(attack_bytes)::bigint AS attack_bytes,
                   count(DISTINCT src_ip)::int AS sources
            FROM mart.mv_host_attacks WHERE {where}
            GROUP BY dst_ip ORDER BY attacks DESC LIMIT %s
            """,
            [*params, dst_limit],
        )
    return {"top_sources": top_sources, "top_targets": top_targets, "query_meta": _query_meta(request)}


@router.get("/behavior")
async def dashboard_behavior(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
):
    if _is_memory(request):
        return {
            "profiles": [
                {"attack_cat": "Normal", "flows": 2218764, "dur_median": 0.02, "bytes_median": 1200, "bytes_p95": 15000, "pkts_median": 10, "src_dst_ratio": 0.4, "top_proto": "tcp", "top_service": "dns"},
                {"attack_cat": "DoS", "flows": 16353, "dur_median": 0.001, "bytes_median": 200, "bytes_p95": 4000, "pkts_median": 2, "src_dst_ratio": 3.5, "top_proto": "tcp", "top_service": "none"},
            ],
            "spikes": [
                {"capture_session": 2, "minute": "2015-02-18T06:15:00", "flows": 5000, "bytes": 80000000, "attacks": 1200, "z_flows": 4.2, "z_bytes": 3.5},
            ],
        }
    profiles = await _fetch(
        request,
        """
        SELECT attack_cat, flows, dur_median, bytes_median, bytes_p95,
               pkts_median, src_dst_ratio, top_proto, top_service
        FROM mart.mv_behavior_profile
        ORDER BY (attack_cat = 'Normal') DESC, flows DESC
        """,
    )
    clauses = ["is_anomaly = TRUE"]
    params: list[Any] = []
    if capture_session is not None:
        clauses.append("capture_session = %s")
        params.append(capture_session)
    where = " AND ".join(clauses)
    spikes = await _fetch(
        request,
        f"""
        SELECT capture_session, minute::text AS minute, flows, bytes, attacks, z_flows, z_bytes
        FROM mart.mv_flow_minute WHERE {where}
        ORDER BY minute ASC LIMIT 50
        """,
        params,
    )
    return {"profiles": profiles, "spikes": spikes, "query_meta": _query_meta(request)}


@router.get("/olap")
async def dashboard_olap(
    request: Request,
    mode: str = Query(default="hierarchy"),
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
):
    if _is_memory(request):
        return {
            "hierarchy": [{"key": "1", "label": "Đợt 1", "flows": 100, "attacks": 20, "bytes": 50000}],
            "pivot": [{"attack_cat": "DoS", "proto": "tcp", "attacks": 15, "flows": 15}],
            "level": "capture_session",
        }
    if mode == "pivot":
        clauses: list[str] = ["is_attack = TRUE"]
        params: list[Any] = []
        if capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(capture_session)
        if full_date:
            clauses.append("full_date = %s::date")
            params.append(full_date)
        if hour is not None:
            clauses.append("hour = %s")
            params.append(hour)
        where = " AND ".join(clauses)
        pivot = await _fetch(
            request,
            f"""
            SELECT attack_cat, proto, sum(flows)::bigint AS flows, sum(flows)::bigint AS attacks
            FROM mart.mv_flow_hourly WHERE {where}
            GROUP BY attack_cat, proto ORDER BY attacks DESC LIMIT 120
            """,
            params,
        )
        return {"pivot": pivot, "level": "pivot", "hierarchy": [], "query_meta": _query_meta(request)}

    # Hierarchy: capture_session -> full_date -> hour -> minute
    if capture_session is not None and full_date and hour is not None:
        rows = await _fetch(
            request,
            """
            SELECT minute::text AS key, to_char(minute, 'HH24:MI') AS label,
                   flows, attacks, bytes
            FROM mart.mv_flow_minute
            WHERE capture_session = %s AND full_date = %s::date AND hour = %s
            ORDER BY minute
            """,
            [capture_session, full_date, hour],
        )
        level = "minute"
    elif capture_session is not None and full_date:
        rows = await _fetch(
            request,
            """
            SELECT hour::text AS key, lpad(hour::text, 2, '0') || ':00 UTC' AS label,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   sum(bytes)::bigint AS bytes
            FROM mart.mv_flow_hourly
            WHERE capture_session = %s AND full_date = %s::date
            GROUP BY hour ORDER BY hour
            """,
            [capture_session, full_date],
        )
        level = "hour"
    elif capture_session is not None:
        rows = await _fetch(
            request,
            """
            SELECT full_date::text AS key, full_date::text AS label,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   sum(bytes)::bigint AS bytes
            FROM mart.mv_flow_hourly
            WHERE capture_session = %s
            GROUP BY full_date ORDER BY full_date
            """,
            [capture_session],
        )
        level = "full_date"
    else:
        rows = await _fetch(
            request,
            """
            SELECT capture_session::text AS key, 'Đợt ' || capture_session::text AS label,
                   sum(flows)::bigint AS flows,
                   coalesce(sum(flows) FILTER (WHERE is_attack), 0)::bigint AS attacks,
                   sum(bytes)::bigint AS bytes
            FROM mart.mv_flow_hourly
            GROUP BY capture_session ORDER BY capture_session
            """,
        )
        level = "capture_session"
    return {"level": level, "hierarchy": rows, "pivot": [], "query_meta": _query_meta(request)}


@router.get("/flows")
async def dashboard_flows(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    proto: str | None = None,
    service: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    minute: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    if _is_memory(request):
        return {"items": [], "limit": limit, "offset": offset}
    where, params = _flow_where(
        capture_session=capture_session, full_date=full_date, hour=hour,
        attack_cat=attack_cat, proto=proto, service=service,
        src_ip=src_ip, dst_ip=dst_ip, minute=minute,
    )
    items = await _fetch(
        request,
        f"""
        SELECT flow_id, start_ts, capture_session, src_ip, dst_ip, dst_port,
               proto, service, state, duration_s, sbytes, dbytes, bytes, pkts,
               attack_cat, severity, is_attack
        FROM mart.v_flow
        WHERE {where}
        ORDER BY is_attack DESC, start_ts DESC
        LIMIT %s OFFSET %s
        """,
        [*params, limit, offset],
    )
    return {"items": items, "limit": limit, "offset": offset, "query_meta": _query_meta(request)}
