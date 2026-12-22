from __future__ import annotations

from backend.app.schemas.common import FilterParams


def where_clause(filters: FilterParams, alias: str = "f", source_alias: str = "hs", destination_alias: str = "hd") -> tuple[str, list]:
    clauses: list[str] = []
    values: list = []
    if filters.capture_session is not None:
        clauses.append(f"{alias}.capture_session = %s")
        values.append(filters.capture_session)
    if filters.start_ts is not None:
        clauses.append(f"{alias}.start_ts >= %s")
        values.append(filters.start_ts)
    if filters.end_ts is not None:
        clauses.append(f"{alias}.start_ts <= %s")
        values.append(filters.end_ts)
    if filters.src_ip is not None:
        clauses.append(f"{source_alias}.ip = %s::inet")
        values.append(str(filters.src_ip))
    if filters.dst_ip is not None:
        clauses.append(f"{destination_alias}.ip = %s::inet")
        values.append(str(filters.dst_ip))
    if filters.attack_category is not None:
        clauses.append("ac.attack_cat = %s")
        values.append(filters.attack_category)
    if filters.severity is not None:
        clauses.append("ac.severity = %s")
        values.append(filters.severity)
    return (" AND ".join(clauses) or "TRUE"), values
