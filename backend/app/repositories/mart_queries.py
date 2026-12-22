from __future__ import annotations

from backend.app.schemas.common import FilterParams


def where_clause(
    filters: FilterParams,
    *,
    alias: str = "f",
    src_col: str = "src_inet",
    dst_col: str = "dst_inet",
    category_col: str = "attack_cat",
    severity_col: str = "severity",
    include_category: bool = True,
    include_ip: bool = True,
    include_ts: bool = True,
) -> tuple[str, list]:
    clauses: list[str] = []
    values: list = []

    if filters.capture_session is not None:
        clauses.append(f"{alias}.capture_session = %s")
        values.append(filters.capture_session)
    if include_ts and filters.start_ts is not None:
        clauses.append(f"{alias}.start_ts >= %s")
        values.append(filters.start_ts)
    if include_ts and filters.end_ts is not None:
        clauses.append(f"{alias}.start_ts <= %s")
        values.append(filters.end_ts)
    if include_ip and filters.src_ip is not None:
        clauses.append(f"{alias}.{src_col} = %s::inet")
        values.append(str(filters.src_ip))
    if include_ip and filters.dst_ip is not None:
        clauses.append(f"{alias}.{dst_col} = %s::inet")
        values.append(str(filters.dst_ip))
    if include_category and filters.attack_category is not None:
        clauses.append(f"{alias}.{category_col} = %s")
        values.append(filters.attack_category)
    if include_category and filters.severity is not None:
        clauses.append(f"{alias}.{severity_col} = %s")
        values.append(filters.severity)

    return (" AND ".join(clauses) or "TRUE"), values
