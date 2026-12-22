from datetime import datetime

from fastapi import Query, Request
from pydantic import IPvAnyAddress

from backend.app.repositories.base import Repository
from backend.app.schemas.common import FilterParams


class FilterValidationError(Exception):
    def __init__(self, message: str):
        self.message = message


def get_repository(request: Request) -> Repository:
    return request.app.state.repository


def validated_filters(
    capture_session: int | None = Query(default=None, ge=1, le=2),
    start_ts: datetime | None = None,
    end_ts: datetime | None = None,
    src_ip: IPvAnyAddress | None = None,
    dst_ip: IPvAnyAddress | None = None,
    attack_category: str | None = Query(default=None, min_length=1, max_length=40),
    severity: int | None = Query(default=None, ge=1, le=4),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> FilterParams:
    filters = FilterParams(
        capture_session=capture_session,
        start_ts=start_ts,
        end_ts=end_ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        attack_category=attack_category,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    if filters.start_ts is not None and filters.end_ts is not None and filters.end_ts < filters.start_ts:
        raise FilterValidationError("end_ts must be greater than or equal to start_ts")
    return filters
