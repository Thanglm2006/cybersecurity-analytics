from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, IPvAnyAddress


class FilterParams(BaseModel):
    capture_session: int | None = Field(default=None, ge=1, le=2)
    start_ts: datetime | None = None
    end_ts: datetime | None = None
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    attack_category: str | None = Field(default=None, min_length=1, max_length=40)
    severity: int | None = Field(default=None, ge=1, le=4)
    limit: int = Field(default=100, ge=1, le=1000)
    offset: int = Field(default=0, ge=0)

class SessionSummary(BaseModel):
    capture_session: int
    flow_count: int
    attack_count: int


class CategoryCount(BaseModel):
    attack_category: str
    flow_count: int
    severity: int


class OverviewResponse(BaseModel):
    total_flows: int
    attack_flows: int
    attack_rate: float
    sessions: list[SessionSummary]


class SourceTargetItem(BaseModel):
    source_ip: str
    destination_ip: str
    attack_flows: int
    max_severity: int


class AlertItem(BaseModel):
    flow_id: int
    scored_at: datetime
    attack_score: float | None = None
    anomaly_score: float | None = None
    is_alert: bool | None = None
    priority: int | None = None
    start_ts: datetime
    source_ip: str
    destination_ip: str
    attack_category: str | None = None
    severity: int | None = None


class AlertPage(BaseModel):
    items: list[AlertItem]
    total: int
    limit: int
    offset: int


class FlowEvent(BaseModel):
    flow_id: int
    start_ts: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    service: str
    label: int
    attack_category: str | None = None


class InvestigationResponse(BaseModel):
    ip: str
    total: int
    events: list[FlowEvent]
    limit: int
    offset: int


class ModelMetric(BaseModel):
    model_key: int
    alert_count: int
    scored_count: int


class ModelPerformanceResponse(BaseModel):
    metrics: list[ModelMetric]
