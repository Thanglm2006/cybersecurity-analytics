from __future__ import annotations

from datetime import datetime
from typing import Literal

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


class SeverityCount(BaseModel):
    severity: int
    label: str
    flow_count: int


class OverviewResponse(BaseModel):
    total_flows: int
    attack_flows: int
    attack_rate: float
    sessions: list[SessionSummary]
    severity_breakdown: list[SeverityCount] = Field(default_factory=list)


class TimelinePoint(BaseModel):
    capture_session: int
    hour_bucket: datetime
    total_flows: int
    attack_flows: int
    severity_critical: int = 0
    severity_high: int = 0
    severity_medium: int = 0
    severity_low: int = 0
    total_bytes: int = 0


class SourceTargetItem(BaseModel):
    source_ip: str
    destination_ip: str
    attack_flows: int
    max_severity: int


class HostRiskItem(BaseModel):
    ip: str
    attack_flows: int
    attack_types: int = 0
    counterparts: int = 0
    max_severity: int = 0


class ServiceRiskItem(BaseModel):
    service: str
    capture_session: int | None = None
    total_flows: int
    attack_flows: int
    max_severity: int


class SourcesTargetsSummary(BaseModel):
    top_sources: list[HostRiskItem]
    top_targets: list[HostRiskItem]
    top_services: list[ServiceRiskItem]
    matrix: list[SourceTargetItem]


class AlertItem(BaseModel):
    flow_id: int
    model_key: int | None = None
    model_name: str | None = None
    scored_at: datetime
    attack_score: float | None = None
    anomaly_score: float | None = None
    is_alert: bool | None = None
    priority: int | None = None
    start_ts: datetime
    capture_session: int | None = None
    source_ip: str
    destination_ip: str
    attack_category: str | None = None
    severity: int | None = None
    true_label: int | None = None
    true_attack_cat: str | None = None


class AlertPage(BaseModel):
    items: list[AlertItem]
    total: int
    limit: int
    offset: int


class FlowEvent(BaseModel):
    flow_id: int
    start_ts: datetime
    capture_session: int | None = None
    source_ip: str
    destination_ip: str
    src_port: int | None = None
    destination_port: int
    protocol: str
    service: str
    state: str | None = None
    duration_s: float | None = None
    sbytes: int | None = None
    dbytes: int | None = None
    label: int
    attack_category: str | None = None
    severity: int | None = None


class InvestigationResponse(BaseModel):
    ip: str
    total: int
    attack_flows: int = 0
    total_sbytes: int = 0
    total_dbytes: int = 0
    top_ports: list[dict[str, int]] = Field(default_factory=list)
    events: list[FlowEvent]
    limit: int
    offset: int


class SocRuleSummary(BaseModel):
    rule: Literal["port_scan", "dos", "brute_force", "data_exfiltration", "beaconing", "worm_spread"]
    title: str
    description: str
    alert_count: int
    sample_events: list[dict] = Field(default_factory=list)


class ModelMetric(BaseModel):
    model_key: int
    model_name: str | None = None
    model_version: str | None = None
    model_task: str | None = None
    threshold: float | None = None
    scored_count: int
    alert_count: int
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    fpr: float = 0.0
    false_alerts_per_hour: float = 0.0


class ModelPerformanceResponse(BaseModel):
    metrics: list[ModelMetric]
    offline_evaluation: dict | None = None
