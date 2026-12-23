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


class MitreTacticItem(BaseModel):
    capture_session: int
    tactic: str
    attack_cat: str
    severity: int
    attack_flows: int
    unique_attackers: int
    unique_victims: int
    total_bytes: int


class MultiStageAttacker(BaseModel):
    src_ip: str
    src_is_private: bool
    attack_flows: int
    tactic_count: int
    category_count: int
    victim_count: int
    max_severity: int
    tactics: list[str]
    categories: list[str]
    first_seen: datetime
    last_seen: datetime
    risk_score: float


class NetworkDirectionItem(BaseModel):
    capture_session: int
    direction: str
    total_flows: int
    attack_flows: int
    critical_flows: int
    high_flows: int
    total_sbytes: int
    total_dbytes: int


class ProtocolProfileItem(BaseModel):
    capture_session: int
    proto: str
    service: str
    is_attack: int
    flow_count: int
    avg_duration_s: float
    avg_sbytes: float
    avg_dbytes: float
    avg_packets: float
    avg_loss: float
    avg_byte_ratio: float


class PortEvasionItem(BaseModel):
    capture_session: int
    service: str
    dst_port: int
    flow_count: int
    attack_flows: int
    attack_rate_pct: float
    max_severity: int


class IncidentItem(BaseModel):
    capture_session: int
    window_5m: datetime
    src_ip: str
    dst_ip: str
    attack_cat: str
    tactic: str | None = None
    severity: int
    flow_count: int
    distinct_ports: int
    total_bytes: int
    first_seen: datetime
    last_seen: datetime
    recommended_action: str


class IncidentPage(BaseModel):
    items: list[IncidentItem]
    total: int
    limit: int
    offset: int


class PeakHourItem(BaseModel):
    capture_session: int
    hour_utc: int
    attack_cat: str
    severity: int
    attack_flows: int
    unique_attackers: int
    unique_victims: int
    total_bytes: int


class PeakHoursResponse(BaseModel):
    peak_hour_utc: int | None = None
    peak_hour_flows: int = 0
    dominant_category: str | None = None
    dominant_category_flows: int = 0
    items: list[PeakHourItem]


class SystemAttackProfile(BaseModel):
    dst_ip: str
    dst_is_private: bool
    attack_flows: int
    unique_attackers: int
    attack_types: int
    max_severity: int
    total_bytes: int
    first_seen: datetime
    last_seen: datetime
    peak_hour_utc: int
    peak_hour_flows: int
    dominant_attack_cat: str
    dominant_cat_flows: int
    dominant_service: str


class SystemHourlyItem(BaseModel):
    capture_session: int
    hour_bucket: datetime
    hour_utc: int
    attack_cat: str
    severity: int
    attack_flows: int
    unique_attackers: int
    total_bytes: int


class SystemTimelineResponse(BaseModel):
    ip: str
    profile: SystemAttackProfile | None = None
    timeline: list[SystemHourlyItem]


IncidentStatus = Literal["new", "investigating", "contained", "resolved", "false_positive"]


class PlaybookTier(BaseModel):
    severity: int
    label: str
    categories: list[str]
    summary_action: str
    steps: list[str]


class ResponseIncidentItem(BaseModel):
    incident_key: str
    capture_session: int
    window_5m: datetime
    src_ip: str
    dst_ip: str
    attack_cat: str
    tactic: str | None = None
    severity: int
    flow_count: int
    distinct_ports: int
    total_bytes: int
    first_seen: datetime
    last_seen: datetime
    status: IncidentStatus = "new"
    asset_weight: float = 1.0
    assigned_to: str | None = None
    notes: str | None = None
    updated_at: datetime | None = None
    confidence: float
    priority_score: float
    recommended_action: str


class ResponseIncidentPage(BaseModel):
    items: list[ResponseIncidentItem]
    total: int
    status_counts: dict[str, int]
    limit: int
    offset: int


class IncidentTriageUpdate(BaseModel):
    src_ip: str
    dst_ip: str
    attack_cat: str
    window_5m: datetime
    status: IncidentStatus = "investigating"
    asset_weight: float = Field(default=1.0, ge=0.5, le=5.0)
    assigned_to: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=500)


class OlapRollupRow(BaseModel):
    rollup_level: str
    capture_session: int | None = None
    full_date: str | None = None
    hour_utc: int | None = None
    total_flows: int
    attack_flows: int
    attack_rate_pct: float
    total_bytes: int


class OlapDrilldownRow(BaseModel):
    level: str
    key: str
    label: str
    total_flows: int
    attack_flows: int
    attack_rate_pct: float
    share_pct: float
    total_bytes: int


class OlapDrilldownResponse(BaseModel):
    level: str
    next_level: str | None = None
    filters_applied: dict[str, str]
    items: list[OlapDrilldownRow]


class OlapSliceRow(BaseModel):
    breakdown_key: str
    flow_count: int
    attack_flows: int
    attack_rate_pct: float
    total_bytes: int


class OlapSliceResponse(BaseModel):
    dimension: str
    value: str
    breakdown_by: str
    total_flows: int
    total_attacks: int
    items: list[OlapSliceRow]


class OlapDiceRow(BaseModel):
    capture_session: int
    proto: str
    service: str
    attack_cat: str
    severity: int
    flow_count: int
    attack_flows: int
    total_bytes: int


class OlapDiceResponse(BaseModel):
    total_flows: int
    total_attacks: int
    attack_rate_pct: float
    items: list[OlapDiceRow]


class OlapAnalyticsResponse(BaseModel):
    top_categories_by_session: list[dict]
    hourly_growth: list[dict]
    pareto_attackers: list[dict]
    host_quartiles: list[dict]
    service_vs_global: list[dict]
