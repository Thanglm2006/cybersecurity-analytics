from __future__ import annotations

from backend.app.schemas.common import FilterParams


class InMemoryRepository:
    def __init__(self):
        self.started = False

    async def start(self):
        self.started = True

    async def close(self):
        self.started = False

    async def ready(self):
        return self.started

    async def overview(self, filters: FilterParams):
        return {
            "total_flows": 10,
            "attack_flows": 3,
            "attack_rate": 0.3,
            "sessions": [
                {"capture_session": 1, "flow_count": 6, "attack_count": 2},
                {"capture_session": 2, "flow_count": 4, "attack_count": 1},
            ],
            "severity_breakdown": [
                {"severity": 1, "label": "Low", "flow_count": 1},
                {"severity": 2, "label": "Medium", "flow_count": 1},
                {"severity": 3, "label": "High", "flow_count": 1},
            ],
        }

    async def timeline(self, filters: FilterParams):
        return [
            {
                "capture_session": 1,
                "hour_bucket": "2015-01-22T12:00:00Z",
                "total_flows": 6,
                "attack_flows": 2,
                "severity_critical": 0,
                "severity_high": 1,
                "severity_medium": 1,
                "severity_low": 0,
                "total_bytes": 12450,
            },
            {
                "capture_session": 2,
                "hour_bucket": "2015-02-18T00:00:00Z",
                "total_flows": 4,
                "attack_flows": 1,
                "severity_critical": 0,
                "severity_high": 0,
                "severity_medium": 0,
                "severity_low": 1,
                "total_bytes": 8200,
            },
        ]

    async def threats_by_category(self, filters: FilterParams):
        return [{"attack_category": "Generic", "flow_count": 2, "severity": 2}]

    async def sources_targets(self, filters: FilterParams):
        return [{"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "attack_flows": 2, "max_severity": 3}]

    async def sources_targets_summary(self, filters: FilterParams):
        return {
            "top_sources": [{"ip": "10.0.0.1", "attack_flows": 2, "attack_types": 1, "counterparts": 1, "max_severity": 3}],
            "top_targets": [{"ip": "10.0.0.2", "attack_flows": 2, "attack_types": 1, "counterparts": 1, "max_severity": 3}],
            "top_services": [{"service": "http", "capture_session": 1, "total_flows": 5, "attack_flows": 2, "max_severity": 3}],
            "matrix": [{"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "attack_flows": 2, "max_severity": 3}],
        }

    async def investigation(self, ip: str, filters: FilterParams):
        return {
            "ip": ip,
            "total": 0,
            "attack_flows": 0,
            "total_sbytes": 0,
            "total_dbytes": 0,
            "top_ports": [],
            "events": [],
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def alerts(self, filters: FilterParams):
        return {"items": [], "total": 0, "limit": filters.limit, "offset": filters.offset}

    async def soc_rules(self, filters: FilterParams):
        return [
            {
                "rule": "port_scan",
                "title": "Port Scan",
                "description": "1 source touching > 20 distinct destination ports in 1 minute",
                "alert_count": 0,
                "sample_events": [],
            }
        ]

    async def model_performance(self, filters: FilterParams):
        return {"metrics": [], "offline_evaluation": None}

    async def mitre_tactics(self, filters: FilterParams):
        return [
            {
                "capture_session": 1,
                "tactic": "Reconnaissance",
                "attack_cat": "Reconnaissance",
                "severity": 1,
                "attack_flows": 2,
                "unique_attackers": 1,
                "unique_victims": 1,
                "total_bytes": 4200,
            }
        ]

    async def multi_stage_attackers(self, filters: FilterParams):
        return [
            {
                "src_ip": "10.0.0.1",
                "src_is_private": True,
                "attack_flows": 3,
                "tactic_count": 2,
                "category_count": 2,
                "victim_count": 1,
                "max_severity": 3,
                "tactics": ["Initial Access / Execution", "Reconnaissance"],
                "categories": ["Exploits", "Reconnaissance"],
                "first_seen": "2015-01-22T12:00:00Z",
                "last_seen": "2015-01-22T12:05:00Z",
                "risk_score": 111.6,
            }
        ]

    async def network_posture(self, filters: FilterParams):
        return [
            {
                "capture_session": 1,
                "direction": "Ingress (External -> Internal)",
                "total_flows": 6,
                "attack_flows": 2,
                "critical_flows": 0,
                "high_flows": 1,
                "total_sbytes": 5000,
                "total_dbytes": 3000,
            }
        ]

    async def protocol_profile(self, filters: FilterParams):
        return [
            {
                "capture_session": 1,
                "proto": "tcp",
                "service": "http",
                "is_attack": 1,
                "flow_count": 2,
                "avg_duration_s": 0.45,
                "avg_sbytes": 1500.0,
                "avg_dbytes": 800.0,
                "avg_packets": 10.0,
                "avg_loss": 0.5,
                "avg_byte_ratio": 1.88,
            }
        ]

    async def port_evasion(self, filters: FilterParams):
        return [
            {
                "capture_session": 1,
                "service": "http",
                "dst_port": 8888,
                "flow_count": 10,
                "attack_flows": 8,
                "attack_rate_pct": 80.0,
                "max_severity": 3,
            }
        ]

    async def incidents(self, filters: FilterParams):
        return {
            "items": [
                {
                    "capture_session": 1,
                    "window_5m": "2015-01-22T12:00:00Z",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "attack_cat": "Exploits",
                    "tactic": "Initial Access / Execution",
                    "severity": 3,
                    "flow_count": 2,
                    "distinct_ports": 1,
                    "total_bytes": 4200,
                    "first_seen": "2015-01-22T12:00:00Z",
                    "last_seen": "2015-01-22T12:03:00Z",
                    "recommended_action": "Chặn nguồn, kiểm tra bản vá, giới hạn tốc độ",
                }
            ],
            "total": 1,
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def peak_hours(self, filters: FilterParams):
        return {
            "peak_hour_utc": 12,
            "peak_hour_flows": 2,
            "dominant_category": "Generic",
            "dominant_category_flows": 2,
            "items": [
                {
                    "capture_session": 1,
                    "hour_utc": 12,
                    "attack_cat": "Generic",
                    "severity": 2,
                    "attack_flows": 2,
                    "unique_attackers": 1,
                    "unique_victims": 1,
                    "total_bytes": 4000,
                }
            ],
        }

    async def system_profiles(self, filters: FilterParams):
        return [
            {
                "dst_ip": "10.0.0.2",
                "dst_is_private": True,
                "attack_flows": 2,
                "unique_attackers": 1,
                "attack_types": 1,
                "max_severity": 3,
                "total_bytes": 4000,
                "first_seen": "2015-01-22T12:00:00Z",
                "last_seen": "2015-01-22T12:30:00Z",
                "peak_hour_utc": 12,
                "peak_hour_flows": 2,
                "dominant_attack_cat": "Generic",
                "dominant_cat_flows": 2,
                "dominant_service": "http",
            }
        ]

    async def system_timeline(self, ip: str, filters: FilterParams):
        return {
            "ip": ip,
            "profile": (await self.system_profiles(filters))[0],
            "timeline": [
                {
                    "capture_session": 1,
                    "hour_bucket": "2015-01-22T12:00:00Z",
                    "hour_utc": 12,
                    "attack_cat": "Generic",
                    "severity": 2,
                    "attack_flows": 2,
                    "unique_attackers": 1,
                    "total_bytes": 4000,
                }
            ],
        }

    async def response_incidents(self, filters: FilterParams, *, status: str | None = None, asset_weight: float = 1.0):
        item = {
            "incident_key": "demo-inc-1",
            "capture_session": 1,
            "window_5m": "2015-01-22T12:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "attack_cat": "Backdoors",
            "tactic": "Persistence",
            "severity": 4,
            "flow_count": 12,
            "distinct_ports": 2,
            "total_bytes": 9600,
            "first_seen": "2015-01-22T12:00:00Z",
            "last_seen": "2015-01-22T12:04:00Z",
            "status": "new",
            "asset_weight": asset_weight,
            "assigned_to": None,
            "notes": None,
            "updated_at": None,
            "confidence": 0.798,
            "priority_score": round(0.798 * 4 * asset_weight, 2),
            "recommended_action": "Cô lập máy đích, điều tra ngay",
        }
        items = [item] if (not status or status == "new") else []
        return {
            "items": items,
            "total": len(items),
            "status_counts": {"new": 1, "investigating": 0, "contained": 0, "resolved": 0, "false_positive": 0},
            "limit": filters.limit,
            "offset": filters.offset,
        }

    async def update_incident_triage(self, incident_key: str, payload):
        return {
            "incident_key": incident_key,
            "status": payload.status,
            "asset_weight": payload.asset_weight,
            "assigned_to": payload.assigned_to,
            "notes": payload.notes,
            "updated_at": "2026-12-23T00:00:00Z",
        }

    async def olap_rollup(self):
        return [
            {"rollup_level": "GRAND_TOTAL", "capture_session": None, "full_date": None, "hour_utc": None, "total_flows": 10, "attack_flows": 3, "attack_rate_pct": 30.0, "total_bytes": 12000},
            {"rollup_level": "SESSION_SUBTOTAL", "capture_session": 1, "full_date": None, "hour_utc": None, "total_flows": 6, "attack_flows": 2, "attack_rate_pct": 33.33, "total_bytes": 7000},
            {"rollup_level": "DATE_SUBTOTAL", "capture_session": 1, "full_date": "2015-01-22", "hour_utc": None, "total_flows": 6, "attack_flows": 2, "attack_rate_pct": 33.33, "total_bytes": 7000},
            {"rollup_level": "HOUR_DETAIL", "capture_session": 1, "full_date": "2015-01-22", "hour_utc": 12, "total_flows": 6, "attack_flows": 2, "attack_rate_pct": 33.33, "total_bytes": 7000},
        ]

    async def olap_drilldown(self, *, level: str, session: int | None, full_date: str | None, hour_utc: int | None, attack_cat: str | None):
        hierarchy = ["capture_session", "full_date", "hour_utc", "attack_cat", "service"]
        idx = hierarchy.index(level)
        return {
            "level": level,
            "next_level": hierarchy[idx + 1] if idx + 1 < len(hierarchy) else None,
            "filters_applied": {},
            "items": [
                {"level": level, "key": "1", "label": "Session 1", "total_flows": 6, "attack_flows": 2, "attack_rate_pct": 33.33, "share_pct": 60.0, "total_bytes": 7000}
            ],
        }

    async def olap_slice(self, *, dimension: str, value: str, breakdown_by: str):
        return {
            "dimension": dimension,
            "value": value,
            "breakdown_by": breakdown_by,
            "total_flows": 10,
            "total_attacks": 3,
            "items": [
                {"breakdown_key": "tcp", "flow_count": 7, "attack_flows": 2, "attack_rate_pct": 28.57, "total_bytes": 9000}
            ],
        }

    async def olap_dice(self, *, sessions, protos, services, severities, categories, hour_min, hour_max, limit):
        return {
            "total_flows": 6,
            "total_attacks": 2,
            "attack_rate_pct": 33.33,
            "items": [
                {"capture_session": 1, "proto": "tcp", "service": "http", "attack_cat": "Exploits", "severity": 3, "flow_count": 2, "attack_flows": 2, "total_bytes": 4000}
            ],
        }

    async def olap_analytics(self):
        return {
            "top_categories_by_session": [
                {"capture_session": 1, "rank_in_session": 1, "attack_cat": "Generic", "severity": 2, "attack_flows": 2, "share_pct": 66.67}
            ],
            "hourly_growth": [
                {"capture_session": 1, "full_date": "2015-01-22", "hour_utc": 12, "total_flows": 6, "attack_flows": 2, "prev_hour_attacks": None, "growth_pct": None, "cumulative_attacks": 2, "moving_avg_3h": 2.0}
            ],
            "pareto_attackers": [
                {"src_ip": "10.0.0.1", "attack_flows": 3, "attack_types": 2, "share_pct": 100.0, "cumulative_pct": 100.0, "pareto_group": "Long Tail"}
            ],
            "host_quartiles": [
                {"dst_ip": "10.0.0.2", "attack_flows": 2, "attack_types": 1, "unique_attackers": 1, "max_severity": 3, "risk_quartile": 1, "percentile_rank": 100.0}
            ],
            "service_vs_global": [
                {"service": "http", "total_flows": 5, "attack_flows": 2, "attack_rate_pct": 40.0, "global_avg_rate_pct": 40.0, "diff_from_avg_pct": 0.0}
            ],
        }
