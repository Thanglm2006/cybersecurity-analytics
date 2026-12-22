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
