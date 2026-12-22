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
        }

    async def threats_by_category(self, filters: FilterParams):
        return [{"attack_category": "Generic", "flow_count": 2, "severity": 2}]

    async def sources_targets(self, filters: FilterParams):
        return [{"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "attack_flows": 2, "max_severity": 3}]

    async def investigation(self, ip: str, filters: FilterParams):
        return {"ip": ip, "total": 0, "events": [], "limit": filters.limit, "offset": filters.offset}

    async def alerts(self, filters: FilterParams):
        return {"items": [], "total": 0, "limit": filters.limit, "offset": filters.offset}

    async def model_performance(self, filters: FilterParams):
        return {"metrics": []}
