def test_health_and_ready(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_openapi_contains_versioned_routes(client):
    document = client.get("/openapi.json").json()
    for path in (
        "/api/v1/overview",
        "/api/v1/overview/timeline",
        "/api/v1/threats/by-category",
        "/api/v1/sources-targets",
        "/api/v1/sources-targets/summary",
        "/api/v1/investigations/{ip}",
        "/api/v1/alerts",
        "/api/v1/soc-rules",
        "/api/v1/model-performance",
        "/api/v1/security/mitre",
        "/api/v1/security/multi-stage",
        "/api/v1/security/network-posture",
        "/api/v1/security/protocol-profile",
        "/api/v1/security/port-evasion",
        "/api/v1/security/incidents",
        "/api/v1/security/peak-hours",
        "/api/v1/security/systems",
        "/api/v1/security/systems/{ip}/timeline",
        "/api/v1/response/playbook",
        "/api/v1/response/incidents",
        "/api/v1/response/incidents/{incident_key}",
        "/api/v1/olap/rollup",
        "/api/v1/olap/drilldown",
        "/api/v1/olap/slice",
        "/api/v1/olap/dice",
        "/api/v1/olap/analytics",
        "/api/v1/dashboard/filters",
        "/api/v1/dashboard/overview",
        "/api/v1/dashboard/temporal",
        "/api/v1/dashboard/network",
        "/api/v1/dashboard/hosts",
        "/api/v1/dashboard/behavior",
        "/api/v1/dashboard/olap",
        "/api/v1/dashboard/flows",
    ):
        assert path in document["paths"]
