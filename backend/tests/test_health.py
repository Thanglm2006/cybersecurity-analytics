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
    ):
        assert path in document["paths"]
