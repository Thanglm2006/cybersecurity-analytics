def test_health_and_ready(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_openapi_contains_versioned_routes(client):
    document = client.get("/openapi.json").json()
    assert "/api/v1/overview" in document["paths"]
    assert "/api/v1/alerts" in document["paths"]
