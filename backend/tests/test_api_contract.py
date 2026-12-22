def test_overview_contract(client):
    response = client.get("/api/v1/overview?capture_session=1&limit=20")
    assert response.status_code == 200
    body = response.json()
    assert body["total_flows"] == 10
    assert body["attack_flows"] == 3
    assert body["sessions"][0]["capture_session"] == 1


def test_all_read_routes_return_contracts(client):
    assert client.get("/api/v1/threats/by-category").json()[0]["attack_category"] == "Generic"
    assert client.get("/api/v1/sources-targets").json()[0]["max_severity"] == 3
    assert client.get("/api/v1/investigations/10.0.0.1").json()["events"] == []
    assert client.get("/api/v1/alerts").json()["items"] == []
    assert client.get("/api/v1/model-performance").json()["metrics"] == []


def test_invalid_filter_is_rejected(client):
    response = client.get("/api/v1/overview?limit=0")
    assert response.status_code == 422
    assert response.json()["code"] == "VALIDATION_ERROR"
    assert client.get("/api/v1/investigations/not-an-ip").status_code == 422


def test_end_before_start_is_rejected(client):
    response = client.get(
        "/api/v1/overview?start_ts=2024-01-02T00:00:00Z&end_ts=2024-01-01T00:00:00Z"
    )
    assert response.status_code == 422


def test_cors_allowlist(client):
    response = client.options(
        "/api/v1/overview",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
