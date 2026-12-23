def test_overview_contract(client):
    response = client.get("/api/v1/overview?capture_session=1&limit=20")
    assert response.status_code == 200
    body = response.json()
    assert body["total_flows"] == 10
    assert body["attack_flows"] == 3
    assert body["sessions"][0]["capture_session"] == 1
    assert len(body["severity_breakdown"]) == 3


def test_all_read_routes_return_contracts(client):
    assert len(client.get("/api/v1/overview/timeline").json()) == 2
    assert client.get("/api/v1/threats/by-category").json()[0]["attack_category"] == "Generic"
    assert client.get("/api/v1/sources-targets").json()[0]["max_severity"] == 3
    summary = client.get("/api/v1/sources-targets/summary").json()
    assert summary["top_sources"][0]["ip"] == "10.0.0.1"
    assert summary["top_services"][0]["service"] == "http"
    assert client.get("/api/v1/investigations/10.0.0.1").json()["events"] == []
    assert client.get("/api/v1/alerts").json()["items"] == []
    assert client.get("/api/v1/soc-rules").json()[0]["rule"] == "port_scan"
    perf = client.get("/api/v1/model-performance").json()
    assert perf["metrics"] == []
    assert "offline_evaluation" in perf
    assert client.get("/api/v1/security/mitre").json()[0]["tactic"] == "Reconnaissance"
    assert client.get("/api/v1/security/multi-stage").json()[0]["tactic_count"] == 2
    assert "East-West" in client.get("/api/v1/security/network-posture").json()[0]["direction"] or "Ingress" in client.get("/api/v1/security/network-posture").json()[0]["direction"]
    assert client.get("/api/v1/security/protocol-profile").json()[0]["proto"] == "tcp"
    assert client.get("/api/v1/security/port-evasion").json()[0]["dst_port"] == 8888
    assert client.get("/api/v1/security/incidents").json()["items"][0]["recommended_action"]
    assert client.get("/api/v1/security/peak-hours").json()["peak_hour_utc"] == 12
    assert client.get("/api/v1/security/systems").json()[0]["dominant_attack_cat"] == "Generic"
    assert client.get("/api/v1/security/systems/10.0.0.2/timeline").json()["timeline"][0]["hour_utc"] == 12
    assert len(client.get("/api/v1/response/playbook").json()) == 4
    assert client.get("/api/v1/response/incidents").json()["items"][0]["priority_score"] > 0
    patched = client.patch(
        "/api/v1/response/incidents/demo-inc-1",
        json={
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "attack_cat": "Backdoors",
            "window_5m": "2015-01-22T12:00:00Z",
            "status": "contained",
            "asset_weight": 2.0,
            "notes": "Isolated host",
        },
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "contained"
    assert client.get("/api/v1/olap/rollup").json()[0]["rollup_level"] == "GRAND_TOTAL"
    assert client.get("/api/v1/olap/drilldown?level=capture_session").json()["next_level"] == "full_date"
    assert client.get("/api/v1/olap/slice?dimension=capture_session&value=2&breakdown_by=attack_cat").json()["total_flows"] == 10
    assert client.get("/api/v1/olap/dice?sessions=1,2&protos=tcp&severities=3,4").json()["total_attacks"] == 2
    assert len(client.get("/api/v1/olap/analytics").json()["pareto_attackers"]) == 1
    assert client.get("/api/v1/dashboard/filters").status_code == 200
    assert client.get("/api/v1/dashboard/overview").json()["kpi"]["total_flows"] > 0
    assert client.get("/api/v1/dashboard/temporal").status_code == 200
    assert client.get("/api/v1/dashboard/network").status_code == 200
    assert client.get("/api/v1/dashboard/hosts").status_code == 200
    assert client.get("/api/v1/dashboard/behavior").status_code == 200
    assert client.get("/api/v1/dashboard/olap").status_code == 200
    assert client.get("/api/v1/dashboard/flows").status_code == 200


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
            "Origin": "http://localhost:5200",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5200"
