import os

import pytest
from fastapi.testclient import TestClient

from backend.app.core.config import Settings
from backend.app.main import create_app
from backend.app.repositories.postgres import PostgresRepository


pytestmark = pytest.mark.integration


def test_postgres_repository_smoke():
    dsn = os.getenv("DW_API_DW_DSN")
    if not dsn:
        pytest.skip("DW_API_DW_DSN is not set")
    repository = PostgresRepository(Settings(dw_dsn=dsn))
    with TestClient(create_app(repository)) as client:
        ready = client.get("/readyz")
        assert ready.status_code == 200
        overview = client.get("/api/v1/overview?capture_session=1&limit=1")
        assert overview.status_code == 200
        assert overview.json()["total_flows"] > 0
