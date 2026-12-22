import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.repositories.memory import InMemoryRepository


@pytest.fixture
def repository():
    return InMemoryRepository()


@pytest.fixture
def client(repository):
    with TestClient(create_app(repository)) as test_client:
        yield test_client
