import pytest
from fastapi.testclient import TestClient

from server.main import INITIAL_RSA_KEYS, create_app


@pytest.fixture(scope="module")
def client():
    with TestClient(create_app(initial_keys=INITIAL_RSA_KEYS)) as test_client:
        yield test_client
