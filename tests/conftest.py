import pytest
from fastapi.testclient import TestClient

from server.main import INITIAL_RSA_KEYS, create_app
from tests.oidc_stub import auth_headers, make_verifier


@pytest.fixture(scope="module")
def client():
    app = create_app(initial_keys=INITIAL_RSA_KEYS, token_verifier=make_verifier())
    with TestClient(app, headers=auth_headers()) as test_client:
        yield test_client
