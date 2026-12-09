import base64

import httpx
import pytest
from fastapi.testclient import TestClient

from client.oauth import ClientCredentialsAuth, OAuthError
from client.secure_client import SecureChannelClient
from server.main import create_app
from tests.oidc_stub import make_token, make_verifier

TOKEN_URL = "http://keycloak.test/realms/oidc-lab/protocol/openid-connect/token"


class FakeKeycloak:
    def __init__(self, secret: str = "s3cret", expires_in: int = 300) -> None:
        self.secret = secret
        self.expires_in = expires_in
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        expected = "Basic " + base64.b64encode(f"lab-console:{self.secret}".encode()).decode()
        if request.headers.get("Authorization") != expected:
            return httpx.Response(
                401,
                json={"error": "invalid_client", "error_description": "Invalid client or Invalid client credentials"},
            )
        token = make_token(azp="lab-console", sub="service-account-lab-console")
        return httpx.Response(
            200,
            json={"access_token": token, "expires_in": self.expires_in, "token_type": "Bearer"},
        )


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def make_auth(keycloak: FakeKeycloak, secret: str = "s3cret", clock: Clock | None = None) -> ClientCredentialsAuth:
    return ClientCredentialsAuth(
        token_url=TOKEN_URL,
        client_id="lab-console",
        client_secret=secret,
        token_http=httpx.Client(transport=httpx.MockTransport(keycloak)),
        clock=clock or Clock(),
    )


@pytest.fixture
def api():
    with TestClient(create_app(initial_keys=2, token_verifier=make_verifier())) as http:
        yield http


def test_token_request_uses_client_credentials_grant_and_basic_auth():
    keycloak = FakeKeycloak()
    make_auth(keycloak).access_token()
    request = keycloak.requests[0]
    assert request.method == "POST"
    assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert request.content == b"grant_type=client_credentials"
    assert request.headers["Authorization"].startswith("Basic ")


def test_token_is_cached_until_it_expires():
    keycloak = FakeKeycloak(expires_in=300)
    clock = Clock()
    auth = make_auth(keycloak, clock=clock)
    auth.access_token()
    clock.now = 200
    auth.access_token()
    assert len(keycloak.requests) == 1
    clock.now = 271
    auth.access_token()
    assert len(keycloak.requests) == 2


def test_wrong_secret_reports_invalid_client():
    with pytest.raises(OAuthError, match="invalid_client"):
        make_auth(FakeKeycloak(secret="right"), secret="wrong").access_token()


def test_console_client_calls_protected_api_with_bearer_token(api):
    api.auth = make_auth(FakeKeycloak())
    channel = SecureChannelClient(api)
    status_code, _ = channel.list_sessions()
    assert status_code == 200
    rsa_id, public_key = channel.get_public_key()
    session = channel.register_session(
        rsa_id, public_key, channel.generate_session_id(), channel.generate_secret_key()
    )
    assert channel.send_message(session, "via client credentials").response.startswith(
        "via client credentials. Received:"
    )


def test_request_is_retried_with_fresh_token_after_401(api):
    keycloak = FakeKeycloak()
    auth = make_auth(keycloak)
    auth._access_token = "stale-token"
    auth._expires_at = float("inf")
    api.auth = auth
    assert api.get("/api/sessions").status_code == 200
    assert len(keycloak.requests) == 1


def test_api_without_token_returns_401(api):
    assert api.get("/api/sessions").status_code == 401
