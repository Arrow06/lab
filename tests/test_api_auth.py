import time

import jwt
import pytest
from fastapi.testclient import TestClient

from server.auth import TokenVerifier
from server.main import create_app
from tests.oidc_stub import SETTINGS, auth_headers, make_token, make_verifier

ROUTES = [
    ("POST", "/api/crypto-keys/generate/rsa-keys"),
    ("GET", "/api/crypto-keys/rsa-public-key"),
    ("GET", "/api/crypto-keys/rsa-public-key/1"),
    ("POST", "/api/sessions"),
    ("GET", "/api/sessions"),
    ("POST", "/api/messages"),
]


@pytest.fixture(scope="module")
def anonymous():
    with TestClient(create_app(initial_keys=1, token_verifier=make_verifier())) as http:
        yield http


@pytest.mark.parametrize(("method", "url"), ROUTES)
def test_every_route_requires_token(anonymous, method, url):
    response = anonymous.request(method, url)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer")


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": "Bearer not-a-jwt"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": f"Bearer {make_token(foreign_key=True)}"},
        auth_headers(exp=int(time.time()) - 10),
        auth_headers(iss="http://evil.example/realms/oidc-lab"),
        auth_headers(aud="account"),
        auth_headers(aud="lab-spa", typ="ID", azp="lab-spa"),
        auth_headers(typ="ID"),
    ],
    ids=[
        "malformed",
        "basic_scheme",
        "foreign_signature",
        "expired",
        "wrong_issuer",
        "no_lab_api_audience",
        "id_token",
        "id_token_type_with_api_audience",
    ],
)
def test_invalid_tokens_are_rejected(anonymous, headers):
    response = anonymous.get("/api/sessions", headers=headers)
    assert response.status_code == 401


def test_valid_access_token_is_accepted(anonymous):
    response = anonymous.get("/api/sessions", headers=auth_headers())
    assert response.status_code == 200


def test_token_check_runs_before_request_validation(anonymous):
    response = anonymous.post("/api/sessions", json={"wrong": "body"})
    assert response.status_code == 401


def test_cors_preflight_is_handled_without_token(anonymous):
    response = anonymous.options(
        "/api/messages",
        headers={
            "Origin": "http://localhost:4200",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,x-session-id",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:4200"
    allowed = response.headers["access-control-allow-headers"].lower()
    assert "authorization" in allowed and "x-session-id" in allowed


def test_cors_exposes_rsa_id_header(anonymous):
    response = anonymous.get(
        "/api/crypto-keys/rsa-public-key",
        headers={"Origin": "http://localhost:4200", **auth_headers()},
    )
    assert response.status_code == 200
    assert "x-rsa-id" in response.headers["access-control-expose-headers"].lower()


def test_unknown_origin_is_not_allowed(anonymous):
    response = anonymous.options(
        "/api/sessions",
        headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in response.headers


def test_docs_are_public(anonymous):
    assert anonymous.get("/docs").status_code == 200
    assert "HTTPBearer" in anonymous.get("/openapi.json").text


def test_identity_provider_unavailable_returns_503():
    class UnreachableKeys:
        def get_signing_key_from_jwt(self, token):
            raise jwt.PyJWKClientConnectionError("connection refused")

    app = create_app(initial_keys=0, token_verifier=TokenVerifier(SETTINGS, keys=UnreachableKeys()))
    with TestClient(app) as http:
        assert http.get("/api/sessions", headers=auth_headers()).status_code == 503
