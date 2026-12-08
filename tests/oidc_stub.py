import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from server.auth import OidcSettings, TokenVerifier

ISSUER = "http://localhost:8080/realms/oidc-lab"
SETTINGS = OidcSettings(issuer=ISSUER, audience="lab-api")

_realm_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_foreign_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@dataclass
class _SigningKey:
    key: Any


class StaticKeys:
    def get_signing_key_from_jwt(self, token: str) -> _SigningKey:
        return _SigningKey(_realm_key.public_key())


def make_verifier() -> TokenVerifier:
    return TokenVerifier(SETTINGS, keys=StaticKeys())


def make_token(foreign_key: bool = False, **overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": ["lab-api", "account"],
        "azp": "lab-spa",
        "sub": "test-user",
        "typ": "Bearer",
        "preferred_username": "tester",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    key = _foreign_key if foreign_key else _realm_key
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})


def auth_headers(**overrides: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {make_token(**overrides)}"}
