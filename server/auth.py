import os
from dataclasses import dataclass
from typing import Any, Protocol

import jwt
from jwt import PyJWKClient

DEFAULT_ISSUER = "http://localhost:8080/realms/oidc-lab"
DEFAULT_AUDIENCE = "lab-api"
ACCESS_TOKEN_TYPE = "Bearer"


class SigningKeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


@dataclass(frozen=True)
class OidcSettings:
    issuer: str = DEFAULT_ISSUER
    audience: str = DEFAULT_AUDIENCE
    jwks_url: str | None = None

    @property
    def jwks_endpoint(self) -> str:
        return self.jwks_url or f"{self.issuer}/protocol/openid-connect/certs"

    @classmethod
    def from_env(cls) -> "OidcSettings":
        return cls(
            issuer=os.environ.get("OIDC_ISSUER", DEFAULT_ISSUER),
            audience=os.environ.get("OIDC_AUDIENCE", DEFAULT_AUDIENCE),
            jwks_url=os.environ.get("OIDC_JWKS_URL"),
        )


class TokenVerifier:
    def __init__(self, settings: OidcSettings, keys: SigningKeySource | None = None) -> None:
        self.settings = settings
        self._keys = keys or PyJWKClient(settings.jwks_endpoint, cache_keys=True, lifespan=300)

    def verify(self, token: str) -> dict[str, Any]:
        signing_key = self._keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=self.settings.audience,
            issuer=self.settings.issuer,
            options={"require": ["exp", "iss", "aud"]},
        )
        if claims.get("typ") != ACCESS_TOKEN_TYPE:
            raise jwt.InvalidTokenError("Token is not an access token")
        return claims
