import time
from collections.abc import Callable, Generator

import httpx

TOKEN_REFRESH_MARGIN_SECONDS = 30


class OAuthError(Exception):
    pass


class ClientCredentialsAuth(httpx.Auth):
    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        token_http: httpx.Client | None = None,
        on_token: Callable[[int], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._token_http = token_http or httpx.Client(timeout=10)
        self._on_token = on_token
        self._clock = clock
        self._access_token: str | None = None
        self._expires_at = 0.0

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = f"Bearer {self.access_token()}"
        response = yield request
        if response.status_code == 401:
            request.headers["Authorization"] = f"Bearer {self.access_token(force_refresh=True)}"
            yield request

    def access_token(self, force_refresh: bool = False) -> str:
        if force_refresh or self._access_token is None or self._clock() >= self._expires_at:
            self._fetch_token()
        assert self._access_token is not None
        return self._access_token

    def _fetch_token(self) -> None:
        response = self._token_http.post(
            self._token_url,
            data={"grant_type": "client_credentials"},
            auth=(self._client_id, self._client_secret),
        )
        if response.is_error:
            try:
                body = response.json()
                reason = f"{body.get('error')}: {body.get('error_description', '')}".rstrip(": ")
            except ValueError:
                reason = response.text
            raise OAuthError(f"Keycloak HTTP {response.status_code} {reason}")
        body = response.json()
        expires_in = int(body.get("expires_in", 60))
        self._access_token = body["access_token"]
        self._expires_at = self._clock() + max(expires_in - TOKEN_REFRESH_MARGIN_SECONDS, 0)
        if self._on_token:
            self._on_token(expires_in)
