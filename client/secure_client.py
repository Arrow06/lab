import json
import secrets
from dataclasses import dataclass
from datetime import datetime

import httpx

from crypto_common import AesKey, AesService, RsaService


SESSION_EXPIRED_STATUS = 440


class ServerError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class SessionExpiredError(ServerError):
    pass


@dataclass(frozen=True)
class Session:
    session_id: int
    rsa_id: int
    aes_key: AesKey
    expired_at: datetime


@dataclass(frozen=True)
class Exchange:
    encrypted_request: str
    encrypted_response: str
    response: str


class SecureChannelClient:
    def __init__(self, http: httpx.Client) -> None:
        self._http = http
        self._rsa = RsaService()
        self._aes = AesService()

    def get_public_key(self) -> tuple[int, str]:
        response = self._check(self._http.get("/api/crypto-keys/rsa-public-key"))
        return int(response.headers["x-rsa-id"]), response.json()["publicKey"]

    def generate_secret_key(self) -> AesKey:
        return self._aes.generate_secret_key()

    @staticmethod
    def generate_session_id() -> int:
        return 100_000 + secrets.randbelow(900_000)

    def register_session(
        self, rsa_id: int, public_key: str, session_id: int, aes_key: AesKey
    ) -> Session:
        payload = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
        encrypted = self._rsa.encrypt(public_key, payload)
        response = self._check(
            self._http.post(
                "/api/sessions",
                headers={"x-rsa-id": str(rsa_id)},
                json={"encryptedData": encrypted},
            )
        )
        body = response.json()
        if body.get("status") != "confirmed" or body.get("sessionId") != session_id:
            raise ServerError(f"Session was not confirmed: {body}")
        return Session(
            session_id=session_id,
            rsa_id=rsa_id,
            aes_key=aes_key,
            expired_at=datetime.fromisoformat(body["expiredAt"]),
        )

    def send_message(self, session: Session, text: str) -> Exchange:
        encrypted_request = self._aes.encrypt(session.aes_key, text)
        response = self._check(
            self._http.post(
                "/api/messages",
                headers={"x-session-id": str(session.session_id)},
                json={"encryptedMessage": encrypted_request},
            )
        )
        encrypted_response = response.json()["encryptedMessage"]
        return Exchange(
            encrypted_request=encrypted_request,
            encrypted_response=encrypted_response,
            response=self._aes.decrypt(session.aes_key, encrypted_response),
        )

    @staticmethod
    def _check(response: httpx.Response) -> httpx.Response:
        if response.is_error:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            error = SessionExpiredError if response.status_code == SESSION_EXPIRED_STATUS else ServerError
            raise error(f"HTTP {response.status_code}: {detail}", response.status_code)
        return response
