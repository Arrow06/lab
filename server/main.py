import json
import os
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, Security, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from crypto_common import AesKey, AesService, HashService, RsaService

from .auth import OidcSettings, TokenVerifier
from .schemas import (
    CreateSessionRequest,
    EncryptedMessage,
    ErrorResponse,
    RsaKeyIdResponse,
    RsaPublicKeyResponse,
    SessionConfirmation,
    SessionInfo,
)
from .storage import RsaKeyStorage, Session, SessionStorage

INITIAL_RSA_KEYS = 10
SESSION_EXPIRED_STATUS = 440
SESSION_EXPIRES_IN_MINUTES = float(os.environ.get("SESSION_EXPIRES_IN_MINUTES", "1"))
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:4200").split(",")

DESCRIPTION = """
Laboratory works No. 6–8 — distributed system with an encrypted communication channel,
session expiration, data integrity checks and OpenID Connect protection.

Every endpoint requires an **access token** issued by Keycloak (realm `oidc-lab`, audience `lab-api`)
in the `Authorization: Bearer <token>` header. Missing, invalid or ID tokens are rejected with **401**.

* **crypto-keys** — generation and retrieval of RSA key pairs (RSA-2048, OAEP/SHA-256).
* **secure-channel** — key exchange and encrypted messaging (AES-256-CBC, PKCS7) with SHA-256 integrity check.

Key exchange flow:
1. `GET /api/crypto-keys/rsa-public-key` — public key of a random pair, its id is in the `x-rsa-id` header.
2. `POST /api/sessions` with `x-rsa-id` — session number, AES key and IV encrypted with that public key.
3. `POST /api/messages` with `x-session-id` — AES-encrypted message and SHA-256 hash of the plain text;
   the server checks the hash after decryption, the reply is encrypted with the same key and carries its own hash.

A session is valid for a configured number of minutes (`SESSION_EXPIRES_IN_MINUTES`).
Requests to an expired session are rejected with status **440**, the client then creates a new session.
`GET /api/sessions` lists all sessions with their state and expiration time.

All keys and cipher texts are transferred as base64 strings, all times are in UTC.
"""

TAGS = [
    {"name": "crypto-keys", "description": "RSA key pairs stored in server memory."},
    {"name": "secure-channel", "description": "Session key exchange and encrypted messages."},
]

UNAUTHORIZED = {401: {"model": ErrorResponse, "description": "Missing or invalid access token"}}

RSA_ID_HEADER = {"x-rsa-id": {"description": "Identifier of the RSA key pair", "schema": {"type": "integer"}}}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def create_app(
    initial_keys: int = INITIAL_RSA_KEYS,
    session_expires_in: timedelta = timedelta(minutes=SESSION_EXPIRES_IN_MINUTES),
    clock: Callable[[], datetime] = utc_now,
    token_verifier: TokenVerifier | None = None,
) -> FastAPI:
    verifier = token_verifier or TokenVerifier(OidcSettings.from_env())
    bearer = HTTPBearer(
        auto_error=False,
        description="Access token issued by Keycloak for the audience lab-api",
    )

    def require_access_token(
        credentials: HTTPAuthorizationCredentials | None = Security(bearer),
    ) -> dict:
        if credentials is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "Missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return verifier.verify(credentials.credentials)
        except jwt.PyJWKClientConnectionError as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "Identity provider is unavailable"
            ) from exc
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                f"Invalid access token: {exc}",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            ) from exc

    rsa_service = RsaService()
    aes_service = AesService()
    hash_service = HashService()
    rsa_storage = RsaKeyStorage()
    session_storage = SessionStorage()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        for _ in range(initial_keys):
            rsa_storage.add(rsa_service.generate_crypto_keys())
        yield

    app = FastAPI(
        title="Secure Channel API",
        version="1.0.0",
        description=DESCRIPTION,
        openapi_tags=TAGS,
        lifespan=lifespan,
        dependencies=[Depends(require_access_token)],
        responses=UNAUTHORIZED,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "x-rsa-id", "x-session-id"],
        expose_headers=["x-rsa-id"],
    )
    app.state.rsa_storage = rsa_storage
    app.state.session_storage = session_storage

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        errors = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": f"Invalid request: {errors}"},
        )

    @app.post(
        "/api/crypto-keys/generate/rsa-keys",
        tags=["crypto-keys"],
        summary="Generate a new RSA key pair",
        description="Generates a private/public RSA-2048 key pair, stores it in memory "
        "and returns the integer identifier of the pair.",
        response_model=RsaKeyIdResponse,
        responses={400: {"model": ErrorResponse, "description": "Key generation failed"}},
    )
    def generate_rsa_keys() -> RsaKeyIdResponse:
        try:
            keys = rsa_service.generate_crypto_keys()
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, f"Failed to generate RSA keys: {exc}"
            ) from exc
        return RsaKeyIdResponse(id=rsa_storage.add(keys))

    @app.get(
        "/api/crypto-keys/rsa-public-key",
        tags=["crypto-keys"],
        summary="Get the public key of a randomly chosen RSA pair",
        description="The server picks one of the stored RSA key pairs at random and returns "
        "its public key. The pair identifier is returned in the `x-rsa-id` header.",
        response_model=RsaPublicKeyResponse,
        responses={
            200: {"headers": RSA_ID_HEADER},
            404: {"model": ErrorResponse, "description": "No RSA key pairs available"},
        },
    )
    def get_random_rsa_public_key(response: Response) -> RsaPublicKeyResponse:
        picked = rsa_storage.get_random()
        if picked is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No RSA key pairs available")
        key_id, keys = picked
        response.headers["x-rsa-id"] = str(key_id)
        return RsaPublicKeyResponse(id=key_id, public_key=keys.public_key)

    @app.get(
        "/api/crypto-keys/rsa-public-key/{id}",
        tags=["crypto-keys"],
        summary="Get RSA public key by id",
        description="Returns the public key of the stored pair as a base64 string.",
        response_model=RsaPublicKeyResponse,
        responses={404: {"model": ErrorResponse, "description": "Key pair not found"}},
    )
    def get_rsa_public_key(id: int) -> RsaPublicKeyResponse:
        keys = rsa_storage.get(id)
        if keys is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"RSA key pair with id={id} not found"
            )
        return RsaPublicKeyResponse(id=id, public_key=keys.public_key)

    @app.post(
        "/api/sessions",
        tags=["secure-channel"],
        status_code=status.HTTP_201_CREATED,
        summary="Register a session (AES key exchange)",
        description="Accepts the session number, AES key and IV encrypted with the RSA public "
        "key identified by `x-rsa-id`. The server decrypts them with the matching private key, "
        "stores the session in memory and confirms it.",
        response_model=SessionConfirmation,
        responses={
            400: {"model": ErrorResponse, "description": "Missing header or data cannot be decrypted"},
            404: {"model": ErrorResponse, "description": "RSA key pair not found"},
            409: {"model": ErrorResponse, "description": "Session with this number already exists"},
        },
    )
    def create_session(
        body: CreateSessionRequest,
        x_rsa_id: int = Header(alias="x-rsa-id", description="RSA key pair identifier", examples=[3]),
    ) -> SessionConfirmation:
        keys = rsa_storage.get(x_rsa_id)
        if keys is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"RSA key pair with id={x_rsa_id} not found"
            )
        try:
            data = json.loads(rsa_service.decrypt(keys.private_key, body.encrypted_data))
            session_id = int(data["sessionId"])
            aes_key = AesKey(key=data["key"], iv=data["iv"])
            aes_service.encrypt(aes_key, "")
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Session data cannot be decrypted or has invalid format",
            ) from exc
        session = Session(
            session_id=session_id,
            aes_key=aes_key,
            expired_at=(clock() + session_expires_in).replace(microsecond=0),
        )
        if not session_storage.add(session):
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"Session {session_id} already exists"
            )
        return SessionConfirmation(
            session_id=session_id, status="confirmed", expired_at=session.expired_at
        )

    @app.get(
        "/api/sessions",
        tags=["secure-channel"],
        summary="List all sessions",
        description="Returns every session that exists or has existed on the server: its number, "
        "state (`valid` / `invalid`) and expiration time in UTC. Secret keys are never returned.",
        response_model=list[SessionInfo],
    )
    def list_sessions() -> list[SessionInfo]:
        now = clock()
        return [
            SessionInfo(
                session_id=session.session_id,
                status="valid" if session.is_valid and not session.is_expired(now) else "invalid",
                expired_at=session.expired_at,
            )
            for session in sorted(session_storage.all(), key=lambda s: s.expired_at)
        ]

    def valid_session(
        x_session_id: int = Header(alias="x-session-id", description="Session number", examples=[482913]),
    ) -> Session:
        session = session_storage.get(x_session_id)
        if session is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"Session {x_session_id} not found"
            )
        if session.is_valid and session.is_expired(clock()):
            session_storage.invalidate(x_session_id)
        if not session.is_valid:
            raise HTTPException(
                SESSION_EXPIRED_STATUS,
                f"Session {x_session_id} expired at {session.expired_at:%Y-%m-%dT%H:%M:%SZ}",
            )
        return session

    @app.post(
        "/api/messages",
        tags=["secure-channel"],
        summary="Send an encrypted message",
        description="Decrypts the message with the AES key of the session from `x-session-id`, "
        "appends `Received: <current UTC date and time>`, encrypts the result with the same key "
        "and returns it together with the SHA-256 hash of the reply. The hash of the request is "
        "recomputed after decryption and compared with `hash`; on mismatch status 400 is returned. "
        "If the session has expired, it is marked invalid and status 440 is returned.",
        response_model=EncryptedMessage,
        responses={
            400: {"model": ErrorResponse, "description": "Missing header, message cannot be decrypted or integrity check failed"},
            404: {"model": ErrorResponse, "description": "Session not found"},
            SESSION_EXPIRED_STATUS: {"model": ErrorResponse, "description": "Session expired"},
        },
    )
    def exchange_message(
        body: EncryptedMessage,
        session: Session = Depends(valid_session),
    ) -> EncryptedMessage:
        try:
            text = aes_service.decrypt(session.aes_key, body.encrypted_message)
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Message cannot be decrypted with the session key"
            ) from exc
        if not hash_service.verify(text, body.hash):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Integrity check failed: hash does not match the message"
            )
        reply = f"{text}. Received: {clock():%Y-%m-%d %H:%M:%S} UTC"
        return EncryptedMessage(
            encrypted_message=aes_service.encrypt(session.aes_key, reply),
            hash=hash_service.compute_hash(reply),
        )

    return app


app = create_app()
