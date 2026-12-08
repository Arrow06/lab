import json
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, Header, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from crypto_common import AesKey, AesService, RsaService

from .schemas import (
    CreateSessionRequest,
    EncryptedMessage,
    ErrorResponse,
    RsaKeyIdResponse,
    RsaPublicKeyResponse,
    SessionConfirmation,
)
from .storage import RsaKeyStorage, SessionStorage

INITIAL_RSA_KEYS = 10

DESCRIPTION = """
Laboratory work No. 6 — distributed system with an encrypted communication channel.

* **crypto-keys** — generation and retrieval of RSA key pairs (RSA-2048, OAEP/SHA-256).
* **secure-channel** — key exchange and encrypted messaging (AES-256-CBC, PKCS7).

Key exchange flow:
1. `GET /api/crypto-keys/rsa-public-key` — public key of a random pair, its id is in the `x-rsa-id` header.
2. `POST /api/sessions` with `x-rsa-id` — session number, AES key and IV encrypted with that public key.
3. `POST /api/messages` with `x-session-id` — AES-encrypted message; the reply is encrypted with the same key.

All keys and cipher texts are transferred as base64 strings.
"""

TAGS = [
    {"name": "crypto-keys", "description": "RSA key pairs stored in server memory."},
    {"name": "secure-channel", "description": "Session key exchange and encrypted messages."},
]

RSA_ID_HEADER = {"x-rsa-id": {"description": "Identifier of the RSA key pair", "schema": {"type": "integer"}}}


def create_app(initial_keys: int = INITIAL_RSA_KEYS) -> FastAPI:
    rsa_service = RsaService()
    aes_service = AesService()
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
        if not session_storage.add(session_id, aes_key):
            raise HTTPException(
                status.HTTP_409_CONFLICT, f"Session {session_id} already exists"
            )
        return SessionConfirmation(session_id=session_id, status="confirmed")

    @app.post(
        "/api/messages",
        tags=["secure-channel"],
        summary="Send an encrypted message",
        description="Decrypts the message with the AES key of the session from `x-session-id`, "
        "appends `Received: <current date and time>`, encrypts the result with the same key "
        "and returns it.",
        response_model=EncryptedMessage,
        responses={
            400: {"model": ErrorResponse, "description": "Missing header or message cannot be decrypted"},
            404: {"model": ErrorResponse, "description": "Session not found"},
        },
    )
    def exchange_message(
        body: EncryptedMessage,
        x_session_id: int = Header(alias="x-session-id", description="Session number", examples=[482913]),
    ) -> EncryptedMessage:
        aes_key = session_storage.get(x_session_id)
        if aes_key is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"Session {x_session_id} not found"
            )
        try:
            text = aes_service.decrypt(aes_key, body.encrypted_message)
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Message cannot be decrypted with the session key"
            ) from exc
        reply = f"{text}. Received: {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %Z}"
        return EncryptedMessage(encrypted_message=aes_service.encrypt(aes_key, reply))

    return app


app = create_app()
