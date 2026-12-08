"""Web API that issues RSA keys and establishes an encrypted channel with clients."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from crypto_common import RsaService

from .schemas import ErrorResponse, RsaKeyIdResponse, RsaPublicKeyResponse
from .storage import RsaKeyStorage

INITIAL_RSA_KEYS = 10

DESCRIPTION = """
Laboratory work No. 6 — distributed system with an encrypted communication channel.

* **crypto-keys** — generation and retrieval of RSA key pairs (RSA-2048, OAEP/SHA-256).

All keys and cipher texts are transferred as base64 strings.
"""

TAGS = [
    {"name": "crypto-keys", "description": "RSA key pairs stored in server memory."},
]


def create_app(initial_keys: int = INITIAL_RSA_KEYS) -> FastAPI:
    rsa_service = RsaService()
    rsa_storage = RsaKeyStorage()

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
        except Exception as exc:  # noqa: BLE001 - report any crypto failure as 400
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, f"Failed to generate RSA keys: {exc}"
            ) from exc
        return RsaKeyIdResponse(id=rsa_storage.add(keys))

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

    return app


app = create_app()
