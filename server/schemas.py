"""Request/response models for the Web API (shown in Swagger UI)."""

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    detail: str = Field(examples=["RSA key pair with id=42 not found"])


class RsaKeyIdResponse(BaseModel):
    id: int = Field(description="Identifier of the generated RSA key pair", examples=[11])


class RsaPublicKeyResponse(BaseModel):
    id: int = Field(description="Identifier of the RSA key pair", examples=[3])
    public_key: str = Field(
        alias="publicKey",
        description="RSA public key (DER SubjectPublicKeyInfo) encoded in base64",
        examples=["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."],
    )

    model_config = {"populate_by_name": True}
