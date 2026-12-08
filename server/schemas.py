from datetime import datetime

from typing import Literal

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


class CreateSessionRequest(BaseModel):
    encrypted_data: str = Field(
        alias="encryptedData",
        description="JSON {\"sessionId\": int, \"key\": base64, \"iv\": base64} "
        "encrypted with the RSA public key (OAEP/SHA-256) and encoded in base64",
        examples=["Vx9kQ2s1b0J3Zk1aT2xr...base64...=="],
    )

    model_config = {"populate_by_name": True}


class SessionConfirmation(BaseModel):
    session_id: int = Field(alias="sessionId", examples=[482913])
    status: str = Field(examples=["confirmed"])
    expired_at: datetime = Field(
        alias="expiredAt",
        description="Time (UTC) after which the session becomes invalid",
        examples=["2026-12-08T19:05:30Z"],
    )

    model_config = {"populate_by_name": True}


class EncryptedMessage(BaseModel):
    encrypted_message: str = Field(
        alias="encryptedMessage",
        description="Message encrypted with the session AES key (AES-256-CBC, PKCS7), base64",
        examples=["q3Jx0m3kP7xv5n1H2b8sLg=="],
    )
    hash: str = Field(
        description="SHA-256 hash (hex) of the plain text, used to verify data integrity",
        examples=["ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
        min_length=64,
        max_length=64,
    )

    model_config = {"populate_by_name": True}


class SessionInfo(BaseModel):
    session_id: int = Field(alias="sessionId", description="Session number", examples=[482913])
    status: Literal["valid", "invalid"] = Field(description="Session state", examples=["valid"])
    expired_at: datetime = Field(
        alias="expiredAt",
        description="Session expiration time (UTC)",
        examples=["2026-12-08T19:05:30Z"],
    )

    model_config = {"populate_by_name": True}
