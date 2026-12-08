"""Data models shared by the server and the client."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RsaKeys:
    """RSA key pair. Both keys are base64-encoded DER strings."""

    public_key: str   # SubjectPublicKeyInfo (DER) -> base64
    private_key: str  # PKCS#8 (DER) -> base64


@dataclass(frozen=True)
class AesKey:
    """AES secret key and initialization vector, both base64-encoded."""

    key: str
    iv: str
