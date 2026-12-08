"""RSA service: key generation, encryption and decryption (RSA-OAEP, SHA-256)."""

import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .models import RsaKeys

KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RsaService:
    """Implements IRsaService. All keys and cipher texts are base64 strings."""

    def generate_crypto_keys(self) -> RsaKeys:
        private_key = rsa.generate_private_key(
            public_exponent=PUBLIC_EXPONENT, key_size=KEY_SIZE
        )
        private_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_der = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return RsaKeys(
            public_key=base64.b64encode(public_der).decode("ascii"),
            private_key=base64.b64encode(private_der).decode("ascii"),
        )

    def encrypt(self, public_key: str, plain_text: str) -> str:
        key = serialization.load_der_public_key(base64.b64decode(public_key))
        cipher = key.encrypt(plain_text.encode("utf-8"), _OAEP)
        return base64.b64encode(cipher).decode("ascii")

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        key = serialization.load_der_private_key(
            base64.b64decode(private_key), password=None
        )
        plain = key.decrypt(base64.b64decode(cipher_text, validate=True), _OAEP)
        return plain.decode("utf-8")
