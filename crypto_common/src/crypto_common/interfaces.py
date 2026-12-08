"""Service interfaces, mirroring IRsaService / IAesService from the assignment."""

from typing import Protocol

from .models import AesKey, RsaKeys


class IRsaService(Protocol):
    def generate_crypto_keys(self) -> RsaKeys: ...

    def encrypt(self, public_key: str, plain_text: str) -> str: ...

    def decrypt(self, private_key: str, cipher_text: str) -> str: ...


class IAesService(Protocol):
    def generate_secret_key(self) -> AesKey: ...

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str: ...

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str: ...
