import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .models import AesKey

KEY_SIZE_BYTES = 32
IV_SIZE_BYTES = 16


class AesService:
    def generate_secret_key(self) -> AesKey:
        return AesKey(
            key=base64.b64encode(os.urandom(KEY_SIZE_BYTES)).decode("ascii"),
            iv=base64.b64encode(os.urandom(IV_SIZE_BYTES)).decode("ascii"),
        )

    def encrypt(self, aes_key: AesKey, plain_text: str) -> str:
        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded = padder.update(plain_text.encode("utf-8")) + padder.finalize()
        encryptor = self._cipher(aes_key).encryptor()
        cipher = encryptor.update(padded) + encryptor.finalize()
        return base64.b64encode(cipher).decode("ascii")

    def decrypt(self, aes_key: AesKey, cipher_text: str) -> str:
        decryptor = self._cipher(aes_key).decryptor()
        padded = decryptor.update(base64.b64decode(cipher_text, validate=True)) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8")

    @staticmethod
    def _cipher(aes_key: AesKey) -> Cipher:
        key = base64.b64decode(aes_key.key, validate=True)
        iv = base64.b64decode(aes_key.iv, validate=True)
        return Cipher(algorithms.AES(key), modes.CBC(iv))
