import base64
import binascii

import pytest

from crypto_common import RsaService


@pytest.fixture(scope="module")
def service():
    return RsaService()


@pytest.fixture(scope="module")
def keys(service):
    return service.generate_crypto_keys()


def test_generated_keys_are_base64(keys):
    assert base64.b64decode(keys.public_key, validate=True)
    assert base64.b64decode(keys.private_key, validate=True)
    assert keys.public_key != keys.private_key


@pytest.mark.parametrize(
    "text",
    ["Hello, RSA!", "Привіт, світе!", "", "x" * 190],
    ids=["latin", "cyrillic", "empty", "max_190_bytes"],
)
def test_decrypt_returns_original_text(service, keys, text):
    cipher = service.encrypt(keys.public_key, text)
    assert service.decrypt(keys.private_key, cipher) == text


def test_cipher_text_is_valid_base64_of_key_size(service, keys):
    cipher = service.encrypt(keys.public_key, "secret")
    assert len(base64.b64decode(cipher, validate=True)) == 256  # 2048 bits


def test_encryption_is_randomized(service, keys):
    # OAEP padding is probabilistic: same input -> different cipher texts
    assert service.encrypt(keys.public_key, "same") != service.encrypt(keys.public_key, "same")


def test_other_private_key_cannot_decrypt(service, keys):
    other = service.generate_crypto_keys()
    cipher = service.encrypt(keys.public_key, "secret")
    with pytest.raises(ValueError):
        service.decrypt(other.private_key, cipher)


def test_decrypt_rejects_invalid_base64(service, keys):
    with pytest.raises((ValueError, binascii.Error)):
        service.decrypt(keys.private_key, "not base64!!")
