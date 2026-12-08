import base64

import pytest

from crypto_common import AesKey, AesService


@pytest.fixture(scope="module")
def service():
    return AesService()


@pytest.fixture(scope="module")
def aes_key(service):
    return service.generate_secret_key()


def test_generated_key_and_iv_sizes(aes_key):
    assert len(base64.b64decode(aes_key.key, validate=True)) == 32
    assert len(base64.b64decode(aes_key.iv, validate=True)) == 16


def test_generated_keys_are_unique(service):
    assert service.generate_secret_key() != service.generate_secret_key()


@pytest.mark.parametrize(
    "text",
    ["Hello, AES!", "Привіт, світе!", "", "16 bytes exactly", "x" * 10_000],
    ids=["latin", "cyrillic", "empty", "one_block", "long"],
)
def test_decrypt_returns_original_text(service, aes_key, text):
    cipher = service.encrypt(aes_key, text)
    assert service.decrypt(aes_key, cipher) == text


def test_cipher_text_is_valid_base64_and_padded(service, aes_key):
    cipher = base64.b64decode(service.encrypt(aes_key, "secret"), validate=True)
    assert len(cipher) % 16 == 0
    assert b"secret" not in cipher


def test_other_key_cannot_decrypt(service, aes_key):
    cipher = service.encrypt(aes_key, "top secret message")
    other = service.generate_secret_key()
    try:
        result = service.decrypt(other, cipher)
    except (ValueError, UnicodeDecodeError):
        return
    assert result != "top secret message"


def test_decrypt_rejects_invalid_base64(service, aes_key):
    with pytest.raises(ValueError):
        service.decrypt(aes_key, "not base64!!")


def test_invalid_key_length_is_rejected(service):
    bad_key = AesKey(key=base64.b64encode(b"short").decode(), iv=base64.b64encode(bytes(16)).decode())
    with pytest.raises(ValueError):
        service.encrypt(bad_key, "text")
