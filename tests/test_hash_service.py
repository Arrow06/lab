import pytest

from crypto_common import HashService


@pytest.fixture(scope="module")
def service():
    return HashService()


def test_known_sha256_vector(service):
    assert service.compute_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hash_is_deterministic_hex_of_256_bits(service):
    value = service.compute_hash("Привіт, світе!")
    assert value == service.compute_hash("Привіт, світе!")
    assert len(value) == 64
    int(value, 16)


def test_small_change_gives_different_hash(service):
    assert service.compute_hash("Transfer 100") != service.compute_hash("Transfer 900")


def test_verify_accepts_matching_hash(service):
    assert service.verify("data", service.compute_hash("data"))
    assert service.verify("data", service.compute_hash("data").upper())


def test_verify_rejects_modified_data(service):
    assert not service.verify("data!", service.compute_hash("data"))
    assert not service.verify("data", "0" * 64)
