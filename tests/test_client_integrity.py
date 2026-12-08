from datetime import datetime, timezone

import httpx
import pytest

from client.secure_client import IntegrityError, SecureChannelClient, Session
from crypto_common import AesService, HashService

aes = AesService()
hashes = HashService()


def fake_server(aes_key, reply, reply_hash):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"encryptedMessage": aes.encrypt(aes_key, reply), "hash": reply_hash}
        )

    return httpx.Client(base_url="http://test", transport=httpx.MockTransport(handler))


def make_session(aes_key):
    return Session(session_id=1, rsa_id=1, aes_key=aes_key, expired_at=datetime.now(timezone.utc))


def test_client_accepts_reply_with_matching_hash():
    aes_key = aes.generate_secret_key()
    with fake_server(aes_key, "ok", hashes.compute_hash("ok")) as http:
        assert SecureChannelClient(http).send_message(make_session(aes_key), "hi").response == "ok"


def test_client_rejects_reply_with_wrong_hash():
    aes_key = aes.generate_secret_key()
    with fake_server(aes_key, "tampered reply", hashes.compute_hash("original reply")) as http:
        with pytest.raises(IntegrityError):
            SecureChannelClient(http).send_message(make_session(aes_key), "hi")
